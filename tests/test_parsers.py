"""Tests for the pure parsers: hash identifier, JWT decoder, tech
detector, SPF/DMARC parsing, WHOIS parsing, CORS verdicts, open-redirect
checks and the basic phone parser.

Pure logic only — no network calls.
"""

import base64
import json

import pytest

from isf.plugins.network import parse_dmarc_record, parse_spf_record
from isf.plugins.new_tools import (
    check_cors,
    detect_tech,
    is_external_redirect,
    parse_whois,
)
from isf.plugins.osint import parse_phone_basic
from isf.plugins.security import decode_jwt, identify_hash
from isf.plugins.web import is_soft_404, is_wildcard_ip


def _b64url(obj: dict) -> str:
    raw = json.dumps(obj).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("utf-8").rstrip("=")


class TestHashIdentifier:
    def test_md5(self):
        assert "MD5" in identify_hash("5d41402abc4b2a76b9719d911017c592")

    def test_sha1(self):
        assert "SHA-1" in identify_hash("aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d")

    def test_sha256(self):
        assert "SHA-256" in identify_hash("9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08")

    def test_sha512(self):
        assert "SHA-512" in identify_hash("ee26b0dd4af7e749aa1a8ee3c10ae9923f618980772e473f8819a5d4940e0db27ac185f8a0e1d5f84f88bc887fd67b143732c304cc5fa9ad8e6f57f50028a8ff")

    def test_bcrypt(self):
        assert identify_hash("$2b$12$LJ3m4y9vXKzQw8vN6p5rOeXAMPLEHASHVALUEHERE12") == ["bcrypt"]

    def test_argon2id(self):
        assert identify_hash("$argon2id$v=19$m=65536,t=3,p=4$abcdefgh$xyz") == ["Argon2id"]

    def test_unknown_and_empty(self):
        assert identify_hash("not-a-hash!") == []
        assert identify_hash("") == []
        assert identify_hash("abc") == []

    def test_case_insensitive_hex(self):
        assert "MD5" in identify_hash("5D41402ABC4B2A76B9719D911017C592")


class TestJwtDecoder:
    def test_decodes_header_and_payload(self):
        token = (
            _b64url({"alg": "HS256", "typ": "JWT"})
            + "." + _b64url({"sub": "123", "name": "Test", "exp": 2000000000})
            + ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        decoded = decode_jwt(token)
        assert decoded["header"]["alg"] == "HS256"
        assert decoded["payload"]["sub"] == "123"
        assert decoded["signature_present"] is True
        assert any("confirm the signature with your server secret" in w for w in decoded["warnings"])

    def test_alg_none_warns(self):
        token = _b64url({"alg": "none"}) + "." + _b64url({"sub": "1"}) + "."
        decoded = decode_jwt(token)
        assert any("none" in w for w in decoded["warnings"])

    def test_expired_token_warns(self):
        token = _b64url({"alg": "HS256"}) + "." + _b64url({"exp": 1000000000}) + ".sig"
        decoded = decode_jwt(token)
        assert any("EXPIRED" in w for w in decoded["warnings"])

    def test_malformed_token_raises(self):
        with pytest.raises(ValueError):
            decode_jwt("onlyonepart")
        with pytest.raises(ValueError):
            decode_jwt("a.b")
        with pytest.raises(ValueError):
            decode_jwt("!!!.@@@.###")


class TestTechDetector:
    def test_wordpress_from_html(self):
        found = detect_tech({}, '<link href="/wp-content/themes/x/style.css">')
        names = [f["technology"] for f in found]
        assert "WordPress" in names

    def test_server_headers(self):
        found = detect_tech(
            {"Server": "nginx/1.24.0", "X-Powered-By": "PHP/8.1.0"}, ""
        )
        names = [f["technology"] for f in found]
        assert "Nginx" in names
        assert "PHP" in names

    def test_jquery_and_react(self):
        html = '<script src="/js/jquery-3.7.1.min.js"></script><div id="root"></div><script src="/static/js/react-dom.min.js"></script>'
        names = [f["technology"] for f in detect_tech({}, html)]
        assert "jQuery" in names
        assert "React" in names

    def test_empty_input_finds_nothing(self):
        assert detect_tech({}, "") == []

    def test_no_duplicates(self):
        found = detect_tech({}, "wp-content wp-content wp-includes")
        names = [f["technology"] for f in found]
        assert names.count("WordPress") == 1


class TestSpfDmarc:
    def test_spf_strict(self):
        result = parse_spf_record(["v=spf1 include:_spf.google.com -all"])
        assert result["spf"] == "present"
        assert result["ending"] == "-all"
        assert "strict" in result["verdict"]

    def test_spf_dangerous_plus_all(self):
        result = parse_spf_record(["v=spf1 +all"])
        assert "DANGEROUS" in result["verdict"]

    def test_spf_missing(self):
        result = parse_spf_record(["google-site-verification=abc"])
        assert result["spf"] == "missing"

    def test_dmarc_present(self):
        result = parse_dmarc_record(["v=DMARC1; p=reject; rua=mailto:dmarc@example.com; pct=100"])
        assert result["dmarc"] == "present"
        assert result["policy"] == "reject"
        assert "dmarc@example.com" in result["rua"]

    def test_dmarc_missing(self):
        assert parse_dmarc_record([])["dmarc"] == "missing"


class TestWhoisParser:
    SAMPLE = """
Domain Name: EXAMPLE.COM
Registrar: Example Registrar, Inc.
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2030-08-13T04:00:00Z
Updated Date: 2024-01-01T00:00:00Z
Name Server: A.IANA-SERVERS.NET
Name Server: B.IANA-SERVERS.NET
"""

    def test_parses_fields(self):
        parsed = parse_whois(self.SAMPLE)
        assert parsed["registrar"] == "Example Registrar, Inc."
        assert parsed["creation_date"].startswith("1995-08-14")
        assert parsed["expiry_date"].startswith("2030-08-13")
        assert "a.iana-servers.net" in parsed["name_servers"]

    def test_empty_text(self):
        assert parse_whois("") == {}


class TestCorsVerdicts:
    ORIGIN = "https://evil.example.com"

    def test_reflected_origin_with_credentials_is_credentials_risk(self):
        verdict, _ = check_cors(self.ORIGIN, "true", self.ORIGIN)
        assert verdict == "CREDENTIALS CONFIGURATION RISK"

    def test_wildcard_with_credentials_is_credentials_risk(self):
        # Browsers refuse credentialed reads with a wildcard origin,
        # so this is a configuration risk, not a confirmed leak.
        verdict, _ = check_cors("*", "true", self.ORIGIN)
        assert verdict == "CREDENTIALS CONFIGURATION RISK"

    def test_reflected_origin_without_credentials_is_reflected(self):
        verdict, _ = check_cors(self.ORIGIN, None, self.ORIGIN)
        assert verdict == "REFLECTED ORIGIN DETECTED"

    def test_wildcard_without_credentials_is_wildcard(self):
        verdict, _ = check_cors("*", None, self.ORIGIN)
        assert verdict == "WILDCARD ORIGIN DETECTED"

    def test_no_header_is_no_permission_observed(self):
        verdict, _ = check_cors(None, None, self.ORIGIN)
        assert verdict == "NO CORS PERMISSION OBSERVED"

    def test_other_origin_appears_restrictive(self):
        verdict, _ = check_cors("https://good.example.com", None, self.ORIGIN)
        assert verdict == "CONFIGURATION APPEARS RESTRICTIVE"


class TestOpenRedirect:
    def test_external_absolute_url(self):
        assert is_external_redirect("https://evil.example.com/x", "example.com") is True

    def test_same_host_is_not_external(self):
        assert is_external_redirect("https://example.com/home", "example.com") is False

    def test_relative_path_is_not_external(self):
        assert is_external_redirect("/dashboard", "example.com") is False

    def test_protocol_relative_external(self):
        assert is_external_redirect("//evil.example.com/x", "example.com") is True

    def test_empty_location(self):
        assert is_external_redirect(None, "example.com") is False
        assert is_external_redirect("", "example.com") is False


class TestSoft404:
    def test_same_status_length_and_fingerprint_is_soft404(self):
        assert is_soft_404(404, 1000, "abc123", 404, 1010, "abc123") is True

    def test_different_status_is_not_soft404(self):
        assert is_soft_404(404, 1000, "abc123", 200, 1000, "abc123") is False

    def test_different_content_is_not_soft404(self):
        assert is_soft_404(404, 1000, "abc123", 404, 1000, "zzz999") is False

    def test_big_length_difference_is_not_soft404(self):
        assert is_soft_404(404, 1000, "abc123", 404, 5000, "abc123") is False


class TestWildcardIp:
    def test_ip_in_wildcard_set(self):
        assert is_wildcard_ip("1.2.3.4", {"1.2.3.4", "5.6.7.8"}) is True

    def test_ip_not_in_set(self):
        assert is_wildcard_ip("9.9.9.9", {"1.2.3.4"}) is False
        assert is_wildcard_ip(None, {"1.2.3.4"}) is False


class TestBasicPhoneParser:
    def test_valid_bangladesh_number(self):
        result = parse_phone_basic("+8801712345678")
        assert result["valid"] == "yes"
        assert "Bangladesh" in result["country"]
        assert "Grameenphone" in result["operator"]

    def test_valid_other_country(self):
        result = parse_phone_basic("+442071234567")
        assert result["valid"] == "yes"
        assert "United Kingdom" in result["country"]

    def test_invalid_number(self):
        assert parse_phone_basic("abc")["valid"] == "no"
        assert parse_phone_basic("+")["valid"] == "no"
        assert parse_phone_basic("")["valid"] == "no"
