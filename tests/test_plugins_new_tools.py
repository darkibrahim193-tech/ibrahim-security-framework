"""Tests for the new-tools plugins (isf/plugins/new_tools.py).

Covers the v5.0.2 changes: WHOIS referral validation and the removal
of the raw reply from reports, case-insensitive CORS verdicts with
the ``null`` origin flagged, open-redirect detection for schemeless
and userinfo locations, and safe_fetch use in all three fetchers.
All network access is mocked.
"""

import pytest

from isf.core.utils import SSRFBlockedError
from isf.plugins.new_tools import (
    REDIRECT_PARAMS,
    REDIRECT_PAYLOADS,
    WHOIS_TLD_SERVERS,
    _valid_whois_server,
    check_cors,
    detect_tech,
    is_external_redirect,
    parse_whois,
    run_cors_check,
    run_open_redirect,
    run_tech_detect,
    run_whois,
)
from tests.conftest import FakeResponse, make_ctx


# --- WHOIS ------------------------------------------------------------------


def test_parse_whois_extracts_fields():
    text = (
        "Domain Name: EXAMPLE.COM\n"
        "Registrar: Example Registrar, Inc.\n"
        "Creation Date: 1995-08-14T04:00:00Z\n"
        "Registry Expiry Date: 2030-08-13T04:00:00Z\n"
        "Name Server: A.IANA-SERVERS.NET\n"
        "Name Server: B.IANA-SERVERS.NET\n"
    )
    parsed = parse_whois(text)
    assert parsed["registrar"] == "Example Registrar, Inc."
    assert parsed["creation_date"] == "1995-08-14T04:00:00Z"
    assert parsed["expiry_date"] == "2030-08-13T04:00:00Z"
    assert "a.iana-servers.net" in parsed["name_servers"]


def test_valid_whois_server_rejects_literal_ips(monkeypatch):
    assert _valid_whois_server("127.0.0.1") is False
    assert _valid_whois_server("8.8.8.8") is False
    assert _valid_whois_server("localhost") is False
    assert _valid_whois_server("whois; rm -rf /") is False
    assert _valid_whois_server("") is False
    assert _valid_whois_server("whois..example.com") is False


def test_valid_whois_server_accepts_public_hostname(monkeypatch):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )
    assert _valid_whois_server("whois.verisign-grs.com") is True


def test_valid_whois_server_rejects_private_resolution(monkeypatch):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["10.0.0.5"], ""),
    )
    assert _valid_whois_server("whois.internal.example") is False


def _whois_reply(server, domain):
    if server == "whois.iana.org":
        return "domain: EXAMPLE.COM\nwhois: whois.verisign-grs.com\n"
    return (
        "Domain Name: EXAMPLE.COM\n"
        "Registrar: Example Registrar, Inc.\n"
        "Creation Date: 1995-08-14T04:00:00Z\n"
        "Registry Expiry Date: 2030-08-13T04:00:00Z\n"
        "Name Server: A.IANA-SERVERS.NET\n"
    )


def test_whois_follows_valid_referral(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.new_tools._whois_query",
        lambda server, query, timeout=10: _whois_reply(server, query),
    )
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )
    ctx = make_ctx(target="example.com")
    result = run_whois(ctx)
    assert result is not None
    assert any(row["label"] == "WHOIS server" and row["value"] == "whois.verisign-grs.com"
               for row in result.rows)
    assert any(row["label"] == "Registrar" for row in result.rows)
    # The raw WHOIS reply (which can contain registrant PII) is never
    # stored in the report extras.
    assert "raw" not in result.extra


def test_whois_rejects_malicious_referral_uses_tld_server(monkeypatch):
    def fake_query(server, query, timeout=10):
        if server == "whois.iana.org":
            return "domain: EXAMPLE.COM\nwhois: 127.0.0.1\n"
        return "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar, Inc.\n"

    monkeypatch.setattr("isf.plugins.new_tools._whois_query", fake_query)
    ctx = make_ctx(target="example.com")
    result = run_whois(ctx)
    assert result is not None
    # The literal-IP referral is rejected; the .com TLD server is used.
    assert any(row["label"] == "WHOIS server"
               and row["value"] == WHOIS_TLD_SERVERS["com"] for row in result.rows)
    assert "failed validation" in ctx.console.file.getvalue()


def test_whois_bd_tld_server():
    assert WHOIS_TLD_SERVERS["bd"] == "whois.nic.bd"


# --- Technology Detector -----------------------------------------------------


def test_detect_tech_wordpress_and_jquery():
    html = (
        '<link href="/wp-content/themes/x/style.css">'
        '<script src="/wp-includes/js/jquery/jquery.min.js"></script>'
    )
    found = detect_tech({}, html)
    names = [item["technology"] for item in found]
    assert "WordPress" in names
    assert "jQuery" in names


def test_detect_tech_from_headers():
    found = detect_tech({"Server": "nginx/1.24", "X-Powered-By": "PHP/8.2"}, "")
    names = [item["technology"] for item in found]
    assert "Nginx" in names
    assert "PHP" in names


def test_tech_detect_success(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        return FakeResponse(
            status_code=200,
            headers={"Server": "nginx/1.24"},
            text='<script src="/wp-content/x.js"></script>',
            url=url,
        )

    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    ctx = make_ctx(target="https://example.com")
    result = run_tech_detect(ctx)
    assert result is not None
    # Output is the Technology|Category|Version|Confidence|Evidence
    # table (Batch 7); label/value rows are gone on success.
    assert any(row["Technology"] == "WordPress" for row in result.rows)
    assert any(row["Technology"] == "Nginx" for row in result.rows)


def test_tech_detect_blocked_by_ssrf(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        raise SSRFBlockedError("IP address 127.0.0.1 is not a public address.")

    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    ctx = make_ctx(target="http://127.0.0.1/")
    result = run_tech_detect(ctx)
    assert result is not None
    assert "BLOCKED" in result.rows[1]["value"]


# --- CORS ---------------------------------------------------------------------


@pytest.mark.parametrize("acao,acac,expected", [
    ("*", "true", "CREDENTIALS CONFIGURATION RISK"),
    ("https://evil.example.com", "true", "CREDENTIALS CONFIGURATION RISK"),
    ("HTTPS://EVIL.EXAMPLE.COM", "True", "CREDENTIALS CONFIGURATION RISK"),
    ("https://evil.example.com", None, "REFLECTED ORIGIN DETECTED"),
    ("null", None, "POTENTIAL MISCONFIGURATION"),
    ("NULL", "false", "POTENTIAL MISCONFIGURATION"),
    ("*", None, "WILDCARD ORIGIN DETECTED"),
    ("https://other.example.com", None, "CONFIGURATION APPEARS RESTRICTIVE"),
    (None, None, "NO CORS PERMISSION OBSERVED"),
    ("", None, "NO CORS PERMISSION OBSERVED"),
])
def test_check_cors_verdicts(acao, acac, expected):
    verdict, _explanation = check_cors(acao, acac, "https://evil.example.com")
    assert verdict == expected


def test_cors_check_reflected_origin_with_credentials(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        origin = kwargs.get("headers", {}).get("Origin")
        return FakeResponse(
            status_code=200,
            headers={
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
                "Vary": "Origin",
            },
            url=url,
        )

    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    monkeypatch.setattr("isf.plugins.new_tools.safe_options", fake_fetch)
    ctx = make_ctx(target="https://example.com")
    result = run_cors_check(ctx)
    assert result is not None
    assert result.extra["verdict"] == "CREDENTIALS CONFIGURATION RISK"
    assert any(row["Field"] == "Overall Verdict"
               and row["Value"] == "CREDENTIALS CONFIGURATION RISK"
               for row in result.rows)


def test_cors_check_blocked_by_ssrf(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        raise SSRFBlockedError("IP address 10.0.0.5 is not a public address.")

    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    monkeypatch.setattr("isf.plugins.new_tools.safe_options", fake_fetch)
    ctx = make_ctx(target="http://10.0.0.5/")
    result = run_cors_check(ctx)
    assert result is not None
    assert result.extra["verdict"] == "ERROR"
    assert result.extra["probes"][0]["error_class"] == "BLOCKED"


# --- Open Redirect -------------------------------------------------------------


@pytest.mark.parametrize("location,target,expected", [
    ("https://evil.example.com/", "example.com", True),
    ("//evil.example.com/path", "example.com", True),
    ("https:evil.example.com", "example.com", True),   # schemeless, no //
    ("https://evil.example.com@evil.example.com/", "example.com", True),
    ("https://user:pass@evil.example.com/", "example.com", True),
    ("https://evil.example.com@example.com/", "example.com", False),  # userinfo trick
    ("https://example.com/login", "example.com", False),
    ("/dashboard", "example.com", False),
    ("/%2Fevil.example.com", "example.com", False),   # path, not a host
    ("https://example.com:8080/x", "example.com:8080", False),  # same host+port
    (None, "example.com", False),
    ("", "example.com", False),
])
def test_is_external_redirect(location, target, expected):
    assert is_external_redirect(location, target) is expected


def test_open_redirect_detects_vulnerable(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        # Only the //evil.example.com payload for the "next" param redirects.
        if "next=%2F%2Fevil.example.com" in url:
            return FakeResponse(
                status_code=302,
                headers={"Location": "//evil.example.com"},
                url=url,
            )
        return FakeResponse(status_code=200, text="ok", url=url)

    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    ctx = make_ctx(target="https://example.com/login")
    result = run_open_redirect(ctx)
    assert result is not None
    assert result.extra["vulnerable"] >= 1
    assert result.extra["tested"] == len(REDIRECT_PARAMS) * len(REDIRECT_PAYLOADS)
    assert any(row["parameter"] == "next" for row in result.rows)


def test_open_redirect_clean_site(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.new_tools.safe_fetch",
        lambda session, url, **kw: FakeResponse(status_code=200, text="ok", url=url),
    )
    ctx = make_ctx(target="https://example.com/login")
    result = run_open_redirect(ctx)
    assert result is not None
    assert result.extra["vulnerable"] == 0
    assert "No open redirect found" in result.summary
