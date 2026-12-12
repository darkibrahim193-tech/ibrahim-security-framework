"""Tests for ISF v8.0.0 Phase 1 core hardening.

Covers: strict domain/host validation, pinned host resolution for
socket tools (SSL/WHOIS), fixed-host API calls routed through the
SSRF guard, Rich markup escaping on user/server-controlled output,
the unified finding schema in reports, CORS false-positive fixes,
WHOIS reply capping, and IPv6 port checks. All network access is
mocked or loopback-only.
"""

import io
import json
import socket

import pytest
from rich.console import Console

from isf.core.report import (
    ToolResult,
    make_finding,
    normalize_finding,
    render_html,
    render_json,
    render_txt,
)
from isf.core.utils import (
    DNSResolutionError,
    SSRFBlockedError,
    escape_markup,
    is_valid_host,
    resolve_and_validate_host,
    validate_domain,
    validate_host,
)
from isf.plugins import ToolContext
from isf.plugins.network import _check_port, grade_headers, run_dns_lookup
from isf.plugins.new_tools import (
    WHOIS_MAX_BYTES,
    _whois_query,
    check_cors,
    detect_tech,
    run_whois,
)
from isf.plugins.sqli_engine import assess_url
from isf.plugins.web import run_ssl_info
from tests.conftest import FakeResponse, make_ctx


def _mock_dns(monkeypatch, ips):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (list(ips), "" if ips else "NXDOMAIN"),
    )


# ---------------------------------------------------------------------------
# Domain / host validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad", [
    "example.com\r\nEVIL QUERY",   # WHOIS query-line injection
    "example.com\n127.0.0.1",
    "exa mple.com",
    "example.com;id",
    "a..b",
    ".example.com",
    "-example.com",
    "example-.com",
    "under_score.com",
    "127.0.0.1",                   # an IP is not a domain
    "999.999.999.999",
    "a" * 64 + ".com",             # label too long
    "",
    "   ",
])
def test_validate_domain_rejects_malformed(bad):
    with pytest.raises(ValueError):
        validate_domain(bad)


@pytest.mark.parametrize("raw,expected", [
    ("example.com", "example.com"),
    ("EXAMPLE.COM.", "example.com"),
    ("https://Example.COM:443/path?x=1", "example.com"),
    ("https://user:pass@example.com:443/x", "example.com"),
    ("sub.example.co.uk", "sub.example.co.uk"),
])
def test_validate_domain_accepts_and_normalises(raw, expected):
    assert validate_domain(raw) == expected


def test_validate_domain_idna_encodes():
    assert validate_domain("বাংলা.example").startswith("xn--")


@pytest.mark.parametrize("bad", [
    "a..b", ".example.com", "999.999.999.999", "127.1", "2130706433",
    "0x7f000001", "-example.com", "example-.com", "a" * 64 + ".com",
    "exa mple.com", "example.com;id", "[example.com]",
])
def test_is_valid_host_rejects_malformed(bad):
    assert is_valid_host(bad) is False


@pytest.mark.parametrize("good", [
    "example.com", "sub.example.com", "192.168.1.1", "localhost",
    "::1", "[::1]", "under_score.local", "example.com.",
])
def test_is_valid_host_accepts(good):
    assert is_valid_host(good) is True


def test_validate_host_unbrackets_ipv6():
    assert validate_host("[::1]") == "::1"
    assert validate_host(" example.com. ") == "example.com"


# ---------------------------------------------------------------------------
# Pinned host resolution (socket tools)
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("host", ["127.0.0.1", "10.0.0.5", "169.254.169.254",
                                  "localhost", "metadata.google.internal",
                                  "2130706433", "127.1"])
def test_resolve_and_validate_host_blocks_non_public(host, monkeypatch):
    _mock_dns(monkeypatch, ["93.184.216.34"])
    with pytest.raises(SSRFBlockedError):
        resolve_and_validate_host(host)


def test_resolve_and_validate_host_blocks_private_dns_answer(monkeypatch):
    _mock_dns(monkeypatch, ["93.184.216.34", "10.0.0.5"])
    with pytest.raises(SSRFBlockedError):
        resolve_and_validate_host("rebind.example.com")


def test_resolve_and_validate_host_pins_public_ips(monkeypatch):
    _mock_dns(monkeypatch, ["93.184.216.34", "93.184.216.34"])
    host, ips = resolve_and_validate_host("Example.COM.")
    assert host == "example.com"
    assert ips == ["93.184.216.34"]


def test_resolve_and_validate_host_dns_failure_is_not_a_block(monkeypatch):
    _mock_dns(monkeypatch, [])
    with pytest.raises(DNSResolutionError):
        resolve_and_validate_host("nope.example.com")


def test_resolve_and_validate_host_allow_private():
    host, ips = resolve_and_validate_host("127.0.0.1", allow_private=True)
    assert (host, ips) == ("127.0.0.1", ["127.0.0.1"])


def test_ssl_info_private_target_never_connects(monkeypatch):
    def forbidden(addr, timeout=None):
        raise AssertionError("must not connect to a private target")

    monkeypatch.setattr("isf.plugins.web.socket.create_connection", forbidden)
    assert run_ssl_info(make_ctx(target="127.0.0.1")) is None
    assert run_ssl_info(make_ctx(target="localhost")) is None


def test_dns_lookup_invalid_domain_never_resolves(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("resolver must not be built for bad input")

    monkeypatch.setattr("isf.plugins.network.make_resolver", forbidden)
    assert run_dns_lookup(make_ctx(target="example.com\r\nEVIL")) is None
    assert run_dns_lookup(make_ctx(target="exa mple.com")) is None


def test_whois_invalid_domain_never_queries(monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("WHOIS must not be queried for bad input")

    monkeypatch.setattr("isf.plugins.new_tools._whois_query", forbidden)
    assert run_whois(make_ctx(target="example.com\r\nEVIL")) is None


def test_whois_query_refuses_crlf_injection():
    with pytest.raises(ValueError):
        _whois_query("whois.iana.org", "example.com\r\nEVIL")


def test_whois_reply_is_capped(monkeypatch):
    class _EndlessSocket:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def sendall(self, data):
            pass

        def settimeout(self, value):
            pass

        def recv(self, size):
            return b"x" * size  # never closes, never ends

    _mock_dns(monkeypatch, ["93.184.216.34"])
    monkeypatch.setattr(
        "isf.plugins.new_tools.socket.create_connection",
        lambda addr, timeout=None: _EndlessSocket(),
    )
    reply = _whois_query("whois.iana.org", "example.com", timeout=5)
    assert len(reply.encode()) == WHOIS_MAX_BYTES


# ---------------------------------------------------------------------------
# Fixed-host APIs go through the SSRF guard
# ---------------------------------------------------------------------------

def test_query_nvd_blocked_when_dns_is_private(monkeypatch):
    from isf.plugins.ethical_tools import query_nvd

    _mock_dns(monkeypatch, ["10.0.0.5"])

    class _Session:
        def get(self, url, **kwargs):
            raise AssertionError("transport must not run when blocked")

    assert query_nvd(_Session(), "jQuery", "3.7.1") == ([], "unavailable")


def test_username_platform_blocked_when_dns_is_private(monkeypatch):
    from isf.plugins.ethical_tools import check_username_platform

    _mock_dns(monkeypatch, ["10.0.0.5"])

    class _Session:
        def get(self, url, **kwargs):
            raise AssertionError("transport must not run when blocked")

    result, _detail = check_username_platform(
        _Session(), "GitHub", "https://api.github.com/users/octocat", "api")
    assert result == "unknown"


def test_mac_lookup_blocked_when_dns_is_private(monkeypatch):
    from isf.plugins.security import run_mac_lookup

    _mock_dns(monkeypatch, ["10.0.0.5"])
    result = run_mac_lookup(make_ctx(target="00:1A:2B:3C:4D:5E"))
    assert result is not None
    assert "unreachable" in result.rows[2]["value"]


def test_get_public_ip_blocked_services_return_none(monkeypatch):
    from isf.core.utils import get_public_ip

    _mock_dns(monkeypatch, ["10.0.0.5"])
    assert get_public_ip(timeout=1) is None


# ---------------------------------------------------------------------------
# Markup escaping (exception paths must not crash on untrusted text)
# ---------------------------------------------------------------------------

def test_escape_markup_neutralises_rich_tags():
    console = Console(file=io.StringIO(), force_terminal=False, width=100)
    console.print("[red][!] Error: {}[/red]".format(
        escape_markup("bad [/foo] [red]boom")))
    out = console.file.getvalue()
    assert "[/foo]" in out and "[red]boom" in out


def test_authorization_gate_survives_markup_target(monkeypatch):
    ctx = ToolContext(
        console=Console(file=io.StringIO(), force_terminal=False, width=100),
        config={}, interactive=True)
    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    assert ctx.require_authorization("evil[/foo].example") is True
    assert "evil[/foo].example" in ctx.console.file.getvalue()


def test_cli_tool_error_with_markup_does_not_crash(monkeypatch, capsys):
    import argparse

    from isf.main import run_tool_cli
    from isf.plugins import Plugin

    def boom(ctx):
        raise RuntimeError("failed for [/foo] target")

    plugin = Plugin("boom", "Boom", "System Info", "test", boom)
    args = argparse.Namespace(
        authorize=True, ports=None, top100=False, top1000=False,
        banner=False, wordlist=None, http_check=False, hash_value=None,
        token=None, text=None, mode=None, length=None, keyword=None,
        allow_private=False, cafile=None, connect_timeout=None,
        read_timeout=None, file=None, ioc_file=None, quarantine_dir=None,
        max_params=None, max_requests=None, target=None,
        json=False, html=False, txt=False)
    assert run_tool_cli(plugin, args, {}) == 1
    assert "[/foo]" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# Unified finding schema
# ---------------------------------------------------------------------------

def test_make_finding_normalises_and_clamps():
    finding = make_finding("T", severity="HIGH", confidence=140,
                           evidence="e", remediation="r", cwe="CWE-79",
                           status="potential_candidate")
    assert finding["severity"] == "high"
    assert finding["confidence"] == 100
    assert finding["cwe"] == "CWE-79"
    assert make_finding("T", severity="bogus")["severity"] == "info"
    assert make_finding("T", confidence="x")["confidence"] == 50


def test_normalize_finding_fills_from_legacy_keys():
    finding = normalize_finding(
        {"header": "CSP", "detail": "missing", "fix": "add it",
         "finding_status": "configuration"})
    assert finding["title"] == "CSP"
    assert finding["evidence"] == "missing"
    assert finding["remediation"] == "add it"
    assert finding["status"] == "configuration"


def test_tool_result_findings_in_all_formats():
    result = ToolResult(
        "cors-check", "CORS", "https://example.com",
        [{"label": "Verdict", "value": "RISKY"}], "summary", {},
        findings=[make_finding(
            "CORS misconfiguration", severity="medium", confidence=70,
            evidence="ACAO: *", remediation="Restrict origins",
            cwe="CWE-942", status="configuration")])
    data = json.loads(render_json(result))
    assert data["findings"][0]["title"] == "CORS misconfiguration"
    assert data["findings"][0]["cwe"] == "CWE-942"
    assert "CORS misconfiguration" in render_txt(result)
    assert "CORS misconfiguration" in render_html(result)
    # Existing keys are untouched (extend, don't break).
    assert data["results"][0]["value"] == "RISKY"
    assert data["version"] == "8.0.0"


def test_json_report_survives_bytes_and_set_cells():
    result = ToolResult("t", "T", "", [{"label": "b", "value": b"\x01"}],
                        "", {"ports": {80, 443}})
    json.loads(render_json(result))  # must not raise


def test_header_findings_carry_schema_and_configuration_status():
    _score, _grade, findings = grade_headers({}, is_https=True)
    missing = [f for f in findings if f["status"] == "missing"]
    assert missing
    for finding in missing:
        assert finding["finding_status"] == "configuration"
        assert finding["confidence"] == 95
        assert finding["evidence"]
        assert finding["remediation"]
        assert finding["severity"] in ("low", "medium")
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["cwe"] == "CWE-79"


def test_sqli_finding_carries_schema():
    def error_get(session, url, timeout=None, allow_private=False):
        if "%27" in url or "'" in url:
            return FakeResponse(
                status_code=200,
                text="You have an error in your SQL syntax", url=url)
        return FakeResponse(status_code=200, text="results page", url=url)

    result = assess_url("https://example.com/search?q=1", mode="sqli",
                        get_fn=error_get)
    assert result["findings"]
    finding = result["findings"][0]
    assert finding["result"] == "POTENTIAL CANDIDATE"
    assert finding["status"] == "potential_candidate"
    assert finding["cwe"] == "CWE-89"
    assert finding["title"]
    assert finding["remediation"]
    assert finding["confidence"] > 0
    assert finding["evidence"]


# ---------------------------------------------------------------------------
# False-positive reduction
# ---------------------------------------------------------------------------

def test_cors_null_origin_with_credentials_is_credentials_risk():
    verdict, _ = check_cors("null", "true", "https://evil.example.com")
    assert verdict == "CREDENTIALS CONFIGURATION RISK"


def test_cors_wildcard_with_credentials_is_credentials_risk():
    verdict, explanation = check_cors("*", "true", "https://evil.example.com")
    assert verdict == "CREDENTIALS CONFIGURATION RISK"
    assert "Browsers refuse credentialed reads" in explanation


def test_detect_tech_confidence_reflects_evidence_strength():
    weak = detect_tech({}, "<p>We love laravel and django</p>")
    assert weak and all(item["confidence"] == 45 for item in weak)
    strong = detect_tech({"Server": "nginx"}, "")
    assert strong[0]["technology"] == "Nginx"
    assert strong[0]["confidence"] == 85


# ---------------------------------------------------------------------------
# IPv6 port checks
# ---------------------------------------------------------------------------

def test_check_port_ipv6_loopback_open():
    server = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    try:
        server.bind(("::1", 0))
    except OSError:
        pytest.skip("IPv6 loopback unavailable in this sandbox")
    server.listen(1)
    port = server.getsockname()[1]
    try:
        result = _check_port(("::1", port, False))
    finally:
        server.close()
    assert result["state"] == "open"
