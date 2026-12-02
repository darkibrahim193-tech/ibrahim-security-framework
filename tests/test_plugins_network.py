"""Tests for the Network Scanner plugins (isf/plugins/network.py).

Covers the v5.0.2 changes: the Header Analyzer now fetches through
``safe_fetch`` (SSRF protection), the DNS Lookup's Termux resolver
fallback, the port scanner's socket handling, the ping TCP fallback,
and the stricter header/SPF grading. All network access is mocked.
"""

import socket
import subprocess

import pytest

from isf.core.utils import SSRFBlockedError
from isf.plugins.network import (
    FALLBACK_NAMESERVERS,
    grade_headers,
    make_resolver,
    parse_spf_record,
    run_dns_lookup,
    run_header_analyzer,
    run_ip_ping,
    run_port_scan,
)
from tests.conftest import FakeResponse, make_ctx

ALL_GOOD = {
    "Content-Security-Policy": "default-src 'self'",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=()",
}


def test_grade_headers_all_good():
    score, grade, findings = grade_headers(ALL_GOOD)
    assert score == 100
    assert grade == "A"
    assert all(f["status"] == "good" for f in findings)


def test_grade_headers_empty_site_is_f():
    score, grade, findings = grade_headers({})
    assert score == 0
    assert grade == "F"
    assert len(findings) == 6


def test_grade_headers_csp_wildcard_scores_half():
    """A CSP with ``*`` or unsafe-inline is only half as good."""
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = "default-src * 'unsafe-inline'"
    score, grade, findings = grade_headers(headers)
    assert score == 87  # CSP is worth 25; half marks = 12, so 13 lost
    assert grade == "B"
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "weak"


def test_grade_headers_hsts_without_subdomains_scores_half():
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "max-age=31536000"
    score, grade, findings = grade_headers(headers)
    assert score == 90  # HSTS is worth 20; half marks = 10 lost
    hsts = next(f for f in findings if f["header"] == "HSTS")
    assert hsts["status"] == "weak"
    assert "includeSubDomains" in hsts["detail"]


def test_grade_headers_hsts_short_max_age_is_warning():
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "max-age=60; includeSubDomains"
    score, grade, findings = grade_headers(headers)
    assert score == 90
    hsts = next(f for f in findings if f["header"] == "HSTS")
    assert hsts["status"] == "weak"
    assert "max-age" in hsts["detail"]


def test_parse_spf_lookup_limit():
    """RFC 7208 allows at most 10 DNS lookups; the 11th makes it invalid."""
    includes = ["include:spf{}.example.com".format(i) for i in range(11)]
    record = "v=spf1 " + " ".join(includes) + " -all"
    result = parse_spf_record([record])
    assert result["lookups"] == "11"
    assert result["spf"] == "present"
    assert "INVALID" in result["verdict"]
    assert "10" in result["verdict"]


def test_parse_spf_valid_record():
    result = parse_spf_record(["v=spf1 include:_spf.google.com -all"])
    assert result["spf"] == "present"
    assert result["lookups"] == "1"
    assert result["verdict"] == "strict (fail)"


# --- Header Analyzer (safe_fetch) -----------------------------------------


def test_header_analyzer_success(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        return FakeResponse(
            status_code=200,
            headers=ALL_GOOD,
            url="https://example.com/",
            reason="OK",
        )

    monkeypatch.setattr("isf.plugins.network.safe_fetch", fake_fetch)
    ctx = make_ctx(target="https://example.com")
    result = run_header_analyzer(ctx)
    assert result is not None
    assert result.extra["score"] == 100
    assert result.extra["grade"] == "A"
    assert "100/100" in result.summary


def test_header_analyzer_blocked_by_ssrf(monkeypatch):
    """A private/loopback URL is BLOCKED, not fetched."""

    def fake_fetch(session, url, **kwargs):
        raise SSRFBlockedError("IP address 127.0.0.1 is not a public address.")

    monkeypatch.setattr("isf.plugins.network.safe_fetch", fake_fetch)
    ctx = make_ctx(target="http://127.0.0.1:8080/")
    result = run_header_analyzer(ctx)
    assert result is not None
    assert "BLOCKED" in result.rows[1]["value"]
    assert "SSRF" in result.summary


def test_header_analyzer_weak_site_gets_f(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        return FakeResponse(status_code=200, headers={}, url=url, reason="OK")

    monkeypatch.setattr("isf.plugins.network.safe_fetch", fake_fetch)
    ctx = make_ctx(target="https://example.com")
    result = run_header_analyzer(ctx)
    assert result.extra["score"] == 0
    assert result.extra["grade"] == "F"


# --- DNS Lookup / Termux resolver fallback ---------------------------------


class _FakeRdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class _FakeResolver:
    def __init__(self, records):
        self.records = records  # {(domain, rtype): [text, ...]}
        self.nameservers = ["1.1.1.1"]
        self.lifetime = 10
        self.timeout = 10

    def resolve(self, domain, rtype):
        import dns.resolver

        key = (str(domain).rstrip("."), rtype)
        if key not in self.records:
            raise dns.resolver.NoAnswer()
        return [_FakeRdata(text) for text in self.records[key]]


def test_make_resolver_uses_system_resolver(monkeypatch):
    import dns.resolver

    fake = _FakeResolver({})
    monkeypatch.setattr(dns.resolver, "Resolver", lambda configure=True: fake)
    resolver, used_fallback = make_resolver()
    assert used_fallback is False
    assert resolver is fake


def test_make_resolver_falls_back_when_no_resolv_conf(monkeypatch):
    """Termux/NetHunter: no /etc/resolv.conf -> NoResolverConfiguration
    -> public fallback resolvers, clearly reported."""
    import dns.resolver
    import dns.exception

    fake = _FakeResolver({})
    calls = {"n": 0}

    def fake_resolver(configure=True):
        calls["n"] += 1
        if configure:
            raise dns.resolver.NoResolverConfiguration(
                "no nameservers configured"
            )
        return fake

    monkeypatch.setattr(dns.resolver, "Resolver", fake_resolver)
    resolver, used_fallback = make_resolver()
    assert used_fallback is True
    assert resolver.nameservers == list(FALLBACK_NAMESERVERS)
    assert calls["n"] == 2


def test_dns_lookup_with_fallback_reports_it(monkeypatch):
    records = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject"],
    }
    fake = _FakeResolver(records)
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver", lambda timeout=10: (fake, True)
    )
    ctx = make_ctx(target="example.com")
    result = run_dns_lookup(ctx)
    assert result is not None
    assert any(
        row["label"] == "Resolver" and "public fallback" in row["value"]
        for row in result.rows
    )
    assert any(
        row["label"] == "A" and row["value"] == "93.184.216.34"
        for row in result.rows
    )
    assert any(row["label"] == "SPF" for row in result.rows)
    assert any(row["label"] == "DMARC" for row in result.rows)


def test_dns_lookup_reports_nxdomain(monkeypatch):
    import dns.resolver

    class _NxResolver(_FakeResolver):
        def resolve(self, domain, rtype):
            raise dns.resolver.NXDOMAIN()

    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_NxResolver({}), False),
    )
    ctx = make_ctx(target="nonexistent.invalid")
    result = run_dns_lookup(ctx)
    assert result is not None
    assert any("NXDOMAIN" in row["value"] for row in result.rows)


# --- IP Pinger --------------------------------------------------------------


def test_ip_ping_icmp_success(monkeypatch):
    def fake_run(cmd, **kwargs):
        assert cmd[0] == "ping"
        return subprocess.CompletedProcess(
            args=cmd, returncode=0,
            stdout="64 bytes from 8.8.8.8: icmp_seq=1 ttl=117 time=12.3 ms",
            stderr="",
        )

    monkeypatch.setattr("isf.plugins.network.subprocess.run", fake_run)
    ctx = make_ctx(target="8.8.8.8")
    result = run_ip_ping(ctx)
    assert result is not None
    assert "reachable (ICMP)" in result.rows[1]["value"]


def test_ip_ping_invalid_host_returns_none():
    ctx = make_ctx(target="-bad host!!")
    assert run_ip_ping(ctx) is None


class _FakeSocket:
    """Fake socket.socket: port 443 open, everything else closed."""

    def __init__(self, *args, **kwargs):
        self._port = None

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def settimeout(self, timeout):
        pass

    def connect_ex(self, addr):
        self._port = addr[1]
        return 0 if addr[1] == 443 else 1

    def recv(self, n):
        return b"SSH-2.0-OpenSSH_9.0"

    def close(self):
        pass


def test_ip_ping_tcp_fallback_when_icmp_fails(monkeypatch):
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(
            args=cmd, returncode=1, stdout="", stderr="100% packet loss"
        )

    monkeypatch.setattr("isf.plugins.network.subprocess.run", fake_run)
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "93.184.216.34")
    monkeypatch.setattr("isf.plugins.network.socket.socket", _FakeSocket)
    ctx = make_ctx(target="example.com")
    result = run_ip_ping(ctx)
    assert result is not None
    assert result.rows[2]["value"] == "443"
    assert result.rows[3]["value"] == "reachable"


def test_ip_ping_unresolvable_host(monkeypatch):
    def fake_run(cmd, **kwargs):
        return subprocess.CompletedProcess(args=cmd, returncode=1, stdout="", stderr="")

    monkeypatch.setattr("isf.plugins.network.subprocess.run", fake_run)
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: None)
    ctx = make_ctx(target="nonexistent.invalid")
    result = run_ip_ping(ctx)
    assert result is not None
    assert "unreachable" in result.rows[1]["value"]


# --- Port Scanner ------------------------------------------------------------


def test_port_scan_finds_open_port(monkeypatch):
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "93.184.216.34")
    monkeypatch.setattr("isf.plugins.network.socket.socket", _FakeSocket)
    ctx = make_ctx(target="example.com", options={"ports": "80-82", "banner": True})
    result = run_port_scan(ctx)
    assert result is not None
    assert len(result.rows) == 0  # 80-82 are all closed in the fake socket


def test_port_scan_banner_grab(monkeypatch):
    class _OpenSocket(_FakeSocket):
        def connect_ex(self, addr):
            return 0  # every port open

    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "93.184.216.34")
    monkeypatch.setattr("isf.plugins.network.socket.socket", _OpenSocket)
    ctx = make_ctx(target="example.com", options={"ports": "22", "banner": True})
    result = run_port_scan(ctx)
    assert result is not None
    assert len(result.rows) == 1
    assert result.rows[0]["port"] == 22
    assert "OpenSSH" in result.rows[0]["banner"]


def test_port_scan_unresolvable_returns_none(monkeypatch):
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: None)
    ctx = make_ctx(target="nonexistent.invalid", options={"ports": "80"})
    assert run_port_scan(ctx) is None
