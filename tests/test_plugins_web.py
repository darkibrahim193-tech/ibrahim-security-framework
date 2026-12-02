"""Tests for the Web Tools plugins (isf/plugins/web.py).

Covers the v5.0.2 changes: URL Scanner and Admin Finder now fetch
through ``safe_fetch`` (SSRF protection), the subdomain finder caps
custom wordlists, and SSL expiry parsing is locale-independent.
All network access is mocked.
"""

import socket
import ssl

import pytest

from isf.core.utils import SSRFBlockedError
from isf.plugins.web import (
    MAX_WORDLIST_WORDS,
    is_soft_404,
    run_admin_finder,
    run_ssl_info,
    run_subdomain_finder,
    run_url_scan,
)
from tests.conftest import FakeResponse, make_ctx


# --- URL Scanner ------------------------------------------------------------


def _ok_response(url="https://example.com/", status=200, headers=None, text="hello"):
    return FakeResponse(status_code=status, headers=headers, text=text, url=url)


def test_url_scan_up(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.web.safe_fetch",
        lambda session, url, **kw: _ok_response(url=url, headers={"Server": "nginx"}),
    )
    ctx = make_ctx(target="https://example.com")
    result = run_url_scan(ctx)
    assert result is not None
    assert result.rows[1]["value"] == "UP"
    assert result.rows[2]["value"] == "200 OK"
    assert result.rows[5]["value"] == "nginx"
    assert "UP - Status 200" in result.summary


def test_url_scan_error_status(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.web.safe_fetch",
        lambda session, url, **kw: _ok_response(url=url, status=500, text="error"),
    )
    ctx = make_ctx(target="https://example.com")
    result = run_url_scan(ctx)
    assert result.rows[1]["value"] == "Responding with error"
    assert "500" in result.summary


def test_url_scan_blocked_by_ssrf(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        raise SSRFBlockedError("IP address 10.0.0.5 is not a public address.")

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    ctx = make_ctx(target="http://10.0.0.5/")
    result = run_url_scan(ctx)
    assert result is not None
    assert result.rows[1]["value"].startswith("BLOCKED")
    assert result.summary.startswith("BLOCKED")


def test_url_scan_connection_error(monkeypatch):
    import requests

    def fake_fetch(session, url, **kwargs):
        raise requests.exceptions.ConnectionError("refused")

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    ctx = make_ctx(target="https://example.com")
    result = run_url_scan(ctx)
    assert result.rows[1]["value"] == "DOWN - could not connect"


# --- Admin Finder ------------------------------------------------------------


def _admin_fetch(session, url, **kwargs):
    """Baseline is a 200 soft-404 page; /admin is a real hit;
    /wp-admin returns the same soft-404 body and must be filtered."""
    if "isf-random-" in url:
        return FakeResponse(status_code=200, text="page not found", url=url)
    if url.endswith("/admin"):
        return FakeResponse(status_code=200, text="Admin Login", url=url)
    if url.endswith("/wp-admin"):
        # Same status, length and body as the baseline -> soft-404.
        return FakeResponse(status_code=200, text="page not found", url=url)
    return FakeResponse(status_code=404, text="page not found", url=url)


def test_admin_finder_finds_admin_panel(monkeypatch):
    monkeypatch.setattr("isf.plugins.web.safe_fetch", _admin_fetch)
    ctx = make_ctx(target="https://example.com")
    result = run_admin_finder(ctx)
    assert result is not None
    assert result.extra["found"] == 1
    assert result.extra["checked"] > 0
    assert any(row["label"] == "/admin" for row in result.rows)


def test_admin_finder_blocked_by_ssrf(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        raise SSRFBlockedError("IP address 192.168.1.1 is not a public address.")

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    ctx = make_ctx(target="http://192.168.1.1/")
    assert run_admin_finder(ctx) is None


def test_is_soft_404():
    from isf.plugins.web import _fingerprint

    body = b"page not found"
    fp = _fingerprint(body)
    # Same status, length and fingerprint as the baseline -> soft-404.
    assert is_soft_404(200, len(body), fp, 200, len(body), fp) is True
    # A 200 with a different body is a real hit.
    assert is_soft_404(200, len(body), fp, 200, 500, _fingerprint(b"Admin Login")) is False
    # A different status is never a soft-404, even with the same body
    # (a 403 on an admin path is a meaningful finding, not a 404 page).
    assert is_soft_404(404, len(body), fp, 403, len(body), fp) is False
    # Same status and length as baseline -> soft-404.
    assert is_soft_404(404, len(body), fp, 404, len(body), fp) is True


# --- Subdomain Finder ---------------------------------------------------------


def test_subdomain_finder_crtsh_and_wordlist(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        assert "crt.sh" in url
        assert "example.com" in url
        return FakeResponse(
            text='[{"name_value": "www.example.com"}, {"name_value": "*.api.example.com"}]',
            url=url,
        )

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)

    def fake_resolve(host):
        # Random wildcard probes must not resolve; only www + api do.
        if host.startswith("www.example.com"):
            return "93.184.216.34"
        if host.startswith("api.example.com"):
            return "93.184.216.35"
        return None

    monkeypatch.setattr("isf.plugins.web.resolve_host", fake_resolve)
    ctx = make_ctx(target="example.com")
    result = run_subdomain_finder(ctx)
    assert result is not None
    subs = {row["subdomain"]: row for row in result.rows}
    assert "www.example.com" in subs
    assert subs["www.example.com"]["ip"] == "93.184.216.34"
    assert subs["www.example.com"]["source"] == "crt.sh + wordlist"
    assert "api.example.com" in subs
    assert result.extra["wildcard"] == []


def test_subdomain_finder_wordlist_cap(tmp_path, monkeypatch):
    """A custom wordlist larger than 10,000 words is capped, not read whole."""
    wordlist = tmp_path / "big.txt"
    wordlist.write_text("\n".join("w{:05d}".format(i) for i in range(10001)))
    monkeypatch.setattr(
        "isf.plugins.web.safe_fetch",
        lambda session, url, **kw: FakeResponse(text="[]", url=url),
    )
    monkeypatch.setattr("isf.plugins.web.resolve_host", lambda host: None)
    ctx = make_ctx(target="example.com", options={"wordlist": str(wordlist)})
    result = run_subdomain_finder(ctx)
    assert result is not None
    assert result.rows == []
    output = ctx.console.file.getvalue()
    assert "capped at {} words".format(MAX_WORDLIST_WORDS) in output


def test_subdomain_finder_crtsh_blocked_continues(monkeypatch):
    """If crt.sh is blocked by SSRF protection the wordlist still runs."""

    def fake_fetch(session, url, **kwargs):
        raise SSRFBlockedError("crt.sh is not a public address.")

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    monkeypatch.setattr(
        "isf.plugins.web.resolve_host",
        lambda host: "93.184.216.34" if host == "www.example.com" else None,
    )
    ctx = make_ctx(target="example.com")
    result = run_subdomain_finder(ctx)
    assert result is not None
    assert any(row["subdomain"] == "www.example.com" for row in result.rows)
    assert "blocked by SSRF protection" in ctx.console.file.getvalue()


# --- SSL Info -----------------------------------------------------------------


class _FakeSecureSocket:
    def __init__(self, cert):
        self._cert = cert

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getpeercert(self):
        return self._cert


class _FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeContext:
    def __init__(self, cert):
        self._cert = cert

    def wrap_socket(self, sock, server_hostname=None):
        return _FakeSecureSocket(self._cert)


def test_ssl_info_valid_certificate(monkeypatch):
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "DigiCert Inc"),),),
        "notBefore": "Jan  1 00:00:00 2025 GMT",
        "notAfter": "Dec  1 12:00:00 2030 GMT",
        "subjectAltName": (("DNS", "example.com"), ("DNS", "www.example.com")),
    }
    monkeypatch.setattr(
        "isf.plugins.web.socket.create_connection",
        lambda addr, timeout=None: _FakeSocket(),
    )
    monkeypatch.setattr(
        "isf.plugins.web.ssl.create_default_context",
        lambda: _FakeContext(cert),
    )
    ctx = make_ctx(target="example.com")
    result = run_ssl_info(ctx)
    assert result is not None
    assert result.rows[0]["value"] == "example.com"
    assert result.rows[1]["value"] == "DigiCert Inc"
    assert "Valid for" in result.rows[4]["value"]
    assert "www.example.com" in result.rows[5]["value"]


def test_ssl_info_expired_certificate(monkeypatch):
    cert = {
        "subject": ((("commonName", "old.example.com"),),),
        "issuer": ((("commonName", "Old CA"),),),
        "notBefore": "Jan  1 00:00:00 2020 GMT",
        "notAfter": "Jan  1 00:00:00 2021 GMT",
    }
    monkeypatch.setattr(
        "isf.plugins.web.socket.create_connection",
        lambda addr, timeout=None: _FakeSocket(),
    )
    monkeypatch.setattr(
        "isf.plugins.web.ssl.create_default_context",
        lambda: _FakeContext(cert),
    )
    ctx = make_ctx(target="old.example.com")
    result = run_ssl_info(ctx)
    assert result is not None
    assert "EXPIRED" in result.rows[4]["value"]


def test_ssl_info_unresolvable_domain(monkeypatch):
    def fail_connect(addr, timeout=None):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr("isf.plugins.web.socket.create_connection", fail_connect)
    ctx = make_ctx(target="nonexistent.invalid")
    assert run_ssl_info(ctx) is None
