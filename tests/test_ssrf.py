"""Tests for the centralized SSRF guard in ``isf.core.utils``.

Every network tool in ISF v5.0.2 fetches URLs through ``safe_fetch``.
These tests check the guard itself: which addresses are public, how
redirects and oversized bodies are handled, and that failures are
safe (blocked) rather than silently allowed. All DNS is mocked —
no real network access.
"""

import socket
from datetime import timedelta

import pytest

from isf.core import utils
from isf.core.utils import (
    DNSResolutionError,
    RedirectBlockedError,
    SSRFBlockedError,
    describe_fetch_error,
    is_public_ip,
    is_valid_ipv4,
    resolve_host,
    resolve_hostname,
    safe_fetch,
)

PUBLIC = "93.184.216.34"  # example.com (documentation range would be blocked)


@pytest.mark.parametrize("ip,expected", [
    ("93.184.216.34", True),      # ordinary public IPv4
    ("8.8.8.8", True),            # public DNS
    ("1.1.1.1", True),            # public DNS
    ("127.0.0.1", False),         # loopback
    ("127.53.0.1", False),        # loopback /8
    ("10.0.0.5", False),          # private RFC 1918
    ("172.16.0.1", False),        # private RFC 1918
    ("172.31.255.255", False),    # private RFC 1918
    ("192.168.1.1", False),       # private RFC 1918
    ("169.254.169.254", False),   # link-local (cloud metadata)
    ("169.254.10.20", False),     # link-local
    ("0.0.0.0", False),           # unspecified / software scope
    ("100.64.0.1", False),        # CGNAT shared address space
    ("192.0.0.1", False),         # IETF protocol assignments
    ("192.0.2.1", False),         # TEST-NET-1 documentation
    ("198.51.100.1", False),      # TEST-NET-2 documentation
    ("203.0.113.1", False),       # TEST-NET-3 documentation
    ("224.0.0.1", False),         # multicast
    ("255.255.255.255", False),   # broadcast
    ("::1", False),               # IPv6 loopback
    ("fe80::1", False),           # IPv6 link-local
    ("fd00::1", False),           # IPv6 unique-local
    ("2001:4860:4860::8888", True),  # public IPv6 (Google DNS)
    ("::ffff:127.0.0.1", False),  # IPv4-mapped loopback
    ("::ffff:8.8.8.8", True),      # IPv4-mapped public address (8.8.8.8 is public)
    ("not-an-ip", False),         # unparseable
    ("", False),                  # empty
    (None, False),                # None
    (" 8.8.8.8 ", True),          # surrounding whitespace is trimmed
])
def test_is_public_ip(ip, expected):
    assert is_public_ip(ip) is expected


@pytest.mark.parametrize("ip,expected", [
    ("8.8.8.8", True),
    ("0.0.0.0", True),
    ("255.255.255.255", True),
    ("256.1.1.1", False),         # octet out of range
    ("1.2.3", False),             # too few octets
    ("1.2.3.4.5", False),         # too many octets
    ("01.2.3.4", False),          # leading zero (octal ambiguity)
    ("1.2.3.04", False),          # leading zero
    ("1.2.3.a", False),           # non-numeric
    (" 1.2.3.4 ", True),          # surrounding whitespace is trimmed
    ("", False),
    (None, False),
])
def test_is_valid_ipv4(ip, expected):
    assert is_valid_ipv4(ip) is expected


def test_resolve_hostname_returns_public_ips(monkeypatch):
    def fake_getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.35", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    ips = resolve_hostname("example.com", timeout=2)
    assert ips == ["93.184.216.34", "93.184.216.35"]


def test_resolve_hostname_returns_all_addresses(monkeypatch):
    """resolve_hostname returns the raw address list; filtering of
    non-public addresses happens in _validate_fetch_url (tested via
    safe_fetch's DNS-rebinding test), not here."""

    def fake_getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.1", 443)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert resolve_hostname("example.com", timeout=2) == ["192.168.1.1", "93.184.216.34"]


def test_resolve_hostname_dns_failure_returns_empty(monkeypatch):
    def fake_getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    assert resolve_hostname("nonexistent.invalid", timeout=2) == []


def test_resolve_hostname_timeout_returns_empty(monkeypatch):
    """A DNS lookup slower than the timeout must not block the caller."""
    import time

    def slow_getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
        time.sleep(5)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    start = __import__("time").monotonic()
    result = resolve_hostname("example.com", timeout=0.2)
    elapsed = __import__("time").monotonic() - start
    assert result == []
    assert elapsed < 2.0


class _Session:
    """Fake ``requests.Session`` recording calls and returning canned responses."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if not self.responses:
            raise AssertionError("session.get called with no canned response left: {}".format(url))
        return self.responses.pop(0)


def _public(monkeypatch):
    """Make every DNS lookup return one public IP."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5: ([PUBLIC], ""),
    )


def _response(status=200, headers=None, text="ok", url="https://example.com/"):
    from tests.conftest import FakeResponse

    return FakeResponse(status_code=status, headers=headers, text=text, url=url)


def test_safe_fetch_happy_path(monkeypatch):
    _public(monkeypatch)
    session = _Session([_response(text="hello world")])
    resp = safe_fetch(session, "https://example.com/", timeout=5)
    assert resp.status_code == 200
    assert resp.text == "hello world"
    # A streaming request was made (body read through raw).
    assert session.calls[0][1].get("stream") is True


@pytest.mark.parametrize("url", [
    "http://127.0.0.1/",
    "https://127.0.0.1:8080/admin",
    "http://localhost/",
    "http://localhost:8000/",
    "http://10.0.0.1/",
    "http://192.168.0.1/",
    "http://172.16.0.5/",
    "http://169.254.169.254/latest/meta-data/",
    "http://169.254.169.254/",
    "http://[::1]/",
    "http://[fe80::1]/",
    "http://0.0.0.0/",
    "ftp://example.com/file",
    "file:///etc/passwd",
    "https://",
    "not a url",
    "",
])
def test_safe_fetch_blocks_dangerous_urls(monkeypatch, url):
    _public(monkeypatch)
    session = _Session([_response()])
    with pytest.raises(SSRFBlockedError):
        safe_fetch(session, url, timeout=5)
    assert session.calls == [], "blocked URL must never reach the network"


def test_safe_fetch_blocks_unresolvable_host(monkeypatch):
    """DNS failure is DNS_RESOLUTION_FAILED, never an SSRF policy block."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5: ([], "gaierror: Name or service not known"))
    session = _Session([_response()])
    with pytest.raises(DNSResolutionError) as excinfo:
        safe_fetch(session, "https://nonexistent.invalid/", timeout=5)
    assert excinfo.value.code == "DNS_RESOLUTION_FAILED"
    assert "Could not resolve host" in str(excinfo.value)
    assert "gaierror" in str(excinfo.value)
    assert describe_fetch_error(excinfo.value).startswith(
        "DNS resolution failed:")
    assert session.calls == []


def test_safe_fetch_blocks_dns_rebinding(monkeypatch):
    """A hostname resolving to BOTH a public and a private IP is blocked."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5: ([PUBLIC, "127.0.0.1"], ""),
    )
    session = _Session([_response()])
    with pytest.raises(SSRFBlockedError):
        safe_fetch(session, "https://example.com/", timeout=5)
    assert session.calls == []


def test_safe_fetch_allows_private_with_flag(monkeypatch):
    """--allow-private is the explicit opt-in for local testing."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5: (["127.0.0.1"], ""),
    )
    session = _Session([_response(text="local", url="http://127.0.0.1:8765/")])
    resp = safe_fetch(session, "http://127.0.0.1:8765/", timeout=5, allow_private=True)
    assert resp.status_code == 200
    assert len(session.calls) == 1


def test_safe_fetch_redirect_to_internal_is_blocked(monkeypatch):
    """A 302 to a loopback URL must be blocked, not followed."""
    _public(monkeypatch)
    redirect = _response(
        status=302,
        headers={"Location": "http://127.0.0.1:8080/admin"},
        url="https://example.com/redirect",
    )
    session = _Session([redirect])
    with pytest.raises(RedirectBlockedError) as excinfo:
        safe_fetch(session, "https://example.com/redirect", timeout=5)
    assert excinfo.value.code == "REDIRECT_BLOCKED"
    # The redirect target is rejected during re-validation of its IP.
    assert "127.0.0.1" in str(excinfo.value)
    assert len(session.calls) == 1


def test_safe_fetch_redirect_to_public_is_followed(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=302,
        headers={"Location": "https://example.org/final"},
        url="https://example.com/redirect",
    )
    final = _response(text="final page", url="https://example.org/final")
    session = _Session([redirect, final])
    resp = safe_fetch(session, "https://example.com/redirect", timeout=5)
    assert resp.status_code == 200
    assert resp.text == "final page"
    assert len(session.calls) == 2


def test_safe_fetch_redirect_loop_is_blocked(monkeypatch):
    """More than max_redirects hops is a hard failure, not an infinite loop."""
    _public(monkeypatch)
    hops = [
        _response(status=302, headers={"Location": "https://example.com/{}".format(i)},
                  url="https://example.com/{}".format(i - 1))
        for i in range(1, 8)
    ]
    session = _Session(hops)
    with pytest.raises(RedirectBlockedError) as excinfo:
        safe_fetch(session, "https://example.com/0", timeout=5, max_redirects=5)
    assert "redirect" in str(excinfo.value).lower()
    assert len(session.calls) == 6  # 1 initial + 5 allowed hops


def test_safe_fetch_relative_redirect(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=302,
        headers={"Location": "/next"},
        url="https://example.com/start",
    )
    final = _response(text="next page", url="https://example.com/next")
    session = _Session([redirect, final])
    resp = safe_fetch(session, "https://example.com/start", timeout=5)
    assert resp.text == "next page"


def test_safe_fetch_no_follow_redirects(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=302,
        headers={"Location": "https://example.org/final"},
        url="https://example.com/redirect",
    )
    session = _Session([redirect])
    resp = safe_fetch(session, "https://example.com/redirect", timeout=5,
                      follow_redirects=False)
    assert resp.status_code == 302
    assert len(session.calls) == 1


def test_safe_fetch_body_size_cap(monkeypatch):
    """A 2 MB body is truncated to the 1 MB cap instead of being kept whole."""
    _public(monkeypatch)
    big = "A" * (2 * 1024 * 1024)
    session = _Session([_response(text=big)])
    resp = safe_fetch(session, "https://example.com/big", timeout=5)
    assert len(resp.content) == utils.MAX_RESPONSE_BYTES  # 1,000,000 bytes cap
    assert resp.isf_body_truncated is True


def test_safe_fetch_missing_scheme_is_rejected(monkeypatch):
    _public(monkeypatch)
    session = _Session([_response()])
    with pytest.raises(SSRFBlockedError):
        safe_fetch(session, "example.com/", timeout=5)
    assert session.calls == []


def test_resolve_host_prefers_ipv4(monkeypatch):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname",
        lambda host, timeout=5: ["2001:4860:4860::8888", PUBLIC],
    )
    assert resolve_host("example.com", timeout=5) == PUBLIC


def test_resolve_host_returns_none_when_dns_fails(monkeypatch):
    monkeypatch.setattr("isf.core.utils.resolve_hostname", lambda host, timeout=5: [])
    assert resolve_host("nonexistent.invalid", timeout=5) is None


def test_resolve_host_returns_none_for_empty_host():
    assert resolve_host("", timeout=5) is None
    assert resolve_host(None, timeout=5) is None


def test_resolve_host_honours_timeout(monkeypatch):
    """A slow DNS lookup must return None instead of blocking forever.

    The timeout lives inside ``resolve_hostname`` (ThreadPoolExecutor
    with a real deadline), so this patches the underlying getaddrinfo
    rather than resolve_hostname itself.
    """
    import time

    def slow_getaddrinfo(host, port, family=0, socktype=0, proto=0, flags=0):
        time.sleep(2)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (PUBLIC, 443))]

    monkeypatch.setattr(socket, "getaddrinfo", slow_getaddrinfo)
    start = __import__("time").monotonic()
    result = resolve_host("example.com", timeout=0.1)
    elapsed = __import__("time").monotonic() - start
    assert result is None
    assert elapsed < 1.5


def test_ip_api_lookup_reuses_shared_helper(monkeypatch):
    """ip_api_lookup is the single shared helper for ip-api.com."""
    from tests.conftest import FakeResponse

    captured = {}

    class _FakeSession:
        def get(self, url, **kwargs):
            captured["url"] = url
            captured["kwargs"] = kwargs
            return FakeResponse(
                text='{"success":true,"ip":"8.8.8.8","country":"Bangladesh"}'
            )

    monkeypatch.setattr("isf.core.utils.get_session", lambda **kw: _FakeSession())
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )
    data = utils.ip_api_lookup("8.8.8.8", timeout=5)
    assert data is not None
    assert data["country"] == "Bangladesh"
    # Primary provider is ipwho.is over HTTPS (free tier).
    assert captured["url"] == "https://ipwho.is/8.8.8.8"


def test_ip_api_lookup_failure_returns_none(monkeypatch):
    class _FailingSession:
        def get(self, url, **kwargs):
            raise utils.requests.RequestException("offline")

    monkeypatch.setattr("isf.core.utils.get_session", lambda **kw: _FailingSession())
    assert utils.ip_api_lookup("8.8.8.8", timeout=5) is None
