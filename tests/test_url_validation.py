"""Malformed-URL and unsafe-redirect control in ``isf.core.utils``.

A malformed URL (embedded credentials, spaces/control characters,
backslashes, bad ports, non-canonical numeric hosts, invalid
hostnames) must be refused before DNS or network use, and an unsafe
redirect (malformed Location, https-to-http downgrade, loop, or a
cross-origin hop carrying sensitive headers) must never be followed
as-is. All DNS is mocked — no real network access.
"""

import pytest

from isf.core.utils import (
    MalformedURLError,
    RedirectBlockedError,
    describe_fetch_error,
    normalize_url,
    safe_fetch,
)

PUBLIC = "93.184.216.34"


class _Session:
    """Fake session recording calls and returning canned responses."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        if not self.responses:
            raise AssertionError(
                "session.get called with no canned response left: {}".format(url))
        return self.responses.pop(0)


def _public(monkeypatch):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5: ([PUBLIC], ""),
    )


def _response(status=200, headers=None, text="ok", url="https://example.com/"):
    from tests.conftest import FakeResponse

    return FakeResponse(status_code=status, headers=headers, text=text, url=url)


@pytest.mark.parametrize("url", [
    "https://user:pass@example.com/",          # embedded credentials
    "https://example.com@127.0.0.1/",          # userinfo host trick
    "https://exa mple.com/",                   # space in host
    "https://example.com/path with space",     # space in path
    "https://example.com/\r\nHost: evil",      # control characters
    "https://example.com\\@127.0.0.1/",        # backslash confusion
    "https://example.com:0/",                  # port 0
    "https://example.com:99999/",              # port out of range
    "https://example.com:/",                   # empty port
    "https://[::1",                            # broken IPv6 literal
    "https://[fe80::1%25eth0]/",               # IPv6 zone id
    "https://2130706433/",                     # decimal IP form
    "https://0x7f000001/",                     # hex IP form
    "https://0177.0.0.1/",                     # octal IP form
    "https://127.1/",                          # short IP form
    "https://999.1.1.1/",                      # impossible dotted quad
    "https://%31%32%37.0.0.1/",                # percent-encoded host
    "https://exam_ple.com/",                   # underscore label
    "https://-bad-.com/",                      # hyphen-edge label
    "https://example..com/",                   # empty label
    "https://" + "a" * 64 + ".com/",           # label too long
    "https://example.com/" + "a" * 9000,       # URL too long
])
def test_malformed_urls_are_refused_before_network(monkeypatch, url):
    _public(monkeypatch)
    session = _Session([_response()])
    with pytest.raises(MalformedURLError) as excinfo:
        safe_fetch(session, url, timeout=5)
    assert excinfo.value.code == "MALFORMED_URL"
    assert describe_fetch_error(excinfo.value).startswith("Invalid URL:")
    assert session.calls == [], "malformed URL must never reach the network"


def test_fragment_is_dropped_not_sent(monkeypatch):
    _public(monkeypatch)
    session = _Session([_response()])
    resp = safe_fetch(session, "https://example.com/page#section", timeout=5)
    assert resp.status_code == 200
    assert session.calls[0][0] == "https://example.com/page"


def test_https_to_http_downgrade_redirect_is_blocked(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=302, headers={"Location": "http://example.com/final"})
    session = _Session([redirect])
    with pytest.raises(RedirectBlockedError) as excinfo:
        safe_fetch(session, "https://example.com/start", timeout=5)
    assert "downgrade" in str(excinfo.value)
    assert len(session.calls) == 1


def test_http_to_https_upgrade_redirect_is_followed(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=301, headers={"Location": "https://example.com/final"},
        url="http://example.com/start")
    final = _response(text="secure", url="https://example.com/final")
    session = _Session([redirect, final])
    resp = safe_fetch(session, "http://example.com/start", timeout=5)
    assert resp.text == "secure"
    assert len(session.calls) == 2


@pytest.mark.parametrize("location", [
    "https://user:pass@example.org/",   # credentials in Location
    "https://example.org\\@127.0.0.1/",  # backslash trick
    "//127.0.0.1/admin",                # scheme-relative to loopback
    "https://2130706433/admin",         # numeric host form
    "javascript:alert(1)",              # non-HTTP scheme
])
def test_unsafe_redirect_locations_are_blocked(monkeypatch, location):
    _public(monkeypatch)
    redirect = _response(status=302, headers={"Location": location})
    session = _Session([redirect])
    with pytest.raises(RedirectBlockedError):
        safe_fetch(session, "https://example.com/start", timeout=5)
    assert len(session.calls) == 1


def test_redirect_loop_is_detected_early(monkeypatch):
    _public(monkeypatch)
    to_b = _response(status=302, headers={"Location": "https://example.com/b"},
                     url="https://example.com/a")
    back_to_a = _response(
        status=302, headers={"Location": "https://example.com/a"},
        url="https://example.com/b")
    session = _Session([to_b, back_to_a])
    with pytest.raises(RedirectBlockedError) as excinfo:
        safe_fetch(session, "https://example.com/a", timeout=5)
    assert "loop" in str(excinfo.value).lower()
    assert len(session.calls) == 2  # stopped at the loop, not at max hops


def test_cross_origin_redirect_strips_sensitive_headers(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=302, headers={"Location": "https://example.org/final"})
    final = _response(text="final", url="https://example.org/final")
    session = _Session([redirect, final])
    headers = {
        "Authorization": "Bearer secret",
        "Cookie": "session=secret",
        "X-Api-Key": "secret",
        "User-Agent": "ISF-test",
    }
    resp = safe_fetch(session, "https://example.com/start", timeout=5,
                      headers=headers)
    assert resp.text == "final"
    first = session.calls[0][1]["headers"]
    second = session.calls[1][1]["headers"]
    assert first["Authorization"] == "Bearer secret"
    for name in ("Authorization", "Cookie", "X-Api-Key"):
        assert name not in second, "{} leaked cross-origin".format(name)
    assert second["User-Agent"] == "ISF-test"
    assert second["Host"] == "example.org"


def test_same_origin_redirect_keeps_headers(monkeypatch):
    _public(monkeypatch)
    redirect = _response(
        status=302, headers={"Location": "/final"})
    final = _response(text="final", url="https://example.com/final")
    session = _Session([redirect, final])
    resp = safe_fetch(session, "https://example.com/start", timeout=5,
                      headers={"Authorization": "Bearer secret"})
    assert resp.text == "final"
    assert session.calls[1][1]["headers"]["Authorization"] == "Bearer secret"


def test_normalize_url_keeps_scheme_case_and_foreign_scheme():
    assert normalize_url("HTTPS://example.com") == "HTTPS://example.com"
    assert normalize_url("//example.com/x") == "https://example.com/x"
    assert normalize_url("ftp://example.com") == "ftp://example.com"
    assert normalize_url("example.com:8080/x") == "https://example.com:8080/x"
