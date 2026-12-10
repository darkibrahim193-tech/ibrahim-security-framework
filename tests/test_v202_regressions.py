"""Regression tests for the pack v2.0.2 audit fixes.

1. Lab request counting makes the zero-request check real.
2. An unreachable target is scan-incomplete, never "no findings".
3. Pack HTTP client connection pinning (DNS-rebinding defence).
"""

import socket

from isf.web_security.core.config import ScanConfig
from isf.web_security.core.http_client import HttpClient
from isf.web_security.lab.vuln_lab import make_server
from isf.web_security.runner import run_scan
from tests.conftest import make_ctx


def _closed_port():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def test_lab_request_counting_and_zero_request_refusal():
    server, base = make_server(0)
    try:
        assert server.request_count == 0
        try:
            run_scan(ScanConfig(target=base + "/", permission=False,
                                allow_private=True))
            raise AssertionError("should have refused")
        except PermissionError:
            pass
        assert server.request_count == 0
        client = HttpClient(ScanConfig(
            target=base + "/", permission=True, allow_private=True))
        assert client.get(base + "/").status == 200
        assert server.request_count == 1
        assert client.get(base + "/secure").status == 200
        assert server.request_count == 2
    finally:
        server.shutdown()


def test_unreachable_target_is_scan_incomplete():
    port = _closed_port()
    findings = run_scan(ScanConfig(
        target="http://127.0.0.1:{}/".format(port), permission=True,
        modules=["misconfig"], allow_private=True, timeout=3))
    assert len(findings) == 1
    assert findings[0].title == "Target unreachable - scan incomplete"
    assert "not a clean result" in findings[0].description


def test_unreachable_wrapper_summary(monkeypatch):
    from isf.plugins import web_security_tools as wst
    from tests.conftest import make_ctx

    port = _closed_port()
    result = wst._run_module(
        make_ctx(target="http://127.0.0.1:{}/".format(port),
                 options={"allow_private": True, "_authorization_confirmed": True}),
        "misconfig", "adv-misconfig", "Misconfig Scanner")
    assert result is not None
    assert result.summary.startswith("Scan incomplete")
    assert "No findings" not in str(result.rows)


def test_pinning_blocks_private_resolution_for_public_name(monkeypatch):
    calls = []

    def fake_getaddrinfo(host, port, type=0, proto=0, flags=0):
        calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                 ("127.0.0.1", port))]

    monkeypatch.setattr(
        "isf.web_security.core.http_client.socket.getaddrinfo",
        fake_getaddrinfo)
    client = HttpClient(ScanConfig(
        target="http://public.example/", permission=True, timeout=3))
    response = client.get("http://public.example/")
    assert response.status == 0
    assert "BlockedConnection" in response.error
    assert "non-public" in response.error
    assert calls == ["public.example"]  # resolved once, then refused


def test_pinning_resolver_called_once_per_connection(monkeypatch):
    server, base = make_server(0)
    try:
        port = server.server_address[1]
        calls = []
        real_getaddrinfo = socket.getaddrinfo

        def counting_getaddrinfo(host, port_arg, *args, **kwargs):
            calls.append(host)
            if host == "lab.example":
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "",
                         ("127.0.0.1", port_arg))]
            return real_getaddrinfo(host, port_arg, *args, **kwargs)

        monkeypatch.setattr(
            "isf.web_security.core.http_client.socket.getaddrinfo",
            counting_getaddrinfo)
        target = "http://lab.example:{}/".format(port)
        client = HttpClient(ScanConfig(
            target=target, permission=True, allow_private=True,
            timeout=5))
        response = client.get(target)
        assert response.status == 200
        assert calls.count("lab.example") == 1
    finally:
        server.shutdown()


def test_pinning_allow_private_localhost_and_blocked_without():
    server, base = make_server(0)
    try:
        allowed = HttpClient(ScanConfig(
            target=base + "/", permission=True, allow_private=True))
        assert allowed.get(base + "/").status == 200
        blocked = HttpClient(ScanConfig(
            target=base + "/", permission=True, allow_private=False))
        response = blocked.get(base + "/")
        assert response.status == 0
        assert "BlockedConnection" in response.error
        # allow_private never opens other private hosts.
        other = HttpClient(ScanConfig(
            target="http://public.example/", permission=True,
            allow_private=True, timeout=3))
        response = other.get(base + "/")
        assert response.status == 0
        assert "BlockedConnection" in response.error
    finally:
        server.shutdown()


def test_pinning_https_sni_and_host_preserved(monkeypatch):
    """The pinned HTTPS connection keeps the original hostname for
    SNI/certificate checks and the Host header."""
    from isf.web_security.core.http_client import (
        _PinnedHTTPSConnection, _validated_addresses)

    addresses = _validated_addresses("127.0.0.1", 8443, True)
    conn = _PinnedHTTPSConnection(
        "example.com", port=8443, timeout=3, addresses=addresses)
    assert conn.host == "example.com"
    seen = {}

    class FakeContext:
        def wrap_socket(self, raw, server_hostname=None):
            seen["server_hostname"] = server_hostname
            raw.close()
            return raw

    conn._context = FakeContext()
    # Point the pinned address at a real local listener.
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    try:
        port = listener.getsockname()[1]
        conn._pinned_addresses = [(socket.AF_INET, ("127.0.0.1", port))]
        conn.connect()
        assert seen["server_hostname"] == "example.com"
    finally:
        listener.close()


# --- QA slice 01-41 bug-fix regressions (2026-12-10) ---

def test_normalize_url_rejects_malformed_ipv6_and_port():
    from isf.core.utils import normalize_url
    assert normalize_url("http://[::1/bad") is None
    assert normalize_url("http://127.0.0.1:99999/") is None
    assert normalize_url("example.com") == "https://example.com"
    assert normalize_url("ftp://example.com/") == "ftp://example.com/"


def test_open_redirect_unreachable_fails_fast(monkeypatch):
    import requests as _rq
    from isf.plugins import new_tools
    calls = {"n": 0}

    def boom(*a, **k):
        calls["n"] += 1
        raise _rq.ConnectionError("refused")

    monkeypatch.setattr(new_tools, "safe_fetch", boom)
    ctx = make_ctx(target="http://127.0.0.1:9/", options={"allow_private": True, "_authorization_confirmed": True})
    assert new_tools.run_open_redirect(ctx) is None
    assert calls["n"] == 1  # baseline only, not 35 payloads


def test_sqli_xss_invalid_mode_clean_error():
    from isf.plugins.ethical_tools import run_sqli_xss
    ctx = make_ctx(target="http://127.0.0.1:9/?id=1",
               options={"mode": "bogus", "allow_private": True, "_authorization_confirmed": True})
    assert run_sqli_xss(ctx) is None


def test_exif_non_image_is_clean_error(tmp_path):
    import pytest
    from isf.plugins.ethical_tools import analyze_exif
    f = tmp_path / "note.txt"
    f.write_text("hello")
    with pytest.raises(ValueError):
        analyze_exif(str(f))
    empty = tmp_path / "empty.jpg"
    empty.write_bytes(b"")
    with pytest.raises(ValueError):
        analyze_exif(str(empty))


def test_net_monitor_missing_explicit_file_clean_error(tmp_path):
    from isf.plugins.android import run_net_monitor
    ctx = make_ctx(options={"file": str(tmp_path / "missing-xyz.txt")})
    assert run_net_monitor(ctx) is None
