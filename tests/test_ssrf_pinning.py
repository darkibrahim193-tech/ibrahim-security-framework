"""Connection-pinning tests for ``safe_fetch`` / ``safe_post``.

These run against a real local HTTP(S) server. A controlled resolver
stands in for DNS (the sandbox has no public DNS for test names),
returning loopback addresses, so fetches use ``allow_private=True``;
the pinning machinery under test is identical for public addresses.
The key property: after the one validated resolution, the transport
must never resolve the hostname again — a second, different DNS
answer (rebinding) cannot move the connection.
"""

import socket
import ssl
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests

from isf.core import utils
from isf.core.utils import RedirectBlockedError, safe_fetch, safe_post


class _Handler(BaseHTTPRequestHandler):
    seen = []  # (method, path, Host header, body)

    def _handle(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        type(self).seen.append(
            (self.command, self.path, self.headers.get("Host"), body))
        if self.path == "/redirect":
            self.send_response(302)
            self.send_header(
                "Location",
                "http://other.test:{}/final".format(self.server.server_port))
            self.end_headers()
            return
        if self.path == "/redirect-private":
            self.send_response(302)
            self.send_header("Location", "http://metadata.google.internal/admin")
            self.end_headers()
            return
        payload = b"pinned-ok:" + self.path.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = _handle
    do_POST = _handle

    def log_message(self, *args):
        pass


@pytest.fixture()
def server():
    _Handler.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def _resolver(monkeypatch, mapping):
    """Controlled DNS: mapping host -> list of IPs. Returns call log."""
    calls = []

    def fake_resolve(host, timeout=5.0):
        calls.append(host)
        ips = mapping.get(host)
        if ips is None:
            return [], "gaierror: Name or service not known"
        return list(ips), ""

    monkeypatch.setattr(utils, "resolve_hostname_detailed", fake_resolve)
    return calls


def _forbid_hostname_dns(monkeypatch):
    """Fail if anything resolves a hostname through the system resolver.

    IP-literal lookups (what a pinned connection does) pass through.
    """
    real_getaddrinfo = socket.getaddrinfo
    hostname_lookups = []

    def guarded(host, *args, **kwargs):
        try:
            socket.inet_pton(socket.AF_INET, host)
            is_ip = True
        except (OSError, TypeError):
            try:
                socket.inet_pton(socket.AF_INET6, host)
                is_ip = True
            except (OSError, TypeError):
                is_ip = False
        if not is_ip:
            hostname_lookups.append(host)
            raise socket.gaierror("hostname DNS is forbidden in this test")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded)
    return hostname_lookups


def test_pinned_fetch_connects_to_validated_ip_only(server, monkeypatch):
    """Rebinding simulation: DNS would answer differently a second time.

    The resolver returns the server address once; the system resolver
    is rigged to fail any hostname lookup, so the fetch can only
    succeed if the connection is pinned to the validated address and
    the name is never resolved again.
    """
    port = server.server_port
    calls = _resolver(monkeypatch, {"example.test": ["127.0.0.1"]})
    hostname_lookups = _forbid_hostname_dns(monkeypatch)

    resp = safe_fetch(
        requests.Session(), "http://example.test:{}/hello".format(port),
        timeout=5, allow_private=True)

    assert resp.status_code == 200
    assert resp.text == "pinned-ok:/hello"
    assert resp.isf_pinned_ip == "127.0.0.1"
    assert calls == ["example.test"]  # resolved exactly once
    assert hostname_lookups == []     # transport never re-resolved
    # Host header carries the original hostname and explicit port.
    assert _Handler.seen[0][2] == "example.test:{}".format(port)


def test_pinned_fetch_tries_next_validated_ip(server, monkeypatch):
    """First validated address refuses; the next validated one is used."""
    port = server.server_port
    _resolver(monkeypatch, {"example.test": ["127.0.0.2", "127.0.0.1"]})
    _forbid_hostname_dns(monkeypatch)

    resp = safe_fetch(
        requests.Session(), "http://example.test:{}/".format(port),
        timeout=5, allow_private=True)

    assert resp.status_code == 200
    assert resp.isf_pinned_ip == "127.0.0.1"


def test_redirect_hop_is_repinned(server, monkeypatch):
    port = server.server_port
    calls = _resolver(monkeypatch, {
        "example.test": ["127.0.0.1"],
        "other.test": ["127.0.0.1"],
    })
    _forbid_hostname_dns(monkeypatch)

    resp = safe_fetch(
        requests.Session(), "http://example.test:{}/redirect".format(port),
        timeout=5, allow_private=True)

    assert resp.status_code == 200
    assert resp.text == "pinned-ok:/final"
    assert calls == ["example.test", "other.test"]  # one resolution per hop
    assert [entry["status"] for entry in resp.isf_redirect_chain] == [302, 200]
    assert _Handler.seen[-1][2] == "other.test:{}".format(port)


def test_redirect_to_blocked_host_never_followed(server, monkeypatch):
    """Even with allow_private, a redirect to a blocked metadata host
    is refused at re-validation and never contacted."""
    port = server.server_port
    _resolver(monkeypatch, {"example.test": ["127.0.0.1"]})

    with pytest.raises(RedirectBlockedError):
        safe_fetch(
            requests.Session(),
            "http://example.test:{}/redirect-private".format(port),
            timeout=5, allow_private=True)
    # The blocked target was never contacted (only the first hop ran).
    assert [entry[1] for entry in _Handler.seen] == ["/redirect-private"]


def test_pinned_post(server, monkeypatch):
    port = server.server_port
    calls = _resolver(monkeypatch, {"example.test": ["127.0.0.1"]})
    _forbid_hostname_dns(monkeypatch)

    resp = safe_post(
        requests.Session(), "http://example.test:{}/submit".format(port),
        data={"a": "1"}, timeout=5, allow_private=True)

    assert resp.status_code == 200
    assert calls == ["example.test"]
    method, _path, host, body = _Handler.seen[0]
    assert method == "POST"
    assert host == "example.test:{}".format(port)
    assert b"a=1" in body


def test_literal_ipv6_pinned(server, monkeypatch):
    class _Server6(ThreadingHTTPServer):
        address_family = socket.AF_INET6

    _Handler.seen = []
    try:
        httpd = _Server6(("::1", 0), _Handler)
    except OSError:
        pytest.skip("IPv6 loopback unavailable")
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        port = httpd.server_port
        resp = safe_fetch(
            requests.Session(), "http://[::1]:{}/v6".format(port),
            timeout=5, allow_private=True)
        assert resp.status_code == 200
        assert resp.text == "pinned-ok:/v6"
        assert _Handler.seen[0][2] == "[::1]:{}".format(port)
    finally:
        httpd.shutdown()
        httpd.server_close()


def test_adapter_pool_is_pinned_with_tls_hostname():
    """Unit check: pool host is the IP, SNI/cert hostname is the name."""
    adapter = utils._PinnedHTTPAdapter("93.184.216.34", "example.com", "https")
    request = requests.Request("GET", "https://example.com/path").prepare()
    host_params, pool_kwargs = adapter.build_connection_pool_key_attributes(
        request, verify=True)
    assert host_params["host"] == "93.184.216.34"
    assert host_params["scheme"] == "https"
    assert pool_kwargs["assert_hostname"] == "example.com"
    assert pool_kwargs["server_hostname"] == "example.com"
    # Verification stays on.
    assert pool_kwargs.get("cert_reqs") == "CERT_REQUIRED"


def test_https_pinned_tls_verifies_original_hostname(tmp_path, monkeypatch):
    """Real TLS: cert is for example.test only (no IP SAN).

    The fetch succeeds only if SNI and the certificate hostname check
    use example.test while the TCP connection goes to 127.0.0.1.
    """
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    try:
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(key), "-out", str(cert), "-days", "1",
             "-subj", "/CN=example.test",
             "-addext", "subjectAltName=DNS:example.test"],
            check=True, capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        pytest.skip("openssl unavailable")

    _Handler.seen = []
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        port = httpd.server_port
        _resolver(monkeypatch, {"example.test": ["127.0.0.1"]})
        _forbid_hostname_dns(monkeypatch)
        session = requests.Session()
        session.verify = str(cert)  # trust the test CA; verify stays ON
        resp = safe_fetch(
            session, "https://example.test:{}/tls".format(port),
            timeout=5, allow_private=True)
        assert resp.status_code == 200
        assert resp.text == "pinned-ok:/tls"
        assert _Handler.seen[0][2] == "example.test:{}".format(port)
    finally:
        httpd.shutdown()
        httpd.server_close()
