"""Tests for protocol-aware banner grabbing (v7.9.0 port-scanner fix).

Local mock servers only (threading TCP servers on 127.0.0.1 with
ephemeral ports) — no internet. The HTTPS tests use a self-signed
certificate generated locally with the openssl CLI inside the test:
verification must be ON by default (the bad cert is rejected) and
must succeed when the local cert is passed as a trusted CA.
"""

import shutil
import socket
import socketserver
import ssl
import subprocess
import threading
import time
from contextlib import contextmanager

import pytest

from isf.plugins.network import (
    _check_port,
    _protocol_for_port,
    parse_http_banner,
    run_port_scan,
)
from tests.conftest import make_ctx

HTTP_OK = (b"HTTP/1.1 200 OK\r\nServer: TestServer/1.0\r\n"
           b"Content-Length: 0\r\nConnection: close\r\n\r\n")
HTTP_NO_SERVER = (b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                  b"Connection: close\r\n\r\n")


# ---------------------------------------------------------------------------
# Mock servers
# ---------------------------------------------------------------------------

class _CannedHandler(socketserver.BaseRequestHandler):
    """Serve canned bytes. ``server.reply`` is bytes, or a callable
    taking (request_socket, first_request_bytes). With
    ``server.send_first`` the reply is sent on connect (greetings)."""

    def handle(self):
        self.request.settimeout(5)
        try:
            if getattr(self.server, "send_first", False):
                if self.server.reply:
                    self.request.sendall(self.server.reply)
                return
            first = self._read_request()
            if first is None:
                return
            reply = self.server.reply
            if callable(reply):
                reply(self.request, first)
            elif reply:
                self.request.sendall(reply)
        except OSError:
            pass

    def _read_request(self):
        data = b""
        while b"\r\n\r\n" not in data and len(data) < 4096:
            chunk = self.request.recv(1024)
            if not chunk:
                return None
            data += chunk
        return data


@contextmanager
def _serving(handler=_CannedHandler, reply=b"", send_first=False):
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), handler)
    server.daemon_threads = True
    server.reply = reply
    server.send_first = send_first
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


def _check(port, protocol, cafile=None, read_timeout=1.0):
    """Run _check_port against a mock server with a protocol override."""
    return _check_port(("127.0.0.1", port, True, cafile, 2.0, read_timeout, protocol))


@pytest.fixture(scope="module")
def tls_cert(tmp_path_factory):
    """A self-signed cert for localhost, generated locally with openssl."""
    if shutil.which("openssl") is None:
        pytest.skip("openssl CLI not available")
    d = tmp_path_factory.mktemp("tls")
    key, crt = str(d / "server.key"), str(d / "server.crt")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048",
         "-keyout", key, "-out", crt, "-days", "3650", "-nodes",
         "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True, timeout=30,
    )
    return {"key": key, "crt": crt}


class _TLSHandler(socketserver.BaseRequestHandler):
    """TLS server: handshake first, then answer HEAD like the HTTP mock."""

    def handle(self):
        try:
            self.request = self.server.tls_context.wrap_socket(
                self.request, server_side=True)
        except (ssl.SSLError, OSError):
            return
        self.request.settimeout(5)
        try:
            data = b""
            while b"\r\n\r\n" not in data and len(data) < 4096:
                chunk = self.request.recv(1024)
                if not chunk:
                    return
                data += chunk
            if data:
                self.request.sendall(
                    b"HTTP/1.1 200 OK\r\nServer: TLSServer/1.0\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
        except OSError:
            pass


@contextmanager
def _serving_tls(cert, key):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _TLSHandler)
    server.daemon_threads = True
    server.tls_context = ctx
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def test_protocol_for_port_mapping():
    assert _protocol_for_port(80) == "HTTP"
    assert _protocol_for_port(443) == "HTTPS"
    assert _protocol_for_port(22) == "SSH"
    assert _protocol_for_port(21) == "FTP"
    assert _protocol_for_port(25) == "SMTP"
    assert _protocol_for_port(110) == "POP3"
    assert _protocol_for_port(143) == "IMAP"
    assert _protocol_for_port(8080) == "Unknown"
    assert _protocol_for_port(9999) == "Unknown"


def test_parse_http_banner():
    server, status, line = parse_http_banner(HTTP_OK)
    assert server == "TestServer/1.0"
    assert status == "200 OK"
    assert line == "HTTP/1.1 200 OK"
    server, status, _ = parse_http_banner(HTTP_NO_SERVER)
    assert server == ""
    assert status == "200 OK"
    assert parse_http_banner(b"HELLO WORLD\r\n") == ("", "", "")
    assert parse_http_banner(b"") == ("", "", "")


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------

def test_http_banner_with_server_header():
    with _serving(reply=HTTP_OK) as port:
        checked = _check(port, "HTTP")
    assert checked["state"] == "open"
    assert checked["protocol"] == "HTTP"
    assert checked["banner"] == "TestServer/1.0"
    assert checked["banner_status"] == "Banner Retrieved"
    assert checked["response_status"] == "200 OK"


def test_http_banner_without_server_header_uses_status_line():
    with _serving(reply=HTTP_NO_SERVER) as port:
        checked = _check(port, "HTTP")
    assert checked["banner"] == "HTTP/1.1 200 OK"
    assert checked["banner_status"] == "Banner Retrieved"
    assert checked["response_status"] == "200 OK"


def test_http_head_empty_then_get_fallback():
    """HEAD gives nothing: one limited GET on the same connection."""

    def _head_silent_then_get(sock, first):
        if not first.startswith(b"HEAD"):
            return
        second = b""
        while b"\r\n\r\n" not in second and len(second) < 4096:
            chunk = sock.recv(1024)
            if not chunk:
                return
            second += chunk
        if second.startswith(b"GET"):
            sock.sendall(HTTP_OK)

    with _serving(reply=_head_silent_then_get) as port:
        checked = _check(port, "HTTP")
    assert checked["banner"] == "TestServer/1.0"
    assert checked["banner_status"] == "Banner Retrieved"


def test_http_garbage_is_protocol_mismatch():
    with _serving(reply=b"HELLO WORLD\r\n") as port:
        checked = _check(port, "HTTP")
    assert checked["banner"] == ""
    assert checked["banner_status"] == "Protocol Mismatch"


def test_http_empty_response_is_connection_closed():
    with _serving(reply=b"") as port:
        checked = _check(port, "HTTP")
    assert checked["banner"] == ""
    assert checked["banner_status"] == "Connection Closed"


def test_http_timeout():
    """A server that never answers: Timeout, and the scan does not hang."""

    def _silent(sock, first):
        time.sleep(3)

    with _serving(reply=_silent) as port:
        checked = _check(port, "HTTP", read_timeout=0.3)
    assert checked["banner"] == ""
    assert checked["banner_status"] == "Timeout"


# ---------------------------------------------------------------------------
# SSH and greeting protocols
# ---------------------------------------------------------------------------

def test_ssh_banner():
    with _serving(reply=b"SSH-2.0-OpenSSH_9.0\r\n", send_first=True) as port:
        checked = _check(port, "SSH")
    assert checked["banner"] == "SSH-2.0-OpenSSH_9.0"
    assert checked["banner_status"] == "Banner Retrieved"
    assert checked["protocol"] == "SSH"


def test_ssh_mismatch():
    with _serving(reply=b"HELLO\r\n", send_first=True) as port:
        checked = _check(port, "SSH")
    assert checked["banner"] == ""
    assert checked["banner_status"] == "Protocol Mismatch"


@pytest.mark.parametrize("protocol, greeting", [
    ("FTP", b"220 FTP Server ready\r\n"),
    ("SMTP", b"220 mail.example.com ESMTP\r\n"),
    ("POP3", b"+OK Dovecot ready\r\n"),
    ("IMAP", b"* OK Dovecot ready\r\n"),
])
def test_greeting_protocols(protocol, greeting):
    with _serving(reply=greeting, send_first=True) as port:
        checked = _check(port, protocol)
    assert checked["banner"] == greeting.decode().strip()
    assert checked["banner_status"] == "Banner Retrieved"
    assert checked["protocol"] == protocol


def test_greeting_wrong_prefix_is_mismatch():
    with _serving(reply=b"500 Nope\r\n", send_first=True) as port:
        checked = _check(port, "FTP")
    assert checked["banner_status"] == "Protocol Mismatch"


def test_greeting_empty_is_connection_closed():
    with _serving(reply=b"", send_first=True) as port:
        checked = _check(port, "FTP")
    assert checked["banner_status"] == "Connection Closed"


def test_generic_passive_banner():
    with _serving(reply=b"hello-world\r\n", send_first=True) as port:
        checked = _check_port(("127.0.0.1", port, True, None, 2.0, 1.0))
    assert checked["protocol"] == "Unknown"
    assert checked["banner"] == "hello-world"
    assert checked["banner_status"] == "Banner Retrieved"


# ---------------------------------------------------------------------------
# HTTPS: verification ON by default, trusted local CA path
# ---------------------------------------------------------------------------

def test_https_verification_rejects_self_signed(tls_cert):
    """Default context, untrusted self-signed cert: rejected, not ignored."""
    with _serving_tls(tls_cert["crt"], tls_cert["key"]) as port:
        checked = _check(port, "HTTPS", cafile=None, read_timeout=2.0)
    assert checked["state"] == "open"
    assert checked["banner"] == ""
    assert checked["banner_status"] == "Protocol Mismatch"
    assert "verification" in checked["tls"].get("error", "").lower()


def test_https_trusted_local_ca(tls_cert):
    """The same cert passed as a trusted CA: handshake + HEAD succeed."""
    with _serving_tls(tls_cert["crt"], tls_cert["key"]) as port:
        checked = _check(port, "HTTPS", cafile=tls_cert["crt"], read_timeout=2.0)
    assert checked["banner_status"] == "Banner Retrieved"
    assert "TLSServer/1.0" in checked["banner"]
    assert "TLSv1.3" in checked["banner"] or "TLSv1.2" in checked["banner"]
    assert "CN=localhost" in checked["banner"]
    assert checked["response_status"] == "200 OK"
    assert checked["tls"]["common_name"] == "localhost"
    assert checked["tls"]["expiry"]
    assert checked["tls"]["version"].startswith("TLS")


def test_https_bad_cafile():
    with _serving(reply=HTTP_OK) as port:
        checked = _check(port, "HTTPS", cafile="/nonexistent/ca.pem", read_timeout=1.0)
    assert checked["banner_status"] == "Protocol Mismatch"
    assert "CA file" in checked["tls"].get("error", "")


# ---------------------------------------------------------------------------
# run_port_scan wiring: new columns + TLS info in the result
# ---------------------------------------------------------------------------

def test_run_port_scan_rows_have_banner_columns(monkeypatch):
    def fake_check(args):
        return {"port": 80, "state": "open", "protocol": "HTTP",
                "banner": "nginx/1.18.0", "banner_status": "Banner Retrieved",
                "response_status": "200 OK",
                "tls": {"version": "TLSv1.3", "common_name": "example.com",
                        "expiry": "Dec 31 23:59:59 2030 GMT"}}

    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "93.184.216.34")
    monkeypatch.setattr("isf.plugins.network._check_port", fake_check)
    ctx = make_ctx(target="example.com", options={"ports": "80", "banner": True})
    result = run_port_scan(ctx)
    assert result is not None
    row = result.rows[0]
    assert row["port"] == 80
    assert row["service"] == "HTTP"
    assert row["state"] == "open"
    assert row["protocol"] == "HTTP"
    assert row["banner"] == "nginx/1.18.0"
    assert row["banner_status"] == "Banner Retrieved"
    assert row["response_status"] == "200 OK"
    assert result.extra["tls"]["80"]["common_name"] == "example.com"
    assert result.extra["ports_checked"] == 1
    assert result.extra["open"] == 1


def test_run_port_scan_missing_cafile_returns_none(monkeypatch):
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "127.0.0.1")
    ctx = make_ctx(target="127.0.0.1",
                   options={"ports": "443", "banner": True, "cafile": "/nonexistent/ca.pem"})
    assert run_port_scan(ctx) is None
