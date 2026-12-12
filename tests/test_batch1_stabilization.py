"""Batch 1 stabilization regressions.

H-2: the web-security pack HTTP client only opens http/https URLs,
on entry and on every redirect hop, and its opener carries no
file/ftp/data handler.

H-1: evidence redaction consumes full inline header values,
compound secret names, escaped-JSON assignments and multi-word
password values, without redacting innocuous names.
"""

import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from isf.core.evidence import redact_text, redact_value
from isf.web_security.core.config import ScanConfig
from isf.web_security.core.http_client import (
    HttpClient,
    _BlockedRedirect,
    _RedirectHandler,
)


# ---------------------------------------------------------------------------
# H-2: scheme allowlist in the pack HTTP client
# ---------------------------------------------------------------------------

def _client(base="http://127.0.0.1/"):
    return HttpClient(ScanConfig(
        target=base, permission=True, allow_private=True))


def _local_server(routes):
    """routes: path -> (status, headers dict, body bytes)."""
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            hits.append(self.path)
            status, headers, body = routes.get(
                self.path.split("?")[0],
                (404, {}, b"not found"))
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:{0}".format(
        server.server_address[1]), hits


@pytest.mark.parametrize("url", [
    "file:///etc/passwd",
    "FILE:///etc/passwd",
    "ftp://127.0.0.1/secret.txt",
    "data:text/plain,hello-data",
    "gopher://127.0.0.1/x",
    "//127.0.0.1/x",
    "/relative/path",
])
def test_http_client_entry_scheme_refused(url):
    response = _client().get(url)
    assert response.status == 0
    assert response.body == ""
    assert "BlockedConnection" in response.error
    assert "only http and https are allowed" in response.error


def test_http_client_entry_file_url_never_read(tmp_path):
    secret_file = tmp_path / "local-secret.txt"
    secret_file.write_text("LOCAL-FILE-CONTENT", encoding="utf-8")
    response = _client().get(secret_file.as_uri())
    assert response.status == 0
    assert "LOCAL-FILE-CONTENT" not in response.body
    assert "LOCAL-FILE-CONTENT" not in response.error


def test_http_client_opener_has_no_file_ftp_data_handlers():
    opener = _client()._opener("http://127.0.0.1/", deadline=0)
    handler_types = {type(handler) for handler in opener.handlers}
    assert urllib.request.FileHandler not in handler_types
    assert urllib.request.FTPHandler not in handler_types
    assert urllib.request.DataHandler not in handler_types


@pytest.mark.parametrize("location", [
    "file:///etc/passwd",
    "ftp://127.0.0.1/secret.txt",
    "data:text/plain,hello-data",
])
def test_redirect_handler_refuses_non_http_schemes(location):
    handler = _RedirectHandler("http://example.com/a")
    request = urllib.request.Request("http://example.com/a")
    with pytest.raises(_BlockedRedirect):
        handler.redirect_request(request, None, 302, "Found", {},
                                 location)


def test_redirect_to_file_url_never_read(tmp_path):
    secret_file = tmp_path / "local-secret.txt"
    secret_file.write_text("LOCAL-FILE-CONTENT", encoding="utf-8")
    server, base, hits = _local_server({
        "/to-file": (302, {"Location": secret_file.as_uri()}, b""),
        "/to-ftp": (302, {"Location": "ftp://127.0.0.1/x"}, b""),
        "/to-data": (302, {"Location": "data:text/plain,hello"}, b""),
    })
    try:
        client = _client(base + "/")
        for path in ("/to-file", "/to-ftp", "/to-data"):
            response = client.get(base + path)
            assert response.status == 0, path
            assert "BlockedRedirect" in response.error, path
            assert response.body == "", path
            assert "LOCAL-FILE-CONTENT" not in response.body
            assert "hello" not in response.body
        assert hits == ["/to-file", "/to-ftp", "/to-data"]
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_every_redirect_code_refuses_file_scheme(code):
    routes = {"/jump": (code, {"Location": "file:///etc/passwd"}, b"")}
    server, base, _hits = _local_server(routes)
    try:
        response = _client(base + "/").get(base + "/jump")
        assert response.status == 0
        assert "BlockedRedirect" in response.error
        assert response.body == ""
    finally:
        server.shutdown()
        server.server_close()


def test_normal_http_redirect_still_works():
    routes = {
        "/to-same": (302, {"Location": "/landing"}, b""),
        "/landing": (200, {}, b"landed"),
    }
    server, base, hits = _local_server(routes)
    try:
        routes["/to-absolute"] = (
            302, {"Location": base + "/landing"}, b"")
        client = _client(base + "/")
        for path in ("/to-same", "/to-absolute"):
            response = client.get(base + path)
            assert response.status == 200, path
            assert response.body == "landed", path
            assert response.url == base + "/landing", path
        assert hits == ["/to-same", "/landing",
                        "/to-absolute", "/landing"]
    finally:
        server.shutdown()
        server.server_close()


def test_normal_https_redirect_request_still_built():
    handler = _RedirectHandler("http://example.com/a")
    request = urllib.request.Request("http://example.com/a")
    upgraded = handler.redirect_request(
        request, None, 302, "Found", {}, "https://example.com/b")
    assert upgraded.full_url == "https://example.com/b"
    same = handler.redirect_request(
        urllib.request.Request("https://example.com/a"),
        None, 302, "Found", {}, "https://example.com/b")
    assert same.full_url == "https://example.com/b"


# ---------------------------------------------------------------------------
# H-1: secret redaction
# ---------------------------------------------------------------------------

def test_redact_inline_authorization_full_value():
    out = redact_text(
        "sent Authorization: Basic dXNlcjpwYXNz to server")
    assert "dXNlcjpwYXNz" not in out
    assert "Basic" not in out
    assert out == "sent Authorization: [REDACTED] to server"
    out = redact_text("sent Authorization: Bearer abc.def to server")
    assert "abc.def" not in out
    assert out == "sent Authorization: [REDACTED] to server"
    out = redact_text(
        'sent Authorization: Digest username="bob", '
        'response="abc123" next')
    assert "abc123" not in out
    assert "bob" not in out
    out = redact_text("Authorization=Basic dXNlcjpwYXNz next")
    assert "dXNlcjpwYXNz" not in out
    assert out == "Authorization=[REDACTED] next"
    out = redact_text("sent X-Api-Key: KEY123 to server")
    assert out == "sent X-Api-Key: [REDACTED] to server"


@pytest.mark.parametrize("text,secret", [
    ("client_secret=AAA111&ok=1", "AAA111"),
    ("db_password=BBB222", "BBB222"),
    ("private_key=CCC333", "CCC333"),
    ("session_token=DDD444", "DDD444"),
    ("aws_secret_access_key=EEE555", "EEE555"),
    ("signature=FFF666", "FFF666"),
    ("x_signature=GGG777", "GGG777"),
    ("clientSecret=HHH888", "HHH888"),
    ("dbPassword=III999", "III999"),
    ("privateKey=JJJ000", "JJJ000"),
    ("sessionToken=KKK111", "KKK111"),
    ("https://x.test/?X-Amz-Signature=LLL222&ok=1", "LLL222"),
    ("password_hash=MMM333", "MMM333"),
    ("token_value=NNN444", "NNN444"),
])
def test_redact_compound_secret_names(text, secret):
    out = redact_text(text)
    assert secret not in out
    assert "[REDACTED]" in out
    if "ok=1" in text:
        assert "ok=1" in out


def test_redact_value_compound_secret_keys():
    data = redact_value({
        "client_secret": "AAA", "db_password": "BBB",
        "private_key": "CCC", "session_token": "DDD",
        "signature": "EEE", "clientSecret": "FFF",
        "nested": {"aws_secret_access_key": "GGG"},
        "monkey": "banana", "sort_key": "name",
        "keyboard": "us", "token_count": 42,
        "author": "bob", "count": 3})
    for name in ("client_secret", "db_password", "private_key",
                 "session_token", "signature", "clientSecret"):
        assert data[name] == "[REDACTED]", name
    assert data["nested"]["aws_secret_access_key"] == "[REDACTED]"
    assert data["monkey"] == "banana"
    assert data["sort_key"] == "name"
    assert data["keyboard"] == "us"
    assert data["token_count"] == 42
    assert data["author"] == "bob"
    assert data["count"] == 3


def test_redact_escaped_json_assignments():
    out = redact_text(r'{\"password\": \"hunter2\"}')
    assert "hunter2" not in out
    assert out == r'{\"password\": \"[REDACTED]\"}'
    out = redact_text(
        r'{\"client_secret\": \"AAA111\", \"user\": \"bob\"}')
    assert "AAA111" not in out
    assert "bob" in out
    out = redact_text(r'{\"password\": \"correct horse battery\"}')
    for word in ("correct", "horse", "battery"):
        assert word not in out
    innocuous = r'{\"sort_key\": \"name\", \"monkey\": \"banana\"}'
    assert redact_text(innocuous) == innocuous


def test_redact_multi_word_password_values():
    for text in (
            '"password": "correct horse battery staple"',
            "password: correct horse battery staple",
            "password=correct horse battery staple",
            "db_password: correct horse battery staple"):
        out = redact_text(text)
        for word in ("correct", "horse", "battery", "staple"):
            assert word not in out, text
        assert "[REDACTED]" in out
    out = redact_text("password: correct horse; user: bob")
    assert "correct" not in out and "horse" not in out
    assert "user: bob" in out
    out = redact_text("https://x.test/p?password=correct horse&ok=1")
    assert "correct" not in out and "horse" not in out
    assert "ok=1" in out


def test_redact_innocuous_names_kept():
    text = ("monkey=banana sort_key=name keyboard=us "
            "token_count=42 sortKey=name public_key=PUB123 "
            "token_type=Bearer password_policy=strict")
    assert redact_text(text) == text
    assert redact_text(
        "https://x.test/p?monkey=banana&ok=1") == \
        "https://x.test/p?monkey=banana&ok=1"


def test_redact_following_assignment_not_swallowed():
    out = redact_text("token=abc123 password=hunter2")
    assert "abc123" not in out
    assert "hunter2" not in out
    out = redact_text("note: token=abc123")
    assert "abc123" not in out


def test_redact_private_key_block_keeps_public_key():
    out = redact_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIsecret\n"
        "-----END RSA PRIVATE KEY----- after")
    assert "MIIsecret" not in out
    assert "after" in out
    public = ("-----BEGIN PUBLIC KEY-----\nMIIpublic\n"
              "-----END PUBLIC KEY-----")
    assert redact_text(public) == public
