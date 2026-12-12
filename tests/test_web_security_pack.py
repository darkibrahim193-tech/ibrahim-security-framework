"""Advanced Web Security category: tools 42-51 (60 total, Exit 61)."""
import ast
import os

from isf.plugins import get_plugin, get_plugins
from isf.web_security.core.config import ScanConfig
from isf.web_security.lab.vuln_lab import make_server
from isf.web_security.modules import ALL_MODULES
from isf.web_security.runner import run_scan

EXPECTED = [
    (42, "adv-sqli", "SQLi Analyzer"),
    (43, "adv-xss", "XSS Analyzer"),
    (44, "adv-csrf", "CSRF Checker"),
    (45, "adv-idor", "IDOR/BOLA Checker"),
    (46, "adv-ssrf", "SSRF Detector"),
    (47, "adv-ssti", "SSTI Detector"),
    (48, "adv-traversal", "Path Traversal"),
    (49, "adv-smuggling", "Smuggling Config"),
    (50, "adv-misconfig", "Misconfig Scanner"),
    (51, "adv-api", "API Security"),
]


def test_adv_tools_menu_numbers():
    plugins = get_plugins()
    assert len(plugins) == 60
    for number, slug, name in EXPECTED:
        plugin = plugins[number - 1]
        assert plugin.slug == slug
        assert plugin.name == name
        assert plugin.category == "Advanced Web Security"
        assert plugin.requires_authorization is True
    # Existing numbering unchanged at the boundary.
    assert plugins[40].slug == "quarantine"  # tool 41
    assert get_plugin("adv-api") is not None


def test_pack_modules_and_python38_grammar():
    assert len(ALL_MODULES) == 10
    root = os.path.join(os.path.dirname(__file__), "..", "isf",
                        "web_security")
    count = 0
    for dirpath, _dirs, files in os.walk(root):
        if "__pycache__" in dirpath:
            continue
        for name in files:
            if name.endswith(".py"):
                with open(os.path.join(dirpath, name),
                          encoding="utf-8") as fh:
                    ast.parse(fh.read(), feature_version=8)
                count += 1
    assert count >= 20


def test_lab_scan_all_modules():
    server, base = make_server(0)
    try:
        findings = run_scan(ScanConfig(
            target=base + "/", permission=True, max_pages=30,
            cookie="session=user1", second_cookie="session=user2",
            allow_private=True,
            stored_submit_url=base + "/comment",
            stored_view_url=base + "/comments"))
    finally:
        server.shutdown()
    modules = {f.module for f in findings}
    for name in ("sqli", "xss", "csrf", "idor", "ssrf", "ssti",
                 "traversal", "misconfig", "api"):
        assert name in modules, name
    assert all(f.confidence in ("confirmed", "probable", "likely",
                                "possible", "informational")
               for f in findings)
    assert all(0 <= f.confidence_score <= 100 for f in findings)


def test_permission_refusal_zero_requests():
    server, base = make_server(0)
    try:
        try:
            run_scan(ScanConfig(target=base + "/", permission=False))
            raise AssertionError("should have refused")
        except PermissionError:
            pass
    finally:
        server.shutdown()


# --- Regression tests: redirect/auth/redaction/report hardening ---

import math as _math
import os as _os
import stat as _stat
import tempfile as _tempfile
import threading as _threading
import time as _time
import urllib.request as _urlrequest
from http.server import BaseHTTPRequestHandler as _Handler
from http.server import ThreadingHTTPServer as _Server
from unittest import mock as _mock

from isf.web_security import cli as _cli
from isf.web_security import menu as _menu
from isf.web_security.core.context import ScanContext as _ScanContext
from isf.web_security.core.crawler import Page as _Page
from isf.web_security.core.crawler import crawl as _crawl
from isf.web_security.core.finding import Finding as _Finding
from isf.web_security.core.http_client import (
    MAX_BODY_BYTES as _MAX_BODY,
    HttpClient as _HttpClient,
    Response as _Response,
    _BlockedRedirect,
    _RedirectHandler,
)
from isf.web_security.core.report import (
    redact_findings as _redact_findings,
    render_console as _render_console,
    write_json as _write_json,
)
from isf.web_security.core.utils import redact as _redact
from isf.web_security.modules import api_security as _api_module
from isf.web_security.modules import misconfig as _misconfig_module


def _local_server(routes):
    """routes: path -> (status, headers dict, body bytes or callable)."""
    hits = []

    class Handler(_Handler):
        def log_message(self, *args):
            pass

        def _handle(self):
            hits.append((self.path, dict(self.headers)))
            route = routes.get(self.path.split("?")[0])
            if route is None:
                self.send_response(404)
                self.end_headers()
                self.wfile.write(b"not found")
                return
            if callable(route):
                route(self)
                return
            status, headers, body = route
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _handle
        do_POST = _handle
        do_OPTIONS = _handle

    server = _Server(("127.0.0.1", 0), Handler)
    thread = _threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:{0}".format(server.server_address[1]), hits


def _client(base, **kwargs):
    kwargs.setdefault("target", base + "/")
    kwargs.setdefault("permission", True)
    kwargs.setdefault("allow_private", True)
    return _HttpClient(ScanConfig(**kwargs))


def test_redirect_cross_host_and_downgrade_blocked():
    # Batch 2 (M-18): a redirect outside the declared origin
    # (different host/port, or an https -> http downgrade) is
    # blocked and reported, never followed, so credentials are
    # never sent cross-origin.
    req = _urlrequest.Request(
        "https://example.com/a",
        headers={"Cookie": "s=abc123", "Authorization": "Bearer t",
                 "X-Api-Key": "k", "X-Custom-Auth": "z", "X-Keep": "1"})
    handler = _RedirectHandler("https://example.com/a")
    for new_url in ("https://other.example/b", "http://example.com/b",
                    "https://example.com:8443/b"):
        try:
            handler.redirect_request(req, None, 302, "Found", {},
                                     new_url)
            raise AssertionError(
                "out-of-scope redirect not blocked: " + new_url)
        except _BlockedRedirect:
            pass
    same = handler.redirect_request(req, None, 302, "Found", {},
                                    "https://example.com/b")
    assert "cookie" in {k.lower() for k in same.headers}
    try:
        handler.redirect_request(req, None, 302, "Found", {},
                                 "http://169.254.169.254/latest")
        raise AssertionError("private redirect not blocked")
    except _BlockedRedirect:
        pass


def test_redirect_private_blocked_and_same_host_keeps_cookie():
    other, other_base, other_hits = _local_server(
        {"/admin": (200, {}, b"secret")})
    server, base, hits = _local_server({
        "/to-private": (302, {"Location": other_base + "/admin"}, b""),
        "/to-same": (302, {"Location": "/landing"}, b""),
        "/landing": (200, {}, b"landed"),
    })
    try:
        client = _client(base, cookie="session=abc123456")
        blocked = client.get(base + "/to-private")
        assert blocked.status == 0 and "BlockedRedirect" in blocked.error
        assert other_hits == []
        landed = client.get(base + "/to-same")
        assert landed.status == 200 and landed.body == "landed"
        landing_headers = [h for path, h in hits if path == "/landing"][0]
        assert landing_headers.get("Cookie") == "session=abc123456"
    finally:
        server.shutdown()
        other.shutdown()


def test_body_cap_and_total_deadline():
    big = b"A" * (_MAX_BODY + 1024 * 1024)

    def drip(handler):
        handler.send_response(200)
        handler.send_header("Content-Length", str(1024 * 1024))
        handler.end_headers()
        try:
            for _ in range(30):
                handler.wfile.write(b"x" * 1024)
                handler.wfile.flush()
                _time.sleep(0.1)
        except (BrokenPipeError, ConnectionResetError):
            pass

    server, base, _hits = _local_server(
        {"/big": (200, {}, big), "/drip": drip})
    try:
        client = _client(base, timeout=5)
        resp = client.get(base + "/big")
        assert resp.status == 200
        assert len(resp.body.encode()) == _MAX_BODY
        slow = _client(base, timeout=0.3)
        started = _time.time()
        resp = slow.get(base + "/drip")
        assert _time.time() - started < 2.0
        assert "deadline" in resp.error
    finally:
        server.shutdown()


def test_unauthenticated_strips_all_auth_headers():
    server, base, hits = _local_server({"/echo": (200, {}, b"ok")})
    try:
        client = _client(
            base, cookie="session=abc123456",
            headers={"Authorization": "Bearer tok123456",
                     "X-Api-Key": "key123456",
                     "X-Custom-Token": "custom123456",
                     "X-Keep": "1"})
        client.get(base + "/echo")
        client.get(base + "/echo", cookie="")
        client.post(base + "/echo", data={"a": "b"}, unauthenticated=True)
        auth_names = {"cookie", "authorization", "x-api-key",
                      "x-custom-token"}
        first = {k.lower() for k in hits[0][1]}
        assert auth_names <= first
        for _path, headers in hits[1:]:
            names = {k.lower() for k in headers}
            assert not (names & auth_names), names
            assert "x-keep" in names
    finally:
        server.shutdown()


def test_crawler_and_context_drop_off_host_pages():
    other, other_base, _other_hits = _local_server(
        {"/page": (200, {"Content-Type": "text/html"},
                   b'<a href="/x?q=1">x</a>')})
    server, base, _hits = _local_server({
        "/": (302, {"Location": other_base + "/page?q=9"}, b""),
    })
    try:
        pages = _crawl(_client(base), base + "/", 5)
        assert pages == []
    finally:
        server.shutdown()
        other.shutdown()
    ctx = _ScanContext(
        config=ScanConfig(target="http://127.0.0.1:8000/"),
        pages=[_Page(url="http://127.0.0.1:9999/api/x?id=1",
                     body='<a href="http://127.0.0.1:9999/y?id=2">y</a>'),
               _Page(url="http://127.0.0.1:8000/item?id=3", body="")])
    urls = [url for url, _param, _value in ctx.param_urls()]
    assert urls == ["http://127.0.0.1:8000/item?id=3"]
    assert ctx.target_page().url == "http://127.0.0.1:8000/item?id=3"


def test_misconfig_and_api_candidates_same_host_only():
    recorded = []

    class FakeClient(object):
        def get(self, url, **kwargs):
            recorded.append(url)
            return _Response(url=url, status=404, body="")

        def post(self, url, **kwargs):
            recorded.append(url)
            return _Response(url=url, status=404, body="")

        def request(self, method, url, **kwargs):
            recorded.append(url)
            return _Response(url=url, status=404, body="")

    target = "http://127.0.0.1:8000/"
    ctx = _ScanContext(
        client=FakeClient(), config=ScanConfig(target=target),
        pages=[_Page(url="http://127.0.0.1:9999/api/data", status=200,
                     body="")],
        baseline=_Response(url=target, status=404, body=""))
    _api_module.run(ctx)
    _misconfig_module.run(ctx)
    assert recorded
    assert all(url.startswith("http://127.0.0.1:8000") for url in recorded)


def test_config_secrets_min_length_and_finite_numbers():
    cfg = ScanConfig(target="http://127.0.0.1/", cookie="a=1; b=longvalue1",
                     second_cookie="short",
                     headers={"Authorization": "Bearer longtoken1",
                              "X-Api-Key": "tiny"})
    secrets = cfg.secrets()
    assert "1" not in secrets and "short" not in secrets
    assert "tiny" not in secrets
    assert "longvalue1" in secrets
    assert "Bearer longtoken1" in secrets
    for bad in (_math.inf, -_math.inf, _math.nan):
        cfg = ScanConfig(timeout=bad, delay=bad)
        assert cfg.timeout == 10.0 and cfg.delay == 0.0


def test_stored_urls_must_be_same_host():
    for field in ("stored_submit_url", "stored_view_url"):
        cfg = ScanConfig(target="http://127.0.0.1:8000/", permission=True,
                         **{field: "http://127.0.0.1:9999/comment"})
        try:
            run_scan(cfg)
            raise AssertionError("off-host stored URL accepted")
        except ValueError:
            pass
    cfg = ScanConfig(target="http://127.0.0.1:8000/",
                     stored_submit_url="http://127.0.0.1:8000/comment",
                     stored_view_url="http://127.0.0.1:8000/comments")
    cfg.validate_stored_urls()  # same host: no error


def test_redact_expanded_patterns():
    cases = [
        ("Cookie: session=abc123; theme=dark; other=xyz789",
         ["abc123", "dark", "xyz789"]),
        ("Set-Cookie: session=abc123; HttpOnly; Path=/", ["abc123"]),
        ('{"token": "abc123", "password": "hunter2", "user": "bob"}',
         ["abc123", "hunter2"]),
        ("{'accessToken': 'abc123', 'csrf_token': 'zzz999'}",
         ["abc123", "zzz999"]),
        ("https://user:pass123@example.com/x?auth_token=abc&ok=1"
         "&key=secretkey&accessToken=t2value&session_id=s1value"
         "&csrf_token=c1value",
         ["pass123", "secretkey", "t2value", "s1value", "c1value"]),
        ("Authorization: Bearer abc.def-123", ["abc.def-123"]),
        ("sessionid=abc123; csrftoken=xyz789; normal=keepme",
         ["abc123", "xyz789"]),
    ]
    for text, bad_values in cases:
        cleaned = _redact(text, [])
        for bad in bad_values:
            assert bad not in cleaned, (text, cleaned)
    assert "keepme" in _redact(cases[-1][0], [])
    assert "ok=1" in _redact(cases[4][0], [])


def test_report_remediation_redacted_mode_symlink_and_ansi():
    finding = _Finding(
        module="api", title="T\x1b[31mred\x1b[0m", severity="high",
        evidence="bad \x1b]8;;http://evil.example\x07link\x1b]8;;\x07 "
                 "token=abc123456",
        remediation="rotate password=hunter2secret now")
    cleaned = _redact_findings([finding], [])[0]
    assert "hunter2secret" not in cleaned.remediation
    console = _render_console([finding], color=False)
    assert "\x1b" not in console and "abc123456" not in console
    with _tempfile.TemporaryDirectory() as tmp:
        path = _os.path.join(tmp, "report.json")
        _write_json([finding], path, secrets=[])
        assert _stat.S_IMODE(_os.stat(path).st_mode) == 0o600
        with open(path, encoding="utf-8") as handle:
            assert "hunter2secret" not in handle.read()
        target = _os.path.join(tmp, "target.json")
        with open(target, "w", encoding="utf-8") as handle:
            handle.write("original")
        link = _os.path.join(tmp, "link.json")
        _os.symlink(target, link)
        try:
            _write_json([finding], link, secrets=[])
            raise AssertionError("symlink report path followed")
        except OSError:
            pass
        with open(target, encoding="utf-8") as handle:
            assert handle.read() == "original"


def test_cli_report_oserror_and_keyboard_interrupt():
    argv = ["http://127.0.0.1:8000/", "--i-have-permission",
            "--format", "json", "--no-color"]
    with _mock.patch.object(_cli, "run_scan", return_value=[]), \
            _mock.patch.object(_cli, "write_json",
                               side_effect=OSError("disk full")):
        assert _cli.main(argv) == 1
    with _mock.patch.object(_cli, "run_scan",
                            side_effect=KeyboardInterrupt):
        assert _cli.main(argv) == 130


def test_menu_report_oserror_and_keyboard_interrupt():
    answers = ["http://127.0.0.1:8000/", "all", "y", "y"]
    with _mock.patch("builtins.input", side_effect=list(answers)), \
            _mock.patch.object(_menu, "run_scan", return_value=[]), \
            _mock.patch.object(_menu, "write_json",
                               side_effect=OSError("disk full")):
        assert _menu.web_security_menu() == 1
    with _mock.patch("builtins.input", side_effect=list(answers)), \
            _mock.patch.object(_menu, "run_scan",
                               side_effect=KeyboardInterrupt):
        assert _menu.web_security_menu() == 130
