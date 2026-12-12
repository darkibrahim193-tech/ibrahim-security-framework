"""Batch 2 stabilization regressions.

H-3: a WAF-blocked (403) baseline scan is incomplete/inconclusive
with per-module attempted/completed/blocked accounting, and the
"matched the expected secure behaviour" wording appears only at
full coverage.

M-19: pack modules confirm only with control/canary differential
evidence; WAF/error/echo pages yield at most a POTENTIAL
CANDIDATE, with honest per-finding confidence scores (no blanket
95 from the wrapper). Tool 43 XSS classes are Confirmed /
Probable / Possible / Informational, and unsafe JS APIs alone are
informational, never confirmed XSS.

M-18: redirects stay inside the declared origin (host/port) or are
blocked/reported, credentials are never sent cross-origin/port,
and advanced IDOR refuses other-port object URLs before any
account header is sent.

All offline: mocked clients and local lab servers only.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote

from isf.plugins import web_security_tools as wst
from isf.plugins.advanced_web import check_idor
from isf.web_security.core.config import ScanConfig
from isf.web_security.core.context import ScanContext
from isf.web_security.core.coverage import ScanCoverage, ScanFindings
from isf.web_security.core.crawler import Page
from isf.web_security.core.finding import Finding
from isf.web_security.core.http_client import HttpClient, Response
from isf.web_security.core.report import (render_console, write_html,
                                          write_json)
from isf.web_security.lab.vuln_lab import make_server
from isf.web_security.modules import csrf as csrf_module
from isf.web_security.modules import idor as idor_module
from isf.web_security.modules import sqli as sqli_module
from isf.web_security.modules import ssrf as ssrf_module
from isf.web_security.modules import ssti as ssti_module
from isf.web_security.modules import traversal as traversal_module
from isf.web_security.modules import xss as xss_module
from isf.web_security.runner import run_scan
from tests.conftest import FakeResponse, make_ctx

TARGET = "http://target.example"
WAF_BODY = ("<html><body><h1>Attention Required</h1>"
            "<p>Request blocked by the web application firewall."
            "</p></body></html>")


class FakeClient:
    """Module client whose handler maps (url, kwargs) -> Response."""

    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.handler(url, kwargs)

    def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.handler(url, kwargs)

    def request(self, method, url, **kwargs):
        return self.get(url, **kwargs)


def _resp(url, status=200, body="", headers=None):
    return Response(url=url, status=status, body=body,
                    headers=headers or [("Content-Type",
                                         "text/html; charset=utf-8")])


def _ctx(handler, pages=None, **config_kwargs):
    config_kwargs.setdefault("target", TARGET + "/")
    config_kwargs.setdefault("permission", True)
    return ScanContext(client=FakeClient(handler),
                       config=ScanConfig(**config_kwargs),
                       pages=pages or [])


def _page(url, body, status=200, headers=None):
    return Page(url=url, status=status, body=body,
                headers=headers or [("Content-Type", "text/html")])


def _assert_none_confirmed(findings):
    assert all(f.confidence != "confirmed" for f in findings), findings
    assert all(f.status != "confirmed" for f in findings)


def _local_server(routes):
    hits = []

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _handle(self):
            hits.append((self.path, dict(self.headers)))
            route = routes.get(self.path.split("?")[0])
            if callable(route):
                route(self)
                return
            status, headers, body = route or (404, {}, b"not found")
            self.send_response(status)
            for key, value in headers.items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = _handle
        do_POST = _handle

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, "http://127.0.0.1:{0}".format(
        server.server_address[1]), hits


# ---------------------------------------------------------------------------
# H-3: coverage accounting and secure wording
# ---------------------------------------------------------------------------

def test_403_waf_baseline_scan_incomplete_not_secure(tmp_path):
    body = (WAF_BODY[:-14]
            + '<a href="/search?q=apple">search</a></body></html>')
    server, base, _hits = _local_server({
        "/": (403, {"Content-Type": "text/html"}, body.encode()),
        "/search": (403, {"Content-Type": "text/html"},
                    WAF_BODY.encode()),
    })
    try:
        findings = run_scan(ScanConfig(
            target=base + "/", permission=True,
            modules=["sqli", "xss"], allow_private=True, timeout=5))
    finally:
        server.shutdown()
        server.server_close()
    coverage = findings.coverage
    assert coverage is not None and not coverage.complete
    assert coverage.baseline_status == 403
    assert "baseline" in coverage.baseline_reason
    assert coverage.attempted > 0
    assert coverage.blocked > 0
    by_module = {e.module: e for e in coverage.modules}
    assert by_module["xss"].attempted >= 1
    assert by_module["xss"].blocked >= 1
    assert any(f.module == "scan" and "incomplete" in f.title
               for f in findings)
    _assert_none_confirmed(
        [f for f in findings if f.module in ("sqli", "xss")])

    console = render_console(findings, color=False)
    assert "secure behaviour" not in console
    assert "inconclusive" in console
    assert "Coverage:" in console

    json_path = str(tmp_path / "report.json")
    write_json(findings, json_path)
    payload = json.loads(open(json_path, encoding="utf-8").read())
    assert payload["coverage"]["complete"] is False
    assert payload["coverage"]["baseline_status"] == 403
    assert payload["verdict"] == \
        "findings_reported_incomplete_coverage"

    html_path = str(tmp_path / "report.html")
    write_html(findings, html_path)
    document = open(html_path, encoding="utf-8").read()
    assert "secure behaviour" not in document
    assert "Coverage" in document


def test_full_coverage_clean_scan_allows_secure_wording(tmp_path):
    server, base, _hits = _local_server({
        "/": (200, {"Content-Type": "text/html"},
              b'<html><body><a href="/?q=apple">home</a>'
              b"Results for apple</body></html>"),
    })
    try:
        findings = run_scan(ScanConfig(
            target=base + "/?q=apple", permission=True,
            modules=["xss"], allow_private=True, timeout=5))
    finally:
        server.shutdown()
        server.server_close()
    assert list(findings) == []
    assert findings.coverage.complete
    assert findings.coverage.attempted >= 1
    assert findings.coverage.completed == findings.coverage.attempted
    console = render_console(findings, color=False)
    assert "matched the expected secure behaviour" in console
    json_path = str(tmp_path / "report.json")
    write_json(findings, json_path)
    payload = json.loads(open(json_path, encoding="utf-8").read())
    assert payload["coverage"]["complete"] is True
    assert payload["verdict"] == "no_findings_full_coverage"


def test_404_baseline_scan_incomplete_not_secure():
    server, base, _hits = _local_server({
        "/missing": (404, {"Content-Type": "text/html"},
                     b"<html><body>not found</body></html>"),
    })
    try:
        findings = run_scan(ScanConfig(
            target=base + "/missing", permission=True,
            modules=["xss"], allow_private=True, timeout=5))
    finally:
        server.shutdown()
        server.server_close()
    assert not findings.coverage.complete
    assert findings.coverage.baseline_status == 404
    assert any("incomplete" in f.title for f in findings)
    assert "secure behaviour" not in render_console(
        findings, color=False)


def test_no_findings_without_coverage_is_inconclusive():
    console = render_console([], color=False)
    assert "secure behaviour" not in console
    assert "inconclusive" in console
    # Explicit complete coverage is the only secure wording path.
    coverage = ScanCoverage(baseline_status=200, pages_collected=1)
    console = render_console(ScanFindings([], coverage=coverage),
                             color=False)
    assert "matched the expected secure behaviour" in console
    blocked = ScanCoverage(
        baseline_status=403, pages_collected=1,
        baseline_reason="baseline returned HTTP 403")
    console = render_console(ScanFindings([], coverage=blocked),
                             color=False)
    assert "secure behaviour" not in console
    assert "inconclusive" in console


def test_blocked_probe_makes_coverage_partial():
    def route(handler):
        if "isfxss9z7" in handler.path:
            body = b"Too many requests"
            handler.send_response(429)
        else:
            body = b'<html><body><a href="/?q=apple">x</a></body></html>'
            handler.send_response(200)
            handler.send_header("Content-Type", "text/html")
        handler.send_header("Content-Length", str(len(body)))
        handler.end_headers()
        handler.wfile.write(body)

    server, base, _hits = _local_server({"/": route})
    try:
        findings = run_scan(ScanConfig(
            target=base + "/?q=apple", permission=True,
            modules=["xss"], allow_private=True, timeout=5))
    finally:
        server.shutdown()
        server.server_close()
    assert not findings.coverage.complete
    assert findings.coverage.blocked == 1
    assert any("incomplete" in f.title for f in findings)
    assert "secure behaviour" not in render_console(
        findings, color=False)


def test_module_error_makes_coverage_incomplete(monkeypatch):
    from isf.web_security import modules as modules_package

    def boom(name):
        raise RuntimeError("synthetic module failure")

    monkeypatch.setattr(modules_package, "load_module", boom)
    server, base, _hits = _local_server({
        "/": (200, {"Content-Type": "text/html"}, b"<html>ok</html>"),
    })
    try:
        findings = run_scan(ScanConfig(
            target=base + "/", permission=True, modules=["xss"],
            allow_private=True, timeout=5))
    finally:
        server.shutdown()
        server.server_close()
    assert not findings.coverage.complete
    assert findings.coverage.modules[0].status == "error"
    assert any("Module error" in f.title for f in findings)
    assert any("incomplete" in f.title for f in findings)


# ---------------------------------------------------------------------------
# M-19: SQLi
# ---------------------------------------------------------------------------

def _sqli_ctx(probe_status, probe_body, control_body="clean results"):
    def handler(url, kwargs):
        decoded = unquote(url)
        if "isfcontrol9z7" in decoded:
            return _resp(url, 200, control_body)
        if decoded.endswith("'") or "%27" in url and "AND" not in decoded \
                and "SLEEP" not in decoded:
            return _resp(url, probe_status, probe_body)
        return _resp(url, 200, "search results apple banana")
    return _ctx(handler, pages=[_page(TARGET + "/search?q=apple",
                                      "results")])


def test_sqli_waf_error_page_not_confirmed():
    ctx = _sqli_ctx(403, WAF_BODY + " sql syntax error near probe")
    findings = sqli_module.run(ctx)
    _assert_none_confirmed(findings)
    assert findings and findings[0].confidence == "possible"
    assert findings[0].confidence_score == 35
    assert "POTENTIAL CANDIDATE" in findings[0].evidence


def test_sqli_error_confirmed_with_control_differential():
    ctx = _sqli_ctx(200, "SQL syntax error near '' at line 1")
    findings = sqli_module.run(ctx)
    assert len(findings) == 1
    assert findings[0].confidence == "confirmed"
    assert findings[0].confidence_score == 92


def test_sqli_error_also_on_control_not_confirmed():
    ctx = _sqli_ctx(200, "SQL syntax error near ''",
                    control_body="SQL syntax error near control")
    findings = sqli_module.run(ctx)
    _assert_none_confirmed(findings)


# ---------------------------------------------------------------------------
# M-19: XSS (tool 43 classes)
# ---------------------------------------------------------------------------

def _xss_ctx(handler, pages=None):
    return _ctx(handler, pages=pages or [
        _page(TARGET + "/search?q=apple", "results")])


def test_xss_waf_echo_page_not_confirmed():
    def handler(url, kwargs):
        if "isfxss9z7" in unquote(url):
            return _resp(url, 403,
                         WAF_BODY + " blocked value: "
                         + xss_module.PAYLOAD)
        return _resp(url, 200, "search results")
    findings = xss_module.run(_xss_ctx(handler))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "possible"
    assert findings[0].confidence_score == 35


def test_xss_reflected_html_context_confirmed():
    def handler(url, kwargs):
        if "isfxss9z7" in unquote(url):
            return _resp(url, 200, "<div>Results for "
                         + xss_module.PAYLOAD + "</div>")
        return _resp(url, 200, "search results")
    findings = xss_module.run(_xss_ctx(handler))
    assert findings[0].confidence == "confirmed"
    assert findings[0].confidence_score == 92


def test_xss_attribute_context_and_json_are_candidates():
    def attr_handler(url, kwargs):
        if "isfxss9z7" in unquote(url):
            return _resp(url, 200, '<input value="'
                         + xss_module.PAYLOAD + '">')
        return _resp(url, 200, "search results")
    findings = xss_module.run(_xss_ctx(attr_handler))
    assert findings[0].confidence == "probable"

    def json_handler(url, kwargs):
        if "isfxss9z7" in unquote(url):
            return _resp(url, 200, '{"q": "' + xss_module.PAYLOAD + '"}',
                         headers=[("Content-Type", "application/json")])
        return _resp(url, 200, "search results")
    findings = xss_module.run(_xss_ctx(json_handler))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "possible"


def test_xss_dom_classes_sink_alone_informational():
    sink_only = _page(
        TARGET + "/page",
        "<script>el.innerHTML = safeText;</script>")
    findings = xss_module.run(_ctx(
        lambda url, kwargs: _resp(url, 404, "not found"),
        pages=[sink_only]))
    assert len(findings) == 1
    assert findings[0].confidence == "informational"
    assert findings[0].severity == "info"

    source_sink = _page(
        TARGET + "/dom",
        "<script>var d = location.hash; el.innerHTML = d;</script>")
    findings = xss_module.run(_ctx(
        lambda url, kwargs: _resp(url, 404, "not found"),
        pages=[source_sink]))
    assert findings[0].confidence == "probable"
    _assert_none_confirmed(findings)

    waf_page = _page(
        TARGET + "/blocked",
        "<script>var d = location.hash; el.innerHTML = d;</script>",
        status=403)
    findings = xss_module.run(_ctx(
        lambda url, kwargs: _resp(url, 404, "not found"),
        pages=[waf_page]))
    assert findings == []


# ---------------------------------------------------------------------------
# M-19: SSTI / traversal / SSRF
# ---------------------------------------------------------------------------

def _ssti_ctx(handler):
    return _ctx(handler, pages=[_page(TARGET + "/render?name=Guest",
                                      "hello")])


def test_ssti_waf_page_numbers_not_confirmed():
    def handler(url, kwargs):
        if "7*7" in unquote(url) or "8*8" in unquote(url):
            return _resp(url, 403, WAF_BODY + " error 49 reference 64")
        return _resp(url, 200, "Hello Guest")
    findings = ssti_module.run(_ssti_ctx(handler))
    _assert_none_confirmed(findings)
    assert findings == []


def test_ssti_baseline_numbers_no_differential():
    def handler(url, kwargs):
        return _resp(url, 200, "Hello Guest, 49 items, page 64")
    assert ssti_module.run(_ssti_ctx(handler)) == []


def test_ssti_both_canaries_confirmed_single_probable():
    def both(url, kwargs):
        decoded = unquote(url)
        if "{{7*7}}" in decoded:
            return _resp(url, 200, "Hello Guest49")
        if "{{8*8}}" in decoded:
            return _resp(url, 200, "Hello Guest64")
        return _resp(url, 200, "Hello Guest")
    findings = ssti_module.run(_ssti_ctx(both))
    assert findings[0].confidence == "confirmed"
    assert findings[0].confidence_score == 93

    def single(url, kwargs):
        if "{{7*7}}" in unquote(url):
            return _resp(url, 200, "Hello Guest49")
        return _resp(url, 200, "Hello Guest")
    findings = ssti_module.run(_ssti_ctx(single))
    assert findings[0].confidence == "probable"
    _assert_none_confirmed(findings)


def _traversal_ctx(handler):
    return _ctx(handler, pages=[_page(TARGET + "/files?name=readme.txt",
                                      "readme")])


def test_traversal_waf_marker_not_confirmed():
    def handler(url, kwargs):
        if "secret" in unquote(url):
            return _resp(url, 403,
                         WAF_BODY + traversal_module.MARKER)
        return _resp(url, 200, "public readme")
    findings = traversal_module.run(_traversal_ctx(handler))
    _assert_none_confirmed(findings)
    assert findings == []


def test_traversal_control_also_serves_marker_possible():
    def handler(url, kwargs):
        if "secret" in unquote(url):
            return _resp(url, 200, traversal_module.MARKER + " file")
        return _resp(url, 200, "public readme")
    findings = traversal_module.run(_traversal_ctx(handler))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "possible"


def test_traversal_genuine_marker_confirmed():
    def handler(url, kwargs):
        decoded = unquote(url)
        if "../secret" in decoded or "..\\secret" in decoded:
            return _resp(url, 200, traversal_module.MARKER + " file")
        if "secret.txt" in decoded:
            return _resp(url, 404, "not found")
        return _resp(url, 200, "public readme")
    findings = traversal_module.run(_traversal_ctx(handler))
    assert findings[0].confidence == "confirmed"
    assert findings[0].confidence_score == 94


def _ssrf_ctx(handler):
    return _ctx(handler, pages=[
        _page(TARGET + "/fetch?url=https://example.com/", "fetch")])


def test_ssrf_waf_marker_and_error_not_confirmed():
    def marker_handler(url, kwargs):
        if "canary" in unquote(url):
            return _resp(url, 403, WAF_BODY + " ISF-CANARY-OK")
        return _resp(url, 200, "fetch page")
    findings = ssrf_module.run(_ssrf_ctx(marker_handler))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "possible"

    def error_handler(url, kwargs):
        if "canary" in unquote(url):
            return _resp(url, 403, WAF_BODY
                         + " connection refused for canary.invalid")
        return _resp(url, 200, "fetch page")
    findings = ssrf_module.run(_ssrf_ctx(error_handler))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "possible"


def test_ssrf_baseline_marker_no_confirmation_and_genuine():
    def baseline_marker(url, kwargs):
        return _resp(url, 200, "status ISF-CANARY-OK")
    findings = ssrf_module.run(_ssrf_ctx(baseline_marker))
    _assert_none_confirmed(findings)

    def genuine(url, kwargs):
        if "canary" in unquote(url):
            return _resp(url, 200, "fetched: ISF-CANARY-OK")
        return _resp(url, 200, "fetch page")
    findings = ssrf_module.run(_ssrf_ctx(genuine))
    assert findings[0].confidence == "confirmed"
    assert findings[0].confidence_score == 93


# ---------------------------------------------------------------------------
# M-19: IDOR / CSRF (pack)
# ---------------------------------------------------------------------------

def _idor_ctx(handler):
    return _ctx(handler,
                pages=[_page(TARGET + "/api/users/1", "{}")],
                cookie="session=user1", second_cookie="session=user2")


def test_idor_waf_login_page_same_for_everyone_no_finding():
    body = (WAF_BODY + "<p>private area, contact "
            "support@example.com, please sign in</p>"
            '<input type="password">')
    findings = idor_module.run(_idor_ctx(
        lambda url, kwargs: _resp(url, 200, body)))
    _assert_none_confirmed(findings)
    assert findings == []


def test_idor_genuine_cross_account_confirmed():
    body = '{"id": 1, "email": "user1@lab.example", "owner": "user1"}'

    def handler(url, kwargs):
        if kwargs.get("unauthenticated"):
            return _resp(url, 403, "forbidden")
        return _resp(url, 200, body)
    findings = idor_module.run(_idor_ctx(handler))
    assert findings[0].confidence == "confirmed"
    assert findings[0].confidence_score == 88


def test_idor_public_object_and_weak_fields_are_candidates():
    body = '{"id": 1, "email": "user1@lab.example", "owner": "user1"}'
    findings = idor_module.run(_idor_ctx(
        lambda url, kwargs: _resp(url, 200, body)))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "probable"

    weak = '{"id": 1, "owner": "user1", "username": "user1", ' \
           '"private": false}'

    def weak_handler(url, kwargs):
        if kwargs.get("unauthenticated"):
            return _resp(url, 403, "forbidden")
        return _resp(url, 200, weak)
    findings = idor_module.run(_idor_ctx(weak_handler))
    _assert_none_confirmed(findings)
    assert findings[0].confidence == "possible"


def test_csrf_never_confirmed_and_blocked_pages_skipped():
    waf = _page(
        TARGET + "/blocked",
        '<form action="/transfer" method="post">'
        '<input name="amount"></form>',
        status=403,
        headers=[("Set-Cookie", "session=abc; Path=/")])
    findings = csrf_module.run(_ctx(
        lambda url, kwargs: _resp(url, 404, "x"), pages=[waf]))
    assert findings == []

    login = _page(
        TARGET + "/login",
        '<form action="/login" method="post">'
        '<input name="username"><input type="password" '
        'name="password"></form>')
    findings = csrf_module.run(_ctx(
        lambda url, kwargs: _resp(url, 404, "x"), pages=[login]))
    assert findings == []

    genuine = _page(
        TARGET + "/transfer-page",
        '<form action="/transfer" method="post">'
        '<input name="amount"></form>',
        headers=[("Set-Cookie", "session=abc; Path=/"),
                 ("Set-Cookie", "theme=dark; Path=/")])
    findings = csrf_module.run(_ctx(
        lambda url, kwargs: _resp(url, 404, "x"), pages=[genuine]))
    _assert_none_confirmed(findings)
    classes = {f.title: f.confidence for f in findings}
    assert classes["State-changing form without anti-CSRF token"] \
        == "probable"
    cookie_classes = [f.confidence for f in findings
                      if f.title == "Cookie without SameSite protection"]
    assert "probable" in cookie_classes
    assert "informational" in cookie_classes


# ---------------------------------------------------------------------------
# M-19: wrapper per-finding confidence (no blanket 95)
# ---------------------------------------------------------------------------

def test_wrapper_uses_per_finding_confidence_scores(monkeypatch):
    findings = ScanFindings([
        Finding(module="xss", title="Reflected cross-site scripting",
                severity="high", confidence="confirmed",
                confidence_score=92),
        Finding(module="xss", title="DOM-based cross-site scripting",
                severity="medium", confidence="probable",
                confidence_score=58),
        Finding(module="xss", title="Unsafe JavaScript API usage",
                severity="info", confidence="informational",
                confidence_score=20),
    ], coverage=ScanCoverage(baseline_status=200, pages_collected=1))
    monkeypatch.setattr(wst, "run_scan", lambda config: findings)
    result = wst._run_module(
        make_ctx(target="https://93.184.216.34/",
                 options={"_authorization_confirmed": True}),
        "xss", "adv-xss", "XSS Analyzer")
    scores = [f["confidence"] for f in result.findings]
    assert scores == [92, 58, 20]
    assert 95 not in scores
    statuses = [f["status"] for f in result.findings]
    assert statuses == ["confirmed", "potential_candidate",
                        "informational"]
    assert result.extra["coverage"]["complete"] is True


def test_lab_genuine_findings_still_confirmed():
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
        server.server_close()
    assert findings.coverage.complete
    confirmed_modules = {f.module for f in findings
                         if f.confidence == "confirmed"}
    for name in ("sqli", "xss", "ssrf", "ssti", "traversal"):
        assert name in confirmed_modules, name
    # The lab /fetch error echo is a candidate now, not confirmed.
    assert not any(f.module == "xss" and f.confidence == "confirmed"
                   and f.confidence_score == 95 for f in findings)


# ---------------------------------------------------------------------------
# M-18: redirect scope and credential containment
# ---------------------------------------------------------------------------

def test_cross_port_redirect_blocked_and_reported():
    other, other_base, other_hits = _local_server({
        "/admin": (200, {}, b"other service")})
    server, base, _hits = _local_server({
        "/jump": (302, {"Location": other_base + "/admin"}, b""),
        "/stay": (302, {"Location": "/landing"}, b""),
        "/landing": (200, {}, b"landed"),
    })
    try:
        client = HttpClient(ScanConfig(
            target=base + "/", permission=True, allow_private=True,
            cookie="session=abc123456"))
        blocked = client.get(base + "/jump")
        assert blocked.status == 0
        assert "BlockedRedirect" in blocked.error
        assert "outside declared scope" in blocked.error
        assert other_hits == []  # request never sent to other port
        landed = client.get(base + "/stay")
        assert landed.status == 200 and landed.body == "landed"
    finally:
        server.shutdown()
        server.server_close()
        other.shutdown()
        other.server_close()


def test_credentials_never_sent_cross_origin_or_port():
    other, other_base, other_hits = _local_server({
        "/echo": (200, {}, b"ok")})
    server, base, hits = _local_server({
        "/echo": (200, {}, b"ok")})
    try:
        client = HttpClient(ScanConfig(
            target=base + "/", permission=True, allow_private=True,
            cookie="session=abc123456",
            headers={"Authorization": "Bearer tok123456"}))
        assert client.get(base + "/echo").status == 200
        assert hits[0][1].get("Cookie") == "session=abc123456"
        # Direct request to another (private) port is blocked by
        # SSRF pinning before anything is sent.
        blocked = client.get(other_base + "/echo")
        assert blocked.status == 0
        assert other_hits == []
    finally:
        server.shutdown()
        server.server_close()
        other.shutdown()
        other.server_close()

    # A direct cross-origin request that is sent (public host)
    # carries no cookie or auth header.
    sent = []

    class _FakeResponse:
        status = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def geturl(self):
            return sent[-1].full_url

        def getcode(self):
            return 200

        def read(self, size=-1):
            return b"ok"

    class _FakeOpener:
        def open(self, request, timeout=None):
            sent.append(request)
            return _FakeResponse()

    client = HttpClient(ScanConfig(
        target="https://93.184.216.34/", permission=True,
        cookie="session=abc123456",
        headers={"Authorization": "Bearer tok123456"}))
    client._opener = lambda url, deadline: _FakeOpener()
    assert client.get("https://93.184.216.34/echo").status == 200
    same_names = {k.lower() for k in sent[-1].headers}
    assert "cookie" in same_names and "authorization" in same_names
    assert client.get("https://93.184.216.34:8443/echo").status == 200
    cross_names = {k.lower() for k in sent[-1].headers}
    assert "cookie" not in cross_names
    assert "authorization" not in cross_names


def test_advanced_idor_other_port_header_never_sent():
    calls = []

    def get_fn(session, url, timeout, allow_private, headers):
        calls.append((url, headers))
        raise AssertionError("must not fetch")

    headers_a = ["Cookie: session=account-a-secret"]
    headers_b = ["Cookie: session=account-b-secret"]
    for object_url in (
            "https://example.com:8443/api/orders/1",
            "http://example.com/api/orders/1",
            "https://other.example/api/orders/1"):
        result = check_idor([object_url], headers_a, headers_b,
                            base_url="https://example.com",
                            get_fn=get_fn)
        assert result["status"] == "error", object_url
        assert "no account header was sent" in result["error"]
    assert calls == []


def test_advanced_idor_same_origin_explicit_port_allowed():
    body = '{"id": 1, "email": "a@example.com"}'
    calls = []

    def get_fn(session, url, timeout, allow_private, headers):
        calls.append((url, dict(headers or {})))
        cookie = (headers or {}).get("Cookie", "")
        if "account-b" in cookie:
            return FakeResponse(403, {}, "denied", url=url)
        if "account-a" in cookie:
            return FakeResponse(200, {}, body, url=url)
        return FakeResponse(401, {}, "unauthorized", url=url)

    result = check_idor(
        ["https://example.com:443/api/orders/1"],
        ["Cookie: session=account-a-secret"],
        ["Cookie: session=account-b-secret"],
        base_url="https://example.com", get_fn=get_fn)
    assert result["status"] == "ok"
    assert len(calls) == 3
    assert result["findings"] == []
