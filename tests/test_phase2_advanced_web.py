"""Tests for ISF v8.0.0 Phase 2 — Advanced Web Security.

Covers the five check families in ``isf/plugins/advanced_web.py``
(API security, IDOR/BOLA, SSTI, CSRF, advanced XSS), their
integration into the existing ``vuln-scan`` / ``sqli-xss`` tools and
CLI flags, and the safety contract: authorization refusal, SSRF
blocking, malformed input, secret redaction, request caps, and the
unchanged 41-tool menu.

No public third-party website is tested: mocked transports cover the
unit cases and a local http.server lab on 127.0.0.1
(allow_private=True) covers real-transport integration.
"""

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote_plus, urlparse

import pytest

from isf.core.report import render_json
from isf.core.utils import SSRFBlockedError
from isf.main import build_parser, main, validate_plugin_cli_flags
from isf.plugins import MENU_ORDER, get_plugins
from isf.plugins.advanced_web import (
    API_PROBE_PATHS,
    SSTI_PROBES,
    analyze_api,
    analyze_csrf,
    analyze_xss_advanced,
    check_idor,
    check_ssti,
    dom_signals,
    merge_header_specs,
    parse_cookie_attributes,
    parse_forms,
    redact_text,
    reflection_contexts,
    validate_http_url,
)
from isf.plugins.ethical_tools import run_sqli_xss, run_vuln_scan
from tests.conftest import FakeResponse, make_ctx

BASE = "https://example.com"


def _router(routes, default=(404, {}, "not found")):
    """Build a get_fn serving ``routes`` keyed by path; records calls."""
    calls = []

    def get_fn(session, url, timeout, allow_private, headers):
        calls.append({"url": url, "headers": dict(headers or {})})
        path = urlparse(url).path or "/"
        route = routes.get(path, default)
        if callable(route):
            return route(url, headers or {})
        status, resp_headers, text = route
        return FakeResponse(status_code=status, headers=resp_headers,
                            text=text, url=url)

    get_fn.calls = calls
    return get_fn


def _titles(result):
    return [f["title"] for f in result["findings"]]


# ---------------------------------------------------------------------------
# Shared helpers / safety contract
# ---------------------------------------------------------------------------

def test_menu_and_tool_count_unchanged():
    plugins = get_plugins()
    assert len(plugins) == 60
    assert [p.slug for p in plugins] == list(MENU_ORDER)
    assert validate_plugin_cli_flags(build_parser()) == []


def test_validate_http_url_rejects_malformed():
    for bad in ("", "ftp://example.com", "https://user:pass@example.com",
                "https://exa mple.com", "https://"):
        with pytest.raises(ValueError):
            validate_http_url(bad)
    assert validate_http_url("example.com/x?q=1") == "https://example.com/x?q=1"


def test_redact_text_hides_secrets():
    text = redact_text(
        "Authorization: Bearer abcdefgh12345678 Cookie: session=topsecret "
        '{"password": "hunter2"} eyJabcdefghij.klmnop.qrstuv')
    for secret in ("abcdefgh12345678", "topsecret", "hunter2", "eyJabcdefghij"):
        assert secret not in text
    assert "<redacted>" in text


def test_merge_header_specs_validation():
    assert merge_header_specs(["Cookie: session=abc", "X-Api-Key: k"]) == {
        "Cookie": "session=abc", "X-Api-Key": "k"}
    for bad in ("no-colon", "Bad Name: value", "Cookie:", "Cookie: a\r\nB: c"):
        with pytest.raises(ValueError):
            merge_header_specs([bad])


@pytest.mark.parametrize("family_fn", [analyze_api, analyze_csrf, check_ssti,
                                       analyze_xss_advanced])
def test_malformed_target_errors_without_network(family_fn):
    calls = []

    def get_fn(*args):
        calls.append(args)
        raise AssertionError("must not fetch")

    result = family_fn("ftp://example.com", get_fn=get_fn)
    assert result["status"] == "error"
    assert result["findings"] == []
    assert calls == []


@pytest.mark.parametrize("family_fn", [analyze_api, analyze_csrf, check_ssti,
                                       analyze_xss_advanced])
def test_ssrf_blocked_target_reported(family_fn):
    def get_fn(session, url, timeout, allow_private, headers):
        raise SSRFBlockedError("IP address 127.0.0.1 is not a public address.")

    result = family_fn(BASE + "/?q=1", get_fn=get_fn)
    assert result["status"] == "blocked"
    assert "Blocked by SSRF protection" in result["error"]


# ---------------------------------------------------------------------------
# 1. API security
# ---------------------------------------------------------------------------

def test_api_exposed_docs_sensitive_users_and_cors():
    routes = {
        "/": (200, {"Content-Type": "text/html",
                    "X-RateLimit-Limit": "100"}, "<html>home</html>"),
        "/api/openapi.json": (200, {"Content-Type": "application/json",
                                    "X-Content-Type-Options": "nosniff"},
                              '{"openapi": "3.0.0", "paths": {}}'),
        "/api/users": (200, {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin": "https://isf-cors-test.example",
            "Access-Control-Allow-Credentials": "true",
        }, '[{"id": 1, "email": "a@example.com", "password": "s3cret-value"}]'),
        "/api/admin": (401, {"WWW-Authenticate": "Bearer"}, "unauthorized"),
        "/api/health": (200, {"Content-Type": "application/json",
                              "X-Content-Type-Options": "nosniff"},
                        '{"status": "ok"}'),
    }
    result = analyze_api(BASE, get_fn=_router(routes))
    titles = _titles(result)
    assert any("documentation" in t for t in titles)
    assert any("sensitive fields" in t for t in titles)
    assert any("CORS" in t for t in titles)
    assert any("X-Content-Type-Options" in t for t in titles)
    assert any("may be cached" in t for t in titles)
    assert result["checks"]["auth_gated_paths"] == ["/api/admin"]
    assert "x-ratelimit-limit" in result["checks"]["rate_limit_signals"]
    # Evidence carries field names only, never values.
    blob = json.dumps(result)
    assert "s3cret-value" not in blob
    assert "a@example.com" not in blob
    for finding in result["findings"]:
        assert finding["status"] in ("potential_candidate", "configuration",
                                     "informational")
        assert 0 <= finding["confidence"] <= 100
        assert finding["evidence"] and finding["remediation"]


def test_api_soft_404_spa_fallback_not_exposed():
    spa = (200, {"Content-Type": "text/html"},
           "<html><body>single page app shell</body></html>")
    routes = {path: spa for path in API_PROBE_PATHS}
    routes["/"] = spa
    routes["/isf-api-baseline-not-found-7f3a"] = spa
    result = analyze_api(BASE, get_fn=_router(routes))
    assert result["findings"] == []
    assert all(e["note"] == "matches soft-404 baseline"
               for e in result["checks"]["endpoints"])


def test_api_clean_target_no_findings():
    routes = {
        "/": (200, {"Content-Type": "application/json",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store"}, '{"status": "ok"}'),
        "/api/users": (403, {}, "forbidden"),
        "/api/health": (200, {"Content-Type": "application/json",
                              "X-Content-Type-Options": "nosniff"},
                        '{"status": "ok"}'),
    }
    result = analyze_api(BASE, get_fn=_router(routes))
    assert result["findings"] == []
    assert result["checks"]["auth_gated_paths"] == ["/api/users"]


def test_api_verbose_error_and_rate_limit_stop():
    routes = {
        "/": (200, {"Content-Type": "text/html"}, "home"),
        "/api": (429, {"Retry-After": "30"}, "slow down"),
    }
    get_fn = _router(routes)
    result = analyze_api(BASE, get_fn=get_fn)
    assert result["checks"]["stopped_for_rate_limit"] is True
    assert result["requests_made"] <= 3

    routes = {
        "/": (200, {"Content-Type": "text/html"}, "home"),
        "/api/debug": (500, {"Content-Type": "application/json"},
                       '{"error": "Traceback (most recent call last) '
                       'File /var/www/app.py"}'),
    }
    result = analyze_api(BASE, get_fn=_router(routes))
    assert any("Verbose error" in t for t in _titles(result))
    assert "/var/www" not in json.dumps(result["findings"])


def test_api_request_cap():
    routes = {"/": (200, {}, "home")}
    result = analyze_api(BASE, get_fn=_router(routes), max_requests=4)
    assert result["requests_made"] == 4
    assert any("request limit" in note for note in result["notes"])


# ---------------------------------------------------------------------------
# 2. IDOR / BOLA
# ---------------------------------------------------------------------------

OBJECT = BASE + "/api/orders/1001"
HEADERS_A = ["Cookie: session=account-a-secret"]
HEADERS_B = ["Cookie: session=account-b-secret"]


def _idor_router(b_status=200, anon_status=401, same_body=True):
    body_a = '{"id": 1001, "email": "a@example.com", "total": 50}'

    def route(url, headers):
        cookie = headers.get("Cookie", "")
        if "account-a" in cookie:
            return FakeResponse(200, {"Content-Type": "application/json"},
                                body_a, url=url)
        if "account-b" in cookie:
            return FakeResponse(b_status, {"Content-Type": "application/json"},
                                body_a if same_body else '{"error": "denied"}',
                                url=url)
        return FakeResponse(
            anon_status, {"Content-Type": "application/json"},
            body_a if anon_status == 200 else "unauthorized", url=url)

    return _router({"/api/orders/1001": route})


def test_idor_cross_account_candidate_and_redaction():
    result = check_idor([OBJECT], HEADERS_A, HEADERS_B, base_url=BASE,
                        get_fn=_idor_router())
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["status"] == "potential_candidate"
    assert finding["cwe"] == "CWE-639"
    blob = json.dumps(result)
    assert "account-a-secret" not in blob
    assert "account-b-secret" not in blob
    assert "a@example.com" not in blob


def test_idor_protected_object_no_finding():
    result = check_idor([OBJECT], HEADERS_A, HEADERS_B, base_url=BASE,
                        get_fn=_idor_router(b_status=403, same_body=False))
    assert result["findings"] == []
    assert result["checks"]["comparisons"][0]["verdict"] == "protected"


def test_idor_unauthenticated_access_candidate():
    result = check_idor([OBJECT], HEADERS_A, HEADERS_B, base_url=BASE,
                        get_fn=_idor_router(anon_status=200))
    assert result["checks"]["comparisons"][0]["verdict"] == \
        "candidate_unauthenticated_access"
    assert result["findings"][0]["confidence"] == 85


def test_idor_requires_two_accounts_and_same_host():
    calls = []

    def get_fn(*args):
        calls.append(args)
        raise AssertionError("must not fetch")

    assert check_idor([OBJECT], HEADERS_A, [], get_fn=get_fn)["status"] == "error"
    assert check_idor([OBJECT], HEADERS_A, HEADERS_A,
                      get_fn=get_fn)["status"] == "error"
    assert check_idor([], HEADERS_A, HEADERS_B,
                      get_fn=get_fn)["status"] == "error"
    assert check_idor(["https://other.example/api/orders/1"], HEADERS_A,
                      HEADERS_B, base_url=BASE,
                      get_fn=get_fn)["status"] == "error"
    assert calls == []


# ---------------------------------------------------------------------------
# 3. SSTI
# ---------------------------------------------------------------------------

def _ssti_get(evaluate=True, echo=False, error=False):
    """Fake target: evaluates {{a*b}} (Jinja style) when asked."""
    import re as _re

    def get_fn(session, url, timeout, allow_private, headers):
        query = parse_qs(urlparse(url).query)
        value = unquote_plus(query.get("name", [""])[0])
        match = _re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", value)
        if evaluate and match:
            body = "Hello {}".format(int(match.group(1)) * int(match.group(2)))
        elif error and "{{" in value:
            body = "jinja2.exceptions.TemplateSyntaxError: unexpected"
        elif echo:
            body = "Hello {}".format(value)
        else:
            body = "Hello guest"
        return FakeResponse(200, {"Content-Type": "text/html"}, body, url=url)

    return get_fn


def test_ssti_arithmetic_evaluation_candidate():
    result = check_ssti(BASE + "/hello?name=guest", get_fn=_ssti_get())
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["status"] == "potential_candidate"
    assert finding["cwe"] == "CWE-1336"
    assert "Jinja2" in finding["title"]


def test_ssti_echo_only_is_not_a_candidate():
    result = check_ssti(BASE + "/hello?name=guest",
                        get_fn=_ssti_get(evaluate=False, echo=True))
    assert result["findings"] == []


def test_ssti_template_error_signal_low_confidence():
    result = check_ssti(BASE + "/hello?name=guest",
                        get_fn=_ssti_get(evaluate=False, error=True))
    assert len(result["findings"]) == 1
    assert result["findings"][0]["confidence"] == 40


def test_ssti_probes_are_arithmetic_only():
    for _family, template in SSTI_PROBES:
        probe = template.format(a=731, b=619)
        for forbidden in ("__", "config", "self", "request", "os.", "system",
                          "popen", "subprocess", "import", "open(", "file",
                          "class", "globals", "builtins"):
            assert forbidden not in probe.lower(), probe


# ---------------------------------------------------------------------------
# 4. CSRF
# ---------------------------------------------------------------------------

CSRF_PAGE = """
<html><body>
<form method="post" action="/account/delete">
  <input type="hidden" name="user_id" value="7">
  <input type="submit" value="Delete">
</form>
<form method="post" action="/profile/update">
  <input type="hidden" name="csrf_token" value="abc">
  <input type="text" name="display_name">
</form>
<form method="get" action="/admin/approve">
  <input type="text" name="id">
</form>
<form method="post" action="/login">
  <input type="text" name="username">
  <input type="password" name="password">
</form>
</body></html>
"""


def test_csrf_passive_form_and_cookie_analysis():
    routes = {"/": (200, {
        "Content-Type": "text/html",
        "Set-Cookie": "sessionid=abc123; Path=/; HttpOnly",
    }, CSRF_PAGE)}
    get_fn = _router(routes)
    result = analyze_csrf(BASE, get_fn=get_fn)
    titles = _titles(result)
    assert any("without a CSRF token" in t for t in titles)
    assert any("GET form" in t for t in titles)
    assert any("without SameSite" in t for t in titles)
    # Login form and token-protected form produce no finding.
    assert len(result["findings"]) == 3
    assert result["checks"]["origin_referer_enforcement"] == \
        "not_actively_tested"
    # Passive only: exactly one GET, form values never recorded.
    assert len(get_fn.calls) == 1
    assert "abc123" not in json.dumps(result)


def test_csrf_clean_page_no_findings():
    page = ('<form method="post" action="/settings">'
            '<input type="hidden" name="_token" value="x">'
            '<input type="text" name="name"></form>')
    routes = {"/": (200, {
        "Set-Cookie": "sessionid=abc; Path=/; Secure; HttpOnly; SameSite=Lax",
    }, page)}
    result = analyze_csrf(BASE, get_fn=_router(routes))
    assert result["findings"] == []


def test_parse_forms_and_cookie_attributes():
    forms = parse_forms(CSRF_PAGE, BASE + "/")
    assert len(forms) == 4
    assert forms[0]["has_token"] is False
    assert forms[1]["has_token"] is True
    assert all("value" not in field
               for form in forms for field in form["fields"])
    cookie = parse_cookie_attributes(
        "session=xyz; Secure; HttpOnly; SameSite=None")
    assert cookie == {"name": "session", "samesite": "None",
                      "secure": True, "httponly": True}


# ---------------------------------------------------------------------------
# 5. Advanced XSS
# ---------------------------------------------------------------------------

def _xss_get(mode):
    def get_fn(session, url, timeout, allow_private, headers):
        query = parse_qs(urlparse(url).query)
        value = query.get("q", [""])[0]
        if not value or value == "test":
            body = ("<html><script>var h = location.hash;"
                    "document.getElementById('x').innerHTML = h;</script>"
                    "</html>")
        elif mode == "html":
            body = "<html><p>Results for {}</p></html>".format(value)
        elif mode == "encoded":
            body = "<html><p>Results for {}</p></html>".format(
                value.replace('"', "&quot;").replace("'", "&#39;")
                .replace("<", "&lt;").replace(">", "&gt;"))
        elif mode == "script":
            body = '<html><script>var q = "{}";</script></html>'.format(value)
        elif mode == "attribute":
            body = '<html><input value="{}"></html>'.format(value)
        else:
            body = "<html><p>no reflection</p></html>"
        return FakeResponse(200, {"Content-Type": "text/html"}, body, url=url)

    return get_fn


@pytest.mark.parametrize("mode,context", [
    ("html", "html text"), ("script", "script"),
    ("attribute", "attribute quoted"),
])
def test_xss_reflection_context_candidates(mode, context):
    result = analyze_xss_advanced(BASE + "/search?q=test",
                                  get_fn=_xss_get(mode))
    reflected = [f for f in result["findings"]
                 if f["title"].startswith("Reflected XSS")]
    assert len(reflected) == 1
    assert context in reflected[0]["title"]
    assert reflected[0]["cwe"] == "CWE-79"
    assert result["checks"]["stored_xss"] == "not_tested"


def test_xss_encoded_reflection_and_dom_signal():
    result = analyze_xss_advanced(BASE + "/search?q=test",
                                  get_fn=_xss_get("encoded"))
    assert not any(f["title"].startswith("Reflected XSS")
                   for f in result["findings"])
    # Baseline page carries location.hash -> innerHTML in one script.
    assert any("DOM XSS signal" in t for t in _titles(result))
    assert any("encoding" in row["value"] for row in result["rows"])


def test_xss_no_reflection_no_candidate():
    result = analyze_xss_advanced(BASE + "/search?q=test",
                                  get_fn=_xss_get("none"))
    assert not any(f["title"].startswith("Reflected XSS")
                   for f in result["findings"])


def test_reflection_contexts_and_dom_signals_pure():
    body = ('<!-- MARK --><a href="/x?q=MARK">y</a>'
            '<div title=MARK>z</div><p>MARK</p>')
    contexts = [c["context"] for c in reflection_contexts(body, "MARK")]
    assert contexts == ["comment", "url_attribute", "attribute_unquoted",
                        "html_text"]
    signals = dom_signals("<script>el.innerHTML = location.search</script>"
                          "<script>var safe = 1;</script>")
    assert signals["source_and_sink_same_script"] is True
    signals = dom_signals("<script>el.innerHTML = 'static'</script>")
    assert signals["source_and_sink_same_script"] is False


# ---------------------------------------------------------------------------
# Integration into existing tools + CLI
# ---------------------------------------------------------------------------

@pytest.fixture
def _isolated_config(monkeypatch, home_dir):
    import isf.core.config as config_mod

    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir",
                        str(home_dir / "reports"))
    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", True)
    return home_dir


def _vuln_fake_fetch(session, url, timeout=None, allow_private=False,
                     headers=None, **kwargs):
    path = urlparse(url).path or "/"
    headers = headers or {}
    if path == "/api/users":
        return FakeResponse(200, {"Content-Type": "application/json"},
                            '[{"email": "a@example.com"}]', url=url)
    if path == "/api/orders/1001":
        if "account-" in headers.get("Cookie", ""):
            return FakeResponse(200, {"Content-Type": "application/json"},
                                '{"id": 1001, "email": "a@example.com"}',
                                url=url)
        return FakeResponse(401, {}, "unauthorized", url=url)
    if path == "/":
        return FakeResponse(200, {
            "Content-Type": "text/html",
            "Set-Cookie": "sessionid=abc; HttpOnly",
        }, CSRF_PAGE, url=url)
    return FakeResponse(404, {}, "not found", url=url)


def test_vuln_scan_advanced_web_and_idor_integration(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch",
                        _vuln_fake_fetch)
    ctx = make_ctx(target=BASE, options={
        "advanced_web": True, "min_delay": 0,
        "idor_url": [OBJECT], "account_a": HEADERS_A,
        "account_b": HEADERS_B,
    })
    result = run_vuln_scan(ctx)
    assert result is not None
    families = {f.get("family") for f in result.findings}
    assert {"api", "csrf", "idor"} <= families
    assert set(result.extra["advanced_web"]) == {"api", "csrf", "idor"}
    assert "Advanced web checks" in result.summary
    blob = render_json(result)
    assert "account-a-secret" not in blob
    assert "account-b-secret" not in blob


def test_vuln_scan_without_advanced_unchanged(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch",
                        _vuln_fake_fetch)
    result = run_vuln_scan(make_ctx(target=BASE))
    assert result is not None
    assert "advanced_web" not in result.extra


def test_vuln_scan_idor_options_validated_before_fetch(monkeypatch):
    def must_not_be_called(*args, **kwargs):
        raise AssertionError("safe_fetch must not run on invalid options")

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch",
                        must_not_be_called)
    ctx = make_ctx(target=BASE, options={"idor_url": [OBJECT]})
    assert run_vuln_scan(ctx) is None
    ctx = make_ctx(target=BASE, options={
        "idor_url": ["https://other.example/api/orders/1"],
        "account_a": HEADERS_A, "account_b": HEADERS_B})
    assert run_vuln_scan(ctx) is None


def test_advanced_checks_refused_without_authorization(monkeypatch):
    import io

    from rich.console import Console

    from isf.plugins import ToolContext

    def must_not_be_called(*args, **kwargs):
        raise AssertionError("safe_fetch must not run without authorization")

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch",
                        must_not_be_called)
    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    ctx = ToolContext(console=Console(file=io.StringIO(), width=100),
                      config={"timeout": 5}, interactive=True, target=BASE,
                      options={"advanced_web": True})
    assert run_vuln_scan(ctx) is None


def test_sqli_xss_advanced_web_integration(monkeypatch):
    import re as _re

    def fake_fetch(session, url, timeout=None, allow_private=False,
                   headers=None, **kwargs):
        query = parse_qs(urlparse(url).query)
        value = query.get("q", [""])[0]
        match = _re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", value)
        if match:
            body = "Hello {}".format(int(match.group(1)) * int(match.group(2)))
        elif "isfx" in value and "marker" in value:
            body = "<p>Results for {}</p>".format(value)
        else:
            body = "hello world results page"
        return FakeResponse(200, {"Content-Type": "text/html"}, body, url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", fake_fetch)
    ctx = make_ctx(target=BASE + "/search?q=test",
                   options={"advanced_web": True, "mode": "both",
                            "min_delay": 0})
    result = run_sqli_xss(ctx)
    assert result is not None
    families = {f.get("family") for f in result.findings}
    assert {"ssti", "xss-advanced"} <= families
    assert set(result.extra["advanced_web"]) == {"ssti", "xss-advanced"}


def test_cli_advanced_flags_parse_and_require_authorize(
        monkeypatch, capsys, _isolated_config):
    args = build_parser().parse_args([
        "--tool", "vuln-scan", "-t", BASE, "--advanced-web",
        "--idor-url", OBJECT, "--account-a", HEADERS_A[0],
        "--account-b", HEADERS_B[0], "--authorize"])
    assert args.advanced_web is True
    assert args.idor_url == [OBJECT]
    assert args.account_a == HEADERS_A
    # Without --authorize the advanced run is refused like any
    # other authorized tool.
    assert main(["--tool", "vuln-scan", "-t", BASE,
                 "--advanced-web"]) == 1
    assert "--authorize" in capsys.readouterr().out
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch",
                        _vuln_fake_fetch)
    assert main(["--tool", "vuln-scan", "-t", BASE, "--advanced-web",
                 "--authorize"]) == 0
    out = capsys.readouterr().out
    assert "API" in out
    assert "account-a-secret" not in out


def test_version_unchanged():
    from isf import __version__

    assert __version__ == "8.0.0"


# ---------------------------------------------------------------------------
# Local lab (real transport, allow_private)
# ---------------------------------------------------------------------------

class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def do_GET(self):
        import re as _re

        parsed = urlparse(self.path)
        query = parse_qs(parsed.query)
        status, headers, body = 404, {}, "not found"
        if parsed.path == "/":
            status = 200
            headers = {"Content-Type": "text/html",
                       "Set-Cookie": "sessionid=lab; HttpOnly"}
            body = CSRF_PAGE
        elif parsed.path == "/api/users":
            status = 200
            headers = {"Content-Type": "application/json"}
            body = '[{"id": 1, "email": "lab@example.com"}]'
        elif parsed.path == "/api/openapi.json":
            status = 200
            headers = {"Content-Type": "application/json",
                       "X-Content-Type-Options": "nosniff"}
            body = '{"openapi": "3.0.0", "paths": {}}'
        elif parsed.path == "/api/orders/1001":
            if "account-" in (self.headers.get("Cookie") or ""):
                status = 200
                headers = {"Content-Type": "application/json"}
                body = '{"id": 1001, "email": "lab@example.com"}'
            else:
                status = 401
                body = "unauthorized"
        elif parsed.path == "/hello":
            value = query.get("name", [""])[0]
            match = _re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", value)
            status = 200
            body = "Hello {}".format(
                int(match.group(1)) * int(match.group(2))) if match \
                else "Hello guest"
        elif parsed.path == "/search":
            status = 200
            body = "<p>Results for {}</p>".format(query.get("q", [""])[0])
        payload = body.encode("utf-8")
        self.send_response(status)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


@pytest.fixture
def lab_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield "http://127.0.0.1:{}".format(server.server_address[1])
    finally:
        server.shutdown()
        server.server_close()


def test_local_lab_all_families(lab_url):
    api = analyze_api(lab_url, allow_private=True)
    assert any("documentation" in t for t in _titles(api))
    assert any("sensitive fields" in t for t in _titles(api))

    csrf = analyze_csrf(lab_url, allow_private=True)
    assert any("without a CSRF token" in t for t in _titles(csrf))

    idor = check_idor([lab_url + "/api/orders/1001"], HEADERS_A, HEADERS_B,
                      base_url=lab_url, allow_private=True)
    assert len(idor["findings"]) == 1

    ssti = check_ssti(lab_url + "/hello?name=guest", allow_private=True)
    assert len(ssti["findings"]) == 1

    xss = analyze_xss_advanced(lab_url + "/search?q=test",
                               allow_private=True)
    assert any(f["title"].startswith("Reflected XSS")
               for f in xss["findings"])
