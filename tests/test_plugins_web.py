"""Tests for the Web Tools plugins (isf/plugins/web.py).

Covers the v5.0.2 changes: URL Scanner and Admin Finder now fetch
through ``safe_fetch`` (SSRF protection), the subdomain finder caps
custom wordlists, and SSL expiry parsing is locale-independent.
All network access is mocked.
"""

import json
import socket
import ssl

import requests

from isf.core.dns_engine import DnsResult
from isf.core.report import render_json, render_txt
from isf.core.utils import SSRFBlockedError
from isf.plugins.web import (
    MAX_WORDLIST_WORDS,
    SUBDOMAIN_STATE_FAILED,
    SUBDOMAIN_STATE_NOT_CHECKED,
    SUBDOMAIN_STATE_HTTP,
    SUBDOMAIN_STATE_HTTPS,
    SUBDOMAIN_STATE_RESOLVED,
    _apex_domain,
    _cert_date_status,
    _classify_final_response,
    _classify_records,
    _covers_apex,
    _decode_peer_cert,
    _dnsname_match,
    _fingerprint,
    _format_sources,
    _match_hostname,
    _parse_cert_dates,
    _query_crtsh,
    _redirect_destination_kind,
    is_soft_404,
    run_admin_finder,
    run_ssl_info,
    run_subdomain_finder,
    run_url_scan,
)
from tests.conftest import FakeResponse, make_ctx


def _engine_fake(resolve):
    """Adapt a host->ips fake to the DNS-engine query seam."""
    def fake_query(host, rtype, timeout=5.0):
        ips = resolve(host, timeout=timeout)
        values = [ip for ip in ips if (":" in ip) == (rtype == "AAAA")]
        return DnsResult(host, rtype,
                         "SUCCESS" if values else "NO_DATA", values)
    return fake_query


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
    if "zx9q-" in url:
        return FakeResponse(status_code=200, text="page not found", url=url)
    if url.endswith("/admin"):
        return FakeResponse(
            status_code=200,
            text='<html><title>Admin Login</title><form>'
                 '<input type="text" name="user">'
                 '<input type="password" name="password"></form></html>',
            url=url)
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


    # Same status and length as baseline -> soft-404.
    assert is_soft_404(404, len(body), fp, 404, len(body), fp) is True


# --- Admin Finder: redirect verification ------------------------------------

BASELINE_404 = (404, "page not found")


def _route_fetch_factory(routes, baseline_status=404, baseline_text="page not found"):
    """Build a fake safe_fetch answering from a {url: FakeResponse} map.

    Every URL asked for is recorded on ``fake_fetch.called`` so tests can
    prove an external redirect destination was never fetched. Unrouted
    paths answer 404 with the baseline body (a soft-404 for that baseline).
    """
    called = []

    def fake_fetch(session, url, **kwargs):
        called.append(url)
        if "zx9q-" in url:
            return FakeResponse(status_code=baseline_status, text=baseline_text, url=url)
        if url in routes:
            return routes[url]
        return FakeResponse(status_code=404, text="page not found", url=url)

    fake_fetch.called = called
    return fake_fetch


def _row_value(result, label):
    for row in result.rows:
        if row["label"] == label:
            return row["value"]
    raise AssertionError("no row for {}".format(label))


def test_admin_finder_google_dashboard_301_is_redirect_not_found(monkeypatch):
    """The reported bug: google.com /dashboard answers 301, not a panel."""
    fake_fetch = _route_fetch_factory({
        "https://google.com/dashboard": FakeResponse(
            status_code=301, headers={"Location": "https://www.google.com/"},
            text="", url="https://google.com/dashboard"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://google.com"))
    assert result is not None
    assert "REDIRECT" in _row_value(result, "/dashboard")
    assert "CONFIRMED CANDIDATE" not in _row_value(result, "/dashboard")
    assert result.extra["found"] == 0
    assert result.extra["redirects"] == 1
    assert result.extra["confirmed"] == 0
    # The external destination (www.google.com) was never fetched.
    assert not any("www.google.com" in url for url in fake_fetch.called)
    assert "never a confirmed panel" in result.summary


def test_admin_finder_homepage_redirect(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=301, headers={"Location": "/"}, text="",
            url="https://example.com/admin"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "REDIRECT" in _row_value(result, "/admin")
    assert "homepage" in _row_value(result, "/admin")
    assert result.extra["found"] == 0
    assert result.extra["redirects"] == 1


def test_admin_finder_login_redirect(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=301, headers={"Location": "/login"}, text="",
            url="https://example.com/admin"),
        "https://example.com/login": FakeResponse(
            status_code=200,
            text='<form><input type="password" name="password"></form>',
            url="https://example.com/login"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "LOGIN PAGE" in _row_value(result, "/admin")
    # /admin -> /login, and /login itself: two rows, one destination.
    assert result.extra["login"] == 2
    assert result.extra["unique_login_destinations"] == 1
    assert result.extra["found"] == 2


def test_admin_finder_external_redirect_not_followed(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/dashboard": FakeResponse(
            status_code=302, headers={"Location": "https://evil.example.com/admin"},
            text="", url="https://example.com/dashboard"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "REDIRECT" in _row_value(result, "/dashboard")
    assert "outside the target host" in _row_value(result, "/dashboard")
    assert result.extra["found"] == 0
    assert not any("evil.example.com" in url for url in fake_fetch.called)


def test_admin_finder_redirect_chain_to_candidate(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=301, headers={"Location": "/admin/home"}, text="",
            url="https://example.com/admin"),
        "https://example.com/admin/home": FakeResponse(
            status_code=200,
            text='<html><title>Admin</title><form>'
                 '<input type="password" name="password"></form></html>',
            url="https://example.com/admin/home"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "CONFIRMED CANDIDATE" in _row_value(result, "/admin")
    assert result.extra["confirmed"] == 1
    assert result.extra["found"] == 1


def test_admin_finder_redirect_chain_to_soft_404(monkeypatch):
    fake_fetch = _route_fetch_factory(
        {
            "https://example.com/admin": FakeResponse(
                status_code=301, headers={"Location": "/admin/home"}, text="",
                url="https://example.com/admin"),
            "https://example.com/admin/home": FakeResponse(
                status_code=200, text="page not found", url="https://example.com/admin/home"),
        },
        baseline_status=200,
    )
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "SOFT-404" in _row_value(result, "/admin")
    assert result.extra["soft_404"] == 1
    assert result.extra["found"] == 0


def test_admin_finder_redirect_chain_to_login(monkeypatch):
    """A chain ending at a login destination is a login page, not a panel."""
    fake_fetch = _route_fetch_factory({
        "https://example.com/dashboard": FakeResponse(
            status_code=302, headers={"Location": "/auth"}, text="",
            url="https://example.com/dashboard"),
        "https://example.com/auth": FakeResponse(
            status_code=200,
            text='<form><input type="password" name="password"></form>',
            url="https://example.com/auth"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "LOGIN PAGE" in _row_value(result, "/dashboard")
    assert result.extra["login"] == 1
    # The login destination was fetched and verified (same host only),
    # and the final URL is reported as evidence.
    assert any(url.endswith("/auth") for url in fake_fetch.called)
    assert "final URL: https://example.com/auth" in _row_value(result, "/dashboard")


def test_admin_finder_redirect_without_location_is_inconclusive(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=301, headers={}, text="", url="https://example.com/admin"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "INCONCLUSIVE" in _row_value(result, "/admin")
    assert result.extra["inconclusive"] == 1
    assert result.extra["found"] == 0


def test_admin_finder_redirect_loop_is_inconclusive(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=301, headers={"Location": "/admin/"}, text="",
            url="https://example.com/admin"),
        "https://example.com/admin/": FakeResponse(
            status_code=301, headers={"Location": "/admin"}, text="",
            url="https://example.com/admin/"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "INCONCLUSIVE" in _row_value(result, "/admin")
    assert "loop" in _row_value(result, "/admin")
    # Both /admin and /admin/ loop, so both end inconclusive.
    assert result.extra["inconclusive"] == 2
    assert result.extra["found"] == 0


def test_admin_finder_401_is_restricted(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=401, text="Unauthorized", url="https://example.com/admin"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "ACCESS RESTRICTED" in _row_value(result, "/admin")
    assert result.extra["restricted"] == 1
    assert result.extra["found"] == 1


def test_admin_finder_direct_login_page(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/login": FakeResponse(
            status_code=200,
            text='<form><input type="text" name="user">'
                 '<input type="password" name="password"></form>',
            url="https://example.com/login"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "LOGIN PAGE" in _row_value(result, "/login")
    assert result.extra["login"] == 1


def test_redirect_destination_kind():
    base = "https://example.com"
    assert _redirect_destination_kind(base, None)[0] == "missing"
    assert _redirect_destination_kind(base, "  ")[0] == "missing"
    assert _redirect_destination_kind(base, "https://www.google.com/")[0] == "external"
    assert _redirect_destination_kind(base, "https://evil.example.com/admin")[0] == "external"
    assert _redirect_destination_kind(base, "/")[0] == "homepage"
    assert _redirect_destination_kind(base, "https://example.com/")[0] == "homepage"
    assert _redirect_destination_kind(base, "/login")[0] == "login"
    assert _redirect_destination_kind(base, "login")[0] == "login"
    assert _redirect_destination_kind(base, "/user/login")[0] == "login"
    assert _redirect_destination_kind(base, "/admin/")[0] == "internal"
    assert _redirect_destination_kind(base, "http://example.com/admin")[0] == "internal"
    kind, resolved = _redirect_destination_kind(base, "/dashboard")
    assert kind == "internal" and resolved == "https://example.com/dashboard"


def test_classify_final_response():
    baseline = (404, len(b"page not found"), _fingerprint(b"page not found"))
    # A real HTTP 404 is NOT FOUND (soft-404 is a 200 pretending).
    assert _classify_final_response(
        404, len(b"page not found"), _fingerprint(b"page not found"),
        b"page not found", "/wp-admin", baseline)[0] == "NOT FOUND"
    # A bare 200 that only differs from the baseline is UNVERIFIED,
    # never confirmed without evidence.
    assert _classify_final_response(
        200, 15, _fingerprint(b"Admin dashboard"), b"Admin dashboard",
        "/admin", baseline)[0] == "UNVERIFIED"
    # An admin login form is evidence -> CONFIRMED CANDIDATE.
    admin_form = b'<form><input type="password" name="password"></form>'
    assert _classify_final_response(
        200, len(admin_form), _fingerprint(admin_form),
        admin_form, "/admin", baseline)[0] == "CONFIRMED CANDIDATE"
    # A 200 login form on a login path is a login page, not a panel.
    assert _classify_final_response(
        200, 60, _fingerprint(b'<input type="password">'),
        b'<input type="password">', "/login", baseline)[0] == "LOGIN PAGE"
    # "Admin Login" as plain text is not a login form -> UNVERIFIED.
    assert _classify_final_response(
        200, 11, _fingerprint(b"Admin Login"), b"Admin Login",
        "/admin", baseline)[0] == "UNVERIFIED"
    assert _classify_final_response(
        403, 12, _fingerprint(b"Forbidden"), b"Forbidden",
        "/admin", baseline)[0] == "ACCESS RESTRICTED"
    assert _classify_final_response(
        404, 9, _fingerprint(b"Not here"), b"Not here",
        "/admin", baseline)[0] == "NOT FOUND"
    assert _classify_final_response(
        500, 5, _fingerprint(b"error"), b"error",
        "/admin", baseline)[0] == "SERVER ERROR"
    assert _classify_final_response(
        429, 5, _fingerprint(b"slow"), b"slow",
        "/admin", baseline,
        headers={"Retry-After": "60"})[0] == "RATE LIMITED"
    # 401 evidence names the WWW-Authenticate header when present.
    cls, evidence = _classify_final_response(
        401, 5, _fingerprint(b"auth"), b"auth", "/admin", baseline,
        headers={"WWW-Authenticate": 'Basic realm="admin"'})
    assert cls == "ACCESS RESTRICTED" and "WWW-Authenticate" in evidence


# --- Admin Finder: catch-all / evidence / cleanup ---------------------------


def test_admin_finder_catch_all_site_is_unreliable(monkeypatch):
    """Every path answers the same HTTP 200 shell: nothing is confirmed."""
    shell = ("<html><title>Welcome</title><body>Welcome to our site. "
             "Please enable JavaScript to continue browsing our pages."
             "</body></html>")

    def fake_fetch(session, url, **kwargs):
        if "zx9q-" in url:
            return FakeResponse(status_code=404, text="page not found", url=url)
        return FakeResponse(status_code=200, text=shell, url=url)

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert result.extra["catch_all_detected"] is True
    assert result.extra["catch_all"] == result.extra["checked"] == 20
    assert result.extra["confirmed"] == 0
    assert result.extra["found"] == 0
    assert "Catch-all site - results unreliable" in result.summary


def test_admin_finder_dynamic_soft_404_by_similarity(monkeypatch):
    """Soft-404 bodies with a changing token still match by similarity."""
    counter = {"n": 0}

    def fake_fetch(session, url, **kwargs):
        counter["n"] += 1
        body = ("<html><title>Not Found</title><body>Sorry, the page you "
                "requested could not be found on this server. Reference "
                "number {} please go back to the homepage and try again."
                "</body></html>".format(counter["n"] * 7919))
        return FakeResponse(status_code=200, text=body, url=url)

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert result.extra["confirmed"] == 0
    assert result.extra["found"] == 0
    # Identical-after-normalization content: soft-404 or catch-all,
    # never a confirmed/unverified panel.
    assert result.extra["soft_404"] + result.extra["catch_all"] == 20


def test_admin_finder_url_cleanup_strips_query_and_fragment(monkeypatch):
    fake_fetch = _route_fetch_factory({})
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(
        make_ctx(target="https://example.com/some/page?srsltid=abc123#top"))
    assert result.target == "https://example.com"
    assert fake_fetch.called
    assert all("srsltid" not in url and "#" not in url
               for url in fake_fetch.called)
    assert all(url.startswith("https://example.com/")
               for url in fake_fetch.called)


def test_admin_finder_relative_redirect_resolves_against_current_page(monkeypatch):
    """Location: login from /admin/ means /admin/login, not /login."""
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin/": FakeResponse(
            status_code=302, headers={"Location": "login"}, text="",
            url="https://example.com/admin/"),
        "https://example.com/admin/login": FakeResponse(
            status_code=200,
            text='<form><input type="password" name="password"></form>',
            url="https://example.com/admin/login"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "https://example.com/admin/login" in fake_fetch.called
    assert "CONFIRMED CANDIDATE" in _row_value(result, "/admin/")


def test_admin_finder_duplicate_login_destinations_grouped(monkeypatch):
    routes = {
        "https://example.com/login": FakeResponse(
            status_code=200,
            text='<form><input type="password" name="password"></form>',
            url="https://example.com/login"),
    }
    for path in ("/admin", "/dashboard", "/panel"):
        routes["https://example.com" + path] = FakeResponse(
            status_code=302, headers={"Location": "/login"}, text="",
            url="https://example.com" + path)
    fake_fetch = _route_fetch_factory(routes)
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    # /login itself plus 3 redirects to it = one unique destination.
    assert result.extra["unique_login_destinations"] == 1
    assert result.extra["login_destination_groups"][
        "https://example.com/login"]


def test_admin_finder_js_shell_is_inconclusive(monkeypatch):
    shell = ('<html><head><title>App</title></head><body>'
             '<div id="root"></div><script src="/app.js"></script>'
             '</body></html>')
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=200, text=shell, url="https://example.com/admin"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert "INCONCLUSIVE" in _row_value(result, "/admin")
    assert "JavaScript shell" in _row_value(result, "/admin")


def test_admin_finder_rate_limited_and_server_error(monkeypatch):
    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=429, headers={"Retry-After": "30"}, text="slow down",
            url="https://example.com/admin"),
        "https://example.com/dashboard": FakeResponse(
            status_code=503, text="unavailable",
            url="https://example.com/dashboard"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    assert result.extra["rate_limited"] == 1
    # Professional rate-limit handling stops remaining active checks,
    # so /dashboard is intentionally not requested after HTTP 429.
    assert result.extra["server_error"] == 0
    assert result.extra["skipped"] > 0
    assert "https://example.com/dashboard" not in fake_fetch.called
    assert "RATE LIMITED" in _row_value(result, "/admin")


def test_admin_finder_reports_carry_evidence(monkeypatch):
    from isf.core.report import render_html

    fake_fetch = _route_fetch_factory({
        "https://example.com/admin": FakeResponse(
            status_code=302, headers={"Location": "/login"}, text="",
            url="https://example.com/admin"),
        "https://example.com/login": FakeResponse(
            status_code=200,
            text='<form><input type="password" name="password"></form>',
            url="https://example.com/login"),
    })
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fake_fetch)
    result = run_admin_finder(make_ctx(target="https://example.com"))
    for rendered in (render_json(result), render_txt(result),
                     render_html(result)):
        assert "final URL: https://example.com/login" in rendered
        assert "evidence" in rendered
        assert "unique_login_destinations" in rendered


def test_admin_finder_against_local_mock_web_app():
    """End-to-end against a real local HTTP server (no mocks)."""
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path in ("/admin", "/login"):
                body = (b"<html><title>Admin Login</title><form>"
                        b'<input type="password" name="password">'
                        b"</form></html>")
                self.send_response(200)
            elif self.path == "/dashboard":
                self.send_response(302)
                self.send_header("Location", "/login")
                body = b""
            else:
                body = b"<html><title>Not Found</title>page not found</html>"
                self.send_response(404)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = "http://127.0.0.1:{}".format(server.server_address[1])
        result = run_admin_finder(
            make_ctx(target=target, options={"allow_private": True}))
    finally:
        server.shutdown()
        server.server_close()
    assert result is not None
    assert "CONFIRMED CANDIDATE" in _row_value(result, "/admin")
    assert "CONFIRMED CANDIDATE" in _row_value(result, "/dashboard")
    assert result.extra["confirmed"] >= 1
    assert result.extra["catch_all_detected"] is False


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

    def fake_resolve(host, timeout=5.0):
        # Random wildcard probes must not resolve; only www + api do.
        if host.startswith("www.example.com"):
            return ["93.184.216.34"]
        if host.startswith("api.example.com"):
            return ["93.184.216.35"]
        return []

    monkeypatch.setattr("isf.plugins.web._query_dns", _engine_fake(fake_resolve))
    monkeypatch.setattr("isf.plugins.web._cname_lookup", lambda host, timeout=5.0: [])
    ctx = make_ctx(target="example.com")
    result = run_subdomain_finder(ctx)
    assert result is not None
    subs = {row["subdomain"]: row for row in result.rows}
    assert "www.example.com" in subs
    assert subs["www.example.com"]["ip"] == "93.184.216.34"
    assert subs["www.example.com"]["source"] == "crt.sh + wordlist"
    assert subs["www.example.com"]["state"] == "DNS Resolved"
    assert subs["www.example.com"]["a"] == "93.184.216.34"
    assert "api.example.com" in subs
    assert subs["api.example.com"]["source"] == "crt.sh + wordlist"
    assert result.extra["wildcard"] == []
    assert result.extra["sources"]["crt.sh"]["status"] == "ok"
    assert result.extra["sources"]["crt.sh"]["names"] == 2


def test_subdomain_finder_wordlist_cap(tmp_path, monkeypatch):
    """A custom wordlist larger than 10,000 words is capped, not read whole."""
    wordlist = tmp_path / "big.txt"
    wordlist.write_text("\n".join("w{:05d}".format(i) for i in range(10001)))
    monkeypatch.setattr(
        "isf.plugins.web.safe_fetch",
        lambda session, url, **kw: FakeResponse(text="[]", url=url),
    )
    monkeypatch.setattr("isf.plugins.web._query_dns",
                        _engine_fake(lambda host, timeout=5.0: []))
    monkeypatch.setattr("isf.plugins.web._cname_lookup", lambda host, timeout=5.0: [])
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
        "isf.plugins.web._query_dns",
        _engine_fake(lambda host, timeout=5.0:
                     ["93.184.216.34"] if host == "www.example.com" else []),
    )
    monkeypatch.setattr("isf.plugins.web._cname_lookup", lambda host, timeout=5.0: [])
    ctx = make_ctx(target="example.com")
    result = run_subdomain_finder(ctx)
    assert result is not None
    assert any(row["subdomain"] == "www.example.com" for row in result.rows)
    assert "blocked by SSRF protection" in ctx.console.file.getvalue()
    assert result.extra["sources"]["crt.sh"]["status"] == "blocked"


def _run_subdomain(monkeypatch, target="example.com", crtsh_names=None,
                   dns_map=None, fetch=None, cname_map=None, options=None):
    """Run the subdomain finder with mocked crt.sh, DNS and CNAME."""
    if fetch is None:
        def fetch(session, url, **kwargs):
            assert "crt.sh" in url
            return FakeResponse(
                text=json.dumps([{"name_value": n} for n in (crtsh_names or [])]),
                url=url,
            )
    monkeypatch.setattr("isf.plugins.web.safe_fetch", fetch)

    def fake_resolve(host, timeout=5.0):
        if host.startswith("isf-wildcard-"):
            return []
        return list((dns_map or {}).get(host, []))

    monkeypatch.setattr("isf.plugins.web._query_dns", _engine_fake(fake_resolve))
    monkeypatch.setattr(
        "isf.plugins.web._cname_lookup",
        lambda host, timeout=5.0: list((cname_map or {}).get(host, [])),
    )
    ctx = make_ctx(target=target, options=options or {})
    return run_subdomain_finder(ctx), ctx


def test_format_sources():
    assert _format_sources({"crt.sh"}) == "crt.sh"
    assert _format_sources({"wordlist"}) == "wordlist"
    assert _format_sources({"wordlist", "crt.sh"}) == "crt.sh + wordlist"
    assert _format_sources(set()) == "unknown"


def test_classify_records_wildcard():
    records = {"a": ["1.2.3.4"], "aaaa": [], "error": ""}
    assert _classify_records(records, {"1.2.3.4"}, set()) == ([], [], True)
    records = {"a": ["1.2.3.4", "93.184.216.34"], "aaaa": [], "error": ""}
    assert _classify_records(records, {"1.2.3.4"}, set()) == (["93.184.216.34"], [], False)
    records = {"a": [], "aaaa": ["2001:db8::1"], "error": ""}
    assert _classify_records(records, set(), {"2001:db8::1"}) == ([], [], True)
    records = {"a": [], "aaaa": ["2001:db8::1"], "error": ""}
    assert _classify_records(records, set(), set()) == ([], ["2001:db8::1"], False)


def test_query_crtsh_statuses(monkeypatch):
    session = object()

    def run_with(fetch):
        monkeypatch.setattr("isf.plugins.web.safe_fetch", fetch)
        return _query_crtsh(session, "example.com", timeout=5)

    names, status, _ = run_with(
        lambda s, url, **kw: FakeResponse(
            text='[{"name_value": "www.example.com"}, {"name_value": "*.api.example.com"}]',
            url=url,
        )
    )
    assert status == "ok" and names == ["api.example.com", "www.example.com"]

    _, status, detail = run_with(
        lambda s, url, **kw: FakeResponse(status_code=429, text="slow down", url=url)
    )
    assert status == "rate_limited" and "429" in detail

    _, status, _ = run_with(
        lambda s, url, **kw: FakeResponse(status_code=500, text="oops", url=url)
    )
    assert status == "failed"

    resp = FakeResponse(text="[{invalid", url="https://crt.sh/")
    resp.isf_body_truncated = True
    _, status, detail = run_with(lambda s, url, **kw: resp)
    assert status == "truncated" and "1 MB" in detail

    _, status, _ = run_with(
        lambda s, url, **kw: FakeResponse(text="not json", url=url)
    )
    assert status == "failed"

    def boom(session, url, **kwargs):
        raise requests.ConnectionError("crt.sh down")

    _, status, _ = run_with(boom)
    assert status == "failed"

    def blocked(session, url, **kwargs):
        raise SSRFBlockedError("not public")

    _, status, _ = run_with(blocked)
    assert status == "blocked"


def test_subdomain_finder_crtsh_only_source(monkeypatch):
    result, _ = _run_subdomain(
        monkeypatch, crtsh_names=["assets.example.com"],
        dns_map={"assets.example.com": ["93.184.216.34"]})
    assert result is not None
    subs = {row["subdomain"]: row for row in result.rows}
    assert subs["assets.example.com"]["source"] == "crt.sh"
    assert subs["assets.example.com"]["state"] == SUBDOMAIN_STATE_RESOLVED


def test_subdomain_finder_wordlist_only_source(monkeypatch):
    result, _ = _run_subdomain(
        monkeypatch, crtsh_names=[],
        dns_map={"www.example.com": ["93.184.216.34"]})
    subs = {row["subdomain"]: row for row in result.rows}
    assert subs["www.example.com"]["source"] == "wordlist"
    assert result.extra["sources"]["crt.sh"]["status"] == "empty"


def test_subdomain_finder_both_sources_no_duplicate(monkeypatch):
    result, _ = _run_subdomain(
        monkeypatch, crtsh_names=["www.example.com", "api.example.com"],
        dns_map={"www.example.com": ["93.184.216.34"],
                 "api.example.com": ["93.184.216.35"]})
    rows = [r for r in result.rows
            if r["subdomain"] in ("www.example.com", "api.example.com")]
    assert len(rows) == 2
    assert all(r["source"] == "crt.sh + wordlist" for r in rows)


def test_subdomain_finder_crtsh_rate_limited_still_runs_wordlist(monkeypatch):
    def fetch(session, url, **kwargs):
        return FakeResponse(status_code=429, text="slow down", url=url)

    result, _ = _run_subdomain(
        monkeypatch, fetch=fetch,
        dns_map={"www.example.com": ["93.184.216.34"]})
    assert result is not None
    assert result.extra["sources"]["crt.sh"]["status"] == "rate_limited"
    assert any(r["subdomain"] == "www.example.com" for r in result.rows)
    assert "429" in result.summary


def test_subdomain_finder_crtsh_truncated_still_runs_wordlist(monkeypatch):
    resp = FakeResponse(text="[{invalid", url="https://crt.sh/")
    resp.isf_body_truncated = True
    result, _ = _run_subdomain(
        monkeypatch, fetch=lambda s, url, **kw: resp,
        dns_map={"www.example.com": ["93.184.216.34"]})
    assert result.extra["sources"]["crt.sh"]["status"] == "truncated"
    assert any(r["subdomain"] == "www.example.com" for r in result.rows)


def test_subdomain_finder_crtsh_connection_error_still_runs_wordlist(monkeypatch):
    def boom(session, url, **kwargs):
        raise requests.ConnectionError("crt.sh down")

    result, _ = _run_subdomain(
        monkeypatch, fetch=boom,
        dns_map={"www.example.com": ["93.184.216.34"]})
    assert result.extra["sources"]["crt.sh"]["status"] == "failed"
    assert any(r["subdomain"] == "www.example.com" for r in result.rows)


def test_subdomain_finder_dns_failed_state(monkeypatch):
    result, ctx = _run_subdomain(
        monkeypatch, crtsh_names=["dead.example.com"],
        dns_map={"www.example.com": ["93.184.216.34"]})
    subs = {row["subdomain"]: row for row in result.rows}
    assert subs["dead.example.com"]["state"] == SUBDOMAIN_STATE_FAILED
    assert subs["dead.example.com"]["source"] == "crt.sh"
    assert subs["dead.example.com"]["ip"] == ""
    assert result.extra["counts"]["dns_failed"] == 1
    output = ctx.console.file.getvalue()
    assert "dead.example.com" in output and "DNS resolution failed" in output


def test_subdomain_finder_wildcard_excluded(monkeypatch):
    def fetch(session, url, **kwargs):
        return FakeResponse(text="[]", url=url)

    monkeypatch.setattr("isf.plugins.web.safe_fetch", fetch)

    def fake_resolve(host, timeout=5.0):
        if host.startswith("isf-wildcard-"):
            return ["1.2.3.4"]
        if host == "www.example.com":
            return ["1.2.3.4"]
        if host == "api.example.com":
            return ["93.184.216.35"]
        return []

    monkeypatch.setattr("isf.plugins.web._query_dns", _engine_fake(fake_resolve))
    monkeypatch.setattr("isf.plugins.web._cname_lookup", lambda host, timeout=5.0: [])
    ctx = make_ctx(target="example.com")
    result = run_subdomain_finder(ctx)
    subs = {row["subdomain"]: row for row in result.rows}
    assert "www.example.com" not in subs
    assert "api.example.com" in subs
    assert result.extra["counts"]["wildcard_excluded"] == 1
    assert result.extra["wildcard"] == ["1.2.3.4"]


def test_subdomain_finder_aaaa_and_cname(monkeypatch):
    result, _ = _run_subdomain(
        monkeypatch, crtsh_names=["ipv6.example.com"],
        dns_map={"ipv6.example.com": ["2001:db8::1"]},
        cname_map={"ipv6.example.com": ["alias.example.net"]})
    subs = {row["subdomain"]: row for row in result.rows}
    row = subs["ipv6.example.com"]
    assert row["a"] == "-"
    assert row["aaaa"] == "2001:db8::1"
    assert row["cname"] == "alias.example.net"
    assert row["ip"] == "2001:db8::1"
    assert row["source"] == "crt.sh"
    assert row["state"] == SUBDOMAIN_STATE_RESOLVED


def test_subdomain_finder_http_check(monkeypatch):
    def fetch(session, url, **kwargs):
        if "crt.sh" in url:
            return FakeResponse(
                text=json.dumps([{"name_value": "www.example.com"},
                                 {"name_value": "api.example.com"}]),
                url=url)
        if url.startswith("https://www.example.com"):
            return FakeResponse(status_code=200, text="ok", url=url)
        if url.startswith("https://api.example.com"):
            raise requests.ConnectionError("tls fail")
        if url.startswith("http://api.example.com"):
            return FakeResponse(status_code=200, text="ok", url=url)
        raise requests.ConnectionError("no server")

    result, _ = _run_subdomain(
        monkeypatch, fetch=fetch,
        dns_map={"www.example.com": ["93.184.216.34"],
                 "api.example.com": ["93.184.216.35"],
                 "mail.example.com": ["93.184.216.36"]},
        options={"http_check": True})
    subs = {row["subdomain"]: row for row in result.rows}
    assert subs["www.example.com"]["state"] == SUBDOMAIN_STATE_HTTPS
    assert subs["api.example.com"]["state"] == SUBDOMAIN_STATE_HTTP
    assert subs["mail.example.com"]["state"] == SUBDOMAIN_STATE_RESOLVED
    assert result.extra["http_check"] is True
    assert result.extra["counts"]["https_reachable"] == 1
    assert result.extra["counts"]["http_reachable"] == 1


def test_subdomain_finder_wordlist_failures_counted_not_listed(monkeypatch):
    result, _ = _run_subdomain(
        monkeypatch, crtsh_names=[],
        dns_map={"www.example.com": ["93.184.216.34"]})
    assert [r["subdomain"] for r in result.rows] == ["www.example.com"]
    assert result.extra["sources"]["wordlist"]["failed"] == 46
    assert result.extra["sources"]["wordlist"]["checked"] == 47
    assert "did not resolve" in result.summary


def test_subdomain_finder_resolver_error_does_not_kill_run(monkeypatch):
    def flaky_resolve(host, timeout=5.0):
        if host.startswith("isf-wildcard-"):
            return []
        if host == "api.example.com":
            raise RuntimeError("resolver blew up")
        if host == "www.example.com":
            return ["93.184.216.34"]
        return []

    monkeypatch.setattr("isf.plugins.web.safe_fetch",
                        lambda s, url, **kw: FakeResponse(
                            text=json.dumps([{"name_value": "api.example.com"}]),
                            url=url))
    monkeypatch.setattr("isf.plugins.web._query_dns", _engine_fake(flaky_resolve))
    monkeypatch.setattr("isf.plugins.web._cname_lookup", lambda host, timeout=5.0: [])
    ctx = make_ctx(target="example.com")
    result = run_subdomain_finder(ctx)
    assert result is not None
    subs = {row["subdomain"]: row for row in result.rows}
    assert subs["www.example.com"]["state"] == SUBDOMAIN_STATE_RESOLVED
    assert subs["api.example.com"]["state"] == SUBDOMAIN_STATE_NOT_CHECKED


# --- SSL Info -----------------------------------------------------------------


class _FakeSecureSocket:
    def __init__(self, cert, tls_version="TLSv1.3",
                 cipher=("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)):
        self._cert = cert
        self._tls_version = tls_version
        self._cipher = cipher if cipher is not None else (
            "TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def getpeercert(self, binary_form=False):
        return self._cert

    def version(self):
        return self._tls_version

    def cipher(self):
        return self._cipher


class _FakeSocket:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class _FakeContext:
    """Fake SSLContext; ``verify_error`` makes wrap_socket fail the way a
    real verifying handshake fails on an untrusted or expired chain."""

    def __init__(self, cert, verify_error=None, tls_version="TLSv1.3",
                 cipher=None):
        self._cert = cert
        self._verify_error = verify_error
        self._tls_version = tls_version
        self._cipher = cipher
        self.last_server_hostname = None

    def wrap_socket(self, sock, server_hostname=None):
        self.last_server_hostname = server_hostname
        if self._verify_error is not None:
            raise self._verify_error
        return _FakeSecureSocket(self._cert, self._tls_version, self._cipher)


def _run_ssl(monkeypatch, target, cert, verify_error=None, fallback_cert=None):
    """Run run_ssl_info with the socket/SSL layers mocked.

    ``verify_error`` simulates a handshake rejected by the verifying
    context; the code then retries once with a non-verifying context
    (``ssl.SSLContext``), which is mocked to return ``fallback_cert``.
    """
    monkeypatch.setattr(
        "isf.plugins.web.socket.create_connection",
        lambda addr, timeout=None: _FakeSocket(),
    )
    # The certificate fetch validates + pins the host first; resolve
    # to a public address without live DNS.
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )
    verify_ctx = _FakeContext(cert, verify_error=verify_error)
    monkeypatch.setattr(
        "isf.plugins.web.ssl.create_default_context",
        lambda: verify_ctx,
    )
    fallback_ctx = _FakeContext(fallback_cert if fallback_cert is not None else cert)
    monkeypatch.setattr(
        "isf.plugins.web.ssl.SSLContext",
        lambda protocol: fallback_ctx,
    )
    return run_ssl_info(make_ctx(target=target)), verify_ctx, fallback_ctx


def _cert(cn, sans=(), not_before="Jan  1 00:00:00 2025 GMT",
          not_after="Dec  1 12:00:00 2030 GMT", issuer="DigiCert Inc"):
    cert = {
        "subject": ((("commonName", cn),),),
        "issuer": ((("organizationName", issuer),),),
        "notBefore": not_before,
        "notAfter": not_after,
    }
    if sans:
        cert["subjectAltName"] = tuple(("DNS", name) for name in sans)
    return cert


def test_ssl_info_valid_certificate(monkeypatch):
    cert = _cert("example.com", ("example.com", "www.example.com"))
    result, _, _ = _run_ssl(monkeypatch, "example.com", cert)
    assert result is not None
    assert _row_value(result, "Subject") == "example.com"
    assert _row_value(result, "Issuer") == "DigiCert Inc"
    assert "Valid for" in _row_value(result, "Validity")
    assert "www.example.com" in _row_value(result, "Alt names")
    assert _row_value(result, "TLS version") == "TLSv1.3"
    assert "TLS_AES_256_GCM_SHA384" in _row_value(result, "Cipher suite")
    assert _row_value(result, "Hostname check").startswith("PASS")
    assert "(exact match)" in _row_value(result, "Hostname check")
    assert _row_value(result, "Apex domain").startswith("PASS")
    assert _row_value(result, "Trust chain").startswith("PASS")
    assert _row_value(result, "Overall verdict") == "VALID"
    assert result.extra["overall"] == "VALID"
    assert result.extra["hostname_check"]["matched"] is True
    assert result.extra["hostname_check"]["kind"] == "exact"
    assert result.summary.startswith("SSL certificate for example.com: VALID")


def test_ssl_info_expired_certificate(monkeypatch):
    cert = _cert("old.example.com", ("old.example.com",),
                 not_before="Jan  1 00:00:00 2020 GMT",
                 not_after="Jan  1 00:00:00 2021 GMT", issuer="Old CA")
    # A real handshake rejects an expired chain, so the verifying
    # context raises and the code inspects the cert via the fallback.
    result, _, _ = _run_ssl(
        monkeypatch, "old.example.com", cert,
        verify_error=ssl.SSLCertVerificationError("certificate has expired"),
    )
    assert result is not None
    assert "EXPIRED" in _row_value(result, "Validity")
    assert _row_value(result, "Trust chain").startswith("FAIL")
    assert "expired" in _row_value(result, "Trust chain")
    assert _row_value(result, "Overall verdict").startswith("INVALID")
    assert "expired" in _row_value(result, "Overall verdict")
    assert result.extra["date_check"]["status"] == "expired"
    assert result.extra["chain_check"]["ok"] is False
    assert result.extra["overall"] == "INVALID"


def test_ssl_info_not_yet_valid_certificate(monkeypatch):
    cert = _cert("new.example.com", ("new.example.com",),
                 not_before="Jan  1 00:00:00 2030 GMT",
                 not_after="Dec  1 00:00:00 2031 GMT")
    result, _, _ = _run_ssl(
        monkeypatch, "new.example.com", cert,
        verify_error=ssl.SSLCertVerificationError(
            "certificate is not yet valid"),
    )
    assert result is not None
    assert "Not yet valid" in _row_value(result, "Validity")
    assert result.extra["date_check"]["status"] == "not_yet_valid"
    assert _row_value(result, "Overall verdict").startswith("INVALID")
    assert "not_yet_valid" in _row_value(result, "Overall verdict")


def test_ssl_info_hostname_mismatch(monkeypatch):
    cert = _cert("other.com", ("other.com", "www.other.com"))
    result, _, _ = _run_ssl(monkeypatch, "example.com", cert)
    assert result is not None
    assert _row_value(result, "Hostname check").startswith("FAIL")
    assert _row_value(result, "Overall verdict").startswith("INVALID")
    assert "hostname does not match" in _row_value(result, "Overall verdict")
    assert result.extra["hostname_check"]["matched"] is False
    assert result.extra["hostname_check"]["kind"] == "none"


def test_ssl_info_wildcard_match(monkeypatch):
    cert = _cert("*.google.com", ("*.google.com",))
    result, _, _ = _run_ssl(monkeypatch, "www.google.com", cert)
    assert result is not None
    assert _row_value(result, "Hostname check").startswith("PASS")
    assert "(wildcard match)" in _row_value(result, "Hostname check")
    assert "*.google.com" in _row_value(result, "Hostname check")
    assert result.extra["hostname_check"]["kind"] == "wildcard"
    # The wildcard covers the subdomain, so the certificate is valid
    # for www.google.com even though the apex itself is not covered.
    assert _row_value(result, "Apex domain").startswith("FAIL")
    assert _row_value(result, "Overall verdict") == "VALID"


def test_ssl_info_wildcard_does_not_cover_apex(monkeypatch):
    cert = _cert("*.google.com", ("*.google.com",))
    result, _, _ = _run_ssl(monkeypatch, "google.com", cert)
    assert result is not None
    assert _row_value(result, "Hostname check").startswith("FAIL")
    assert _row_value(result, "Apex domain").startswith("FAIL")
    assert "NOT covered" in _row_value(result, "Apex domain")
    assert result.extra["apex"]["domain"] == "google.com"
    assert result.extra["apex"]["covered"] is False
    assert _row_value(result, "Overall verdict").startswith("INVALID")


def test_ssl_info_apex_covered_by_explicit_san(monkeypatch):
    cert = _cert("*.google.com", ("*.google.com", "google.com"))
    result, _, _ = _run_ssl(monkeypatch, "www.google.com", cert)
    assert result is not None
    assert _row_value(result, "Apex domain").startswith("PASS")
    assert result.extra["apex"]["domain"] == "google.com"
    assert result.extra["apex"]["covered"] is True
    assert result.extra["apex"]["kind"] == "exact"
    assert _row_value(result, "Overall verdict") == "VALID"


def test_ssl_info_google_like_certificate(monkeypatch):
    # The observed working case: google.com, Subject *.google.com,
    # Issuer Google Trust Services, SANs include the apex.
    cert = _cert("*.google.com", ("*.google.com", "google.com"),
                 issuer="Google Trust Services")
    result, _, _ = _run_ssl(monkeypatch, "google.com", cert)
    assert result is not None
    assert _row_value(result, "Subject") == "*.google.com"
    assert _row_value(result, "Issuer") == "Google Trust Services"
    assert _row_value(result, "Hostname check").startswith("PASS")
    assert "(exact match)" in _row_value(result, "Hostname check")
    assert _row_value(result, "Apex domain").startswith("PASS")
    assert _row_value(result, "Overall verdict") == "VALID"


def test_ssl_info_untrusted_self_signed_certificate(monkeypatch):
    cert = _cert("example.com", ("example.com",), issuer="Self Signed")
    result, _, _ = _run_ssl(
        monkeypatch, "example.com", cert,
        verify_error=ssl.SSLCertVerificationError("self-signed certificate"),
    )
    assert result is not None
    # The certificate is still inspected, but never reported as valid.
    assert _row_value(result, "Subject") == "example.com"
    assert _row_value(result, "Trust chain").startswith("FAIL")
    assert "self-signed" in _row_value(result, "Trust chain")
    assert _row_value(result, "Overall verdict").startswith("INVALID")
    assert "trust chain could not be verified" in _row_value(
        result, "Overall verdict")
    assert result.extra["chain_check"]["ok"] is False


def test_ssl_info_sends_sni(monkeypatch):
    cert = _cert("example.com", ("example.com",))
    _, verify_ctx, _ = _run_ssl(monkeypatch, "example.com", cert)
    assert verify_ctx.last_server_hostname == "example.com"


def test_ssl_info_unresolvable_domain(monkeypatch):
    def fail_connect(addr, timeout=None):
        raise socket.gaierror("Name or service not known")

    monkeypatch.setattr("isf.plugins.web.socket.create_connection", fail_connect)
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: ([], "NXDOMAIN"),
    )
    ctx = make_ctx(target="nonexistent.invalid")
    result = run_ssl_info(ctx)
    assert result is not None
    assert result.extra["verdict"] == "ERROR"
    assert result.extra["error"]["category"] == "DNS_FAILURE"


def test_ssl_info_connection_refused(monkeypatch):
    def refused(addr, timeout=None):
        raise ConnectionRefusedError("Connection refused")

    monkeypatch.setattr("isf.plugins.web.socket.create_connection", refused)
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )
    result = run_ssl_info(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["verdict"] == "ERROR"
    assert result.extra["error"]["category"] == "CONNECTION_REFUSED"


def test_ssl_info_handshake_error_returns_error_result(monkeypatch):
    # A non-verification handshake failure (e.g. protocol error) is
    # not a certificate to inspect; the tool reports an ERROR
    # verdict with the per-protocol results instead of crashing.
    cert = _cert("example.com", ("example.com",))
    ctx = _FakeContext(cert, verify_error=ssl.SSLError("handshake failure"))
    monkeypatch.setattr(
        "isf.plugins.web.socket.create_connection",
        lambda addr, timeout=None: _FakeSocket(),
    )
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )
    monkeypatch.setattr(
        "isf.plugins.web.ssl.create_default_context", lambda: ctx)
    result = run_ssl_info(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["verdict"] == "ERROR"
    assert result.extra["error"]["category"] == "TLS_FAILURE"


def test_ssl_info_san_truncation_only_in_terminal(monkeypatch):
    sans = tuple("host{}.example.com".format(i) for i in range(12))
    cert = _cert("example.com", sans)
    result, _, _ = _run_ssl(monkeypatch, "example.com", cert)
    assert result is not None
    # Terminal row: first 10 SANs plus a note that more are in the report.
    shown = _row_value(result, "Alt names")
    assert "host9.example.com" in shown
    assert "host10.example.com" not in shown
    assert "+2 more" in shown
    # Exports: the full list, all 12 names.
    assert result.extra["subject_alt_names"] == list(sans)
    assert all(name in render_txt(result) for name in sans)
    assert all(name in render_json(result) for name in sans)


def test_dnsname_match():
    assert _dnsname_match("example.com", "example.com") is True
    assert _dnsname_match("EXAMPLE.COM", "example.com") is True
    assert _dnsname_match("example.com", "other.com") is False
    assert _dnsname_match("*.example.com", "www.example.com") is True
    assert _dnsname_match("*.example.com", "example.com") is False
    assert _dnsname_match("*.example.com", "a.b.example.com") is False
    assert _dnsname_match("*.example.com", "www.other.com") is False
    assert _dnsname_match("*foo.example.com", "afoo.example.com") is True
    assert _dnsname_match("*.*.example.com", "a.b.example.com") is False
    assert _dnsname_match("", "example.com") is False
    assert _dnsname_match("example.com", "") is False


def test_match_hostname_exact_wildcard_and_cn():
    cert = {"subjectAltName": (("DNS", "*.example.com"), ("DNS", "example.com"))}
    assert _match_hostname(cert, "example.com") == (True, "exact", "example.com")
    assert _match_hostname(cert, "www.example.com") == (
        True, "wildcard", "*.example.com")
    assert _match_hostname(cert, "other.com")[0] is False
    # No SAN at all: legacy CN fallback, labelled as such.
    cn_only = {"subject": ((("commonName", "example.com"),),)}
    assert _match_hostname(cn_only, "example.com") == (
        True, "exact (CN)", "example.com")
    assert _match_hostname(cn_only, "other.com")[0] is False
    # IP literals match IP SANs exactly, never DNS SANs.
    ip_cert = {"subjectAltName": (("IP Address", "192.0.2.1"),)}
    assert _match_hostname(ip_cert, "192.0.2.1") == (
        True, "exact", "192.0.2.1")
    assert _match_hostname(ip_cert, "192.0.2.2")[0] is False


def test_apex_domain_and_covers_apex():
    assert _apex_domain("google.com") == "google.com"
    assert _apex_domain("www.google.com") == "google.com"
    assert _apex_domain("mail.sub.example.com") == "sub.example.com"
    cert = {"subjectAltName": (("DNS", "*.google.com"),)}
    assert _covers_apex(cert, "www.google.com") == (
        "google.com", False, "none", None)
    cert2 = {"subjectAltName": (("DNS", "*.google.com"), ("DNS", "google.com"))}
    assert _covers_apex(cert2, "www.google.com") == (
        "google.com", True, "exact", "google.com")


def test_cert_date_status():
    from datetime import datetime, timezone
    now = datetime(2026, 6, 1, tzinfo=timezone.utc)
    before = datetime(2026, 1, 1, tzinfo=timezone.utc)
    after = datetime(2027, 1, 1, tzinfo=timezone.utc)
    assert _cert_date_status(before, after, now) == ("valid", 214)
    assert _cert_date_status(before, datetime(2026, 5, 1, tzinfo=timezone.utc),
                             now)[0] == "expired"
    assert _cert_date_status(datetime(2026, 7, 1, tzinfo=timezone.utc), after,
                             now)[0] == "not_yet_valid"
    assert _cert_date_status(None, None) == ("unknown", -1)
    assert _parse_cert_dates({}) == (None, None)
    parsed_before, parsed_after = _parse_cert_dates(
        {"notBefore": "Jan  1 00:00:00 2025 GMT",
         "notAfter": "Dec  1 12:00:00 2030 GMT"})
    assert parsed_before.year == 2025 and parsed_after.year == 2030


# A real self-signed DER certificate (CN=localhost, O=ISF Test,
# SANs localhost + example.test, 2026-12-03 to 2036-11-30), used to
# test the unverified-connection decode path without any network.
_EMBEDDED_DER_B64 = (
    "MIIDUzCCAjugAwIBAgIUBdUeO0MmMYFJ9p3RfxHzkkLUAnAwDQYJKoZIhvcNAQELBQAwJzESMBAGA1UEAwwJbG9jYWxob3N0MREwDwYDVQQKDAhJU0YgVGVzdDAeFw0yNjEyMDMxNTU2NDFaFw0zNjExMzAxNTU2NDFaMCcxEjAQBgNVBAMMCWxvY2FsaG9zdDERMA8GA1UECgwISVNGIFRlc3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCTgFBJQMJ6wLyc+RE2Opv5bx/8nz3aTiiD0CgM+wjnszS3ra1KWCN167X3b8XatC7kyqhFPRA1T8b+YTL3IGyTvE/SdnxvkWaBZRFwAkCOHKFAg5yjYfOsmKs3UYyOpnDecabXWA77bZVRzjZV5ZSRrahCKwSUAnxqfWgORUnwgDYSXxcPQiV10d029l/F37TLw6uhuZqqFXQWhxH5EKdZVfJYvns6VpGn2KTeWbOKUzfS5BKn0NxOVkxUaLES+2F5DYDmwStD5k/IdATyII4yQ4LSiMqP4nTcyUQNdHdp5sT5nO6BzZX79Yi7MDgx9uww1ss09SjX94FRmmnDSOlBAgMBAAGjdzB1MB0GA1UdDgQWBBQfrxL7K3w/K7m/4FsbBQbCOjsUfjAfBgNVHSMEGDAWgBQfrxL7K3w/K7m/4FsbBQbCOjsUfjAPBgNVHRMBAf8EBTADAQH/MCIGA1UdEQQbMBmCCWxvY2FsaG9zdIIMZXhhbXBsZS50ZXN0MA0GCSqGSIb3DQEBCwUAA4IBAQBvGqoCCRuJ7y/KhEBUThAaF+Eiw9ax7nwhGx61enO7O/rg62rVjBPWZC6ckYdJPmvL+GBgiuqYrDZdmpJipSdAvenoKAGZwwF5uLSTk+BsYm3TTL21vxdHSeMKEAzhQIh6sI+Tuy+DAn9BrIBPJofftMeJCKtlK5wCfNKX/negjXpDnfdCip3Ihkmiirs+ibiX9NKDDKoS6PlW2+yXjadXnAAVno29u20FzhBi/tv2w8A6WcD2L8r0sLumkKIanEq05fyiELW+OAbrJXy3dZP/mx99x2MxC6kx0q82HLzif0+vP0XPut74WqDTZmKfA5Vn5BHf7byfQCPNsHMXY0gc"
)


class _DEROnlySocket:
    """Socket whose dict-form getpeercert() is empty (as CPython returns
    on an unverified connection) but whose DER form carries the cert."""

    def __init__(self, der):
        self._der = der

    def getpeercert(self, binary_form=False):
        return self._der if binary_form else {}


def test_decode_peer_cert_from_der():
    import base64

    der = base64.b64decode(_EMBEDDED_DER_B64)
    cert = _decode_peer_cert(_DEROnlySocket(der))
    assert cert.get("subject") == ((("commonName", "localhost"),),
                                   (("organizationName", "ISF Test"),))
    assert cert.get("notBefore") == "Dec  3 15:56:41 2026 GMT"
    assert cert.get("notAfter") == "Nov 30 15:56:41 2036 GMT"
    assert ("DNS", "localhost") in cert.get("subjectAltName", ())
    assert ("DNS", "example.test") in cert.get("subjectAltName", ())
    assert _match_hostname(cert, "localhost")[0] is True
    assert _match_hostname(cert, "example.test")[0] is True


def test_decode_peer_cert_garbage_returns_empty():
    assert _decode_peer_cert(_DEROnlySocket(b"not a certificate")) == {}
    assert _decode_peer_cert(_DEROnlySocket(b"")) == {}
