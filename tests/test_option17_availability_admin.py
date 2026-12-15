"""Mocked tests for ISF Option 17 availability + admin discovery."""

import errno
import json
import socket
import ssl

import pytest
import requests

from isf.core import admin_discovery, website_availability as availability
from isf.core.admin_discovery import (
    AdminDiscoveryOptions,
    build_candidate_paths,
    detect_cms,
    extract_html_candidates,
    extract_js_candidates,
    extract_robots_candidates,
    extract_sitemap_candidates,
    passive_discovery,
    professional_classification,
)
from isf.core.report import render_html, render_json, render_txt, save_report
from isf.core.website_availability import (
    AvailabilityOptions,
    analyze_website_availability,
    classify_http_status,
    classify_network_error,
    normalize_availability_target,
)
from isf.main import build_parser, validate_plugin_cli_flags
from isf.plugins import web
from tests.conftest import FakeResponse, make_ctx


def _connection(address="93.184.216.34", scheme="https", tcp="success",
                tls="success", error=None):
    family = "IPv6" if ":" in address else "IPv4"
    return {
        "address": address,
        "family": family,
        "port": 443 if scheme == "https" else 80,
        "tcp": {
            "status": tcp,
            "response_time_ms": 12.5 if tcp == "success" else None,
            "error": error if tcp != "success" else None,
        },
        "tls": {
            "status": tls if scheme == "https" else "not_applicable",
            "response_time_ms": 20.0 if tls == "success" else None,
            "version": "TLSv1.3" if tls == "success" else "",
            "cipher": "TLS_AES_256_GCM_SHA384" if tls == "success" else "",
            "certificate": {
                "expires_at": "2030-01-01 00:00:00 UTC",
                "days_remaining": 1000,
                "expiry_warning": False,
            } if tls == "success" else {},
            "error": error if tls != "success" else None,
        },
    }


def _patch_dns_and_connection(monkeypatch, addresses=None, connection=None):
    addresses = addresses or ["93.184.216.34", "2606:2800:220:1:248:1893:25c8:1946"]
    monkeypatch.setattr(
        availability,
        "resolve_hostname_detailed",
        lambda host, timeout=5.0: (list(addresses), ""),
    )

    def fake_probe(host, address, port, scheme, options):
        if connection is not None:
            return connection(address, scheme)
        return _connection(address, scheme)

    monkeypatch.setattr(availability, "_probe_tcp_tls", fake_probe)


def _fetcher(routes):
    calls = []

    def fetch(session, url, **kwargs):
        calls.append(url)
        value = routes.get(url)
        if isinstance(value, BaseException):
            raise value
        if value is not None:
            return value
        return FakeResponse(status_code=404, text="not found", url=url)

    fetch.calls = calls
    return fetch


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "ftp://example.com",
        "https://user:pass@example.com",
        "https://exa mple.com",
        "https://example.com:99999",
    ],
)
def test_availability_invalid_urls(raw):
    url, error = normalize_availability_target(raw)
    assert url is None
    assert error["code"] == "INVALID_URL"


def test_availability_normalizes_missing_scheme_and_drops_fragment():
    url, error = normalize_availability_target("Example.COM/path?q=1#part")
    assert error is None
    assert url == "https://example.com/path?q=1"


@pytest.mark.parametrize(
    "exc,stage,code",
    [
        (socket.gaierror("name failed"), "dns", "DNS_RESOLUTION_FAILED"),
        (TimeoutError("timed out"), "tcp", "TCP_CONNECTION_TIMEOUT"),
        (
            OSError(errno.ECONNREFUSED, "refused"),
            "tcp",
            "CONNECTION_REFUSED",
        ),
        (OSError(errno.ECONNRESET, "reset"), "tcp", "CONNECTION_RESET"),
        (
            OSError(errno.ENETUNREACH, "unreachable"),
            "tcp",
            "NETWORK_UNREACHABLE",
        ),
        (
            ssl.SSLCertVerificationError("certificate verify failed"),
            "tls",
            "TLS_CERTIFICATE_VERIFICATION_FAILED",
        ),
        (ssl.SSLError("handshake failure"), "tls", "TLS_HANDSHAKE_FAILED"),
        (
            requests.exceptions.ProxyError("proxy failed"),
            "http",
            "PROXY_ERROR",
        ),
        (
            requests.exceptions.TooManyRedirects("too many"),
            "http",
            "TOO_MANY_REDIRECTS",
        ),
    ],
)
def test_network_error_classification(exc, stage, code):
    assert classify_network_error(exc, stage)["code"] == code


@pytest.mark.parametrize(
    "status,availability_name",
    [
        (200, "available"),
        (403, "responding_restricted"),
        (404, "responding_not_found"),
        (429, "responding_rate_limited"),
        (500, "responding_server_error"),
    ],
)
def test_http_status_classification(status, availability_name):
    result = classify_http_status(status, {"Retry-After": "30"})
    assert result["availability"] == availability_name


def test_availability_valid_https_ipv4_ipv6_redirect_and_headers(monkeypatch):
    _patch_dns_and_connection(monkeypatch)
    fetch = _fetcher(
        {
            "https://example.com/": FakeResponse(
                status_code=301,
                headers={"Location": "/home"},
                text="",
                url="https://example.com/",
            ),
            "https://example.com/home": FakeResponse(
                status_code=200,
                headers={
                    "Server": "nginx",
                    "Content-Type": "text/html; charset=utf-8",
                    "Set-Cookie": "session=secret",
                },
                text="<html><title>Example Home</title>hello</html>",
                url="https://example.com/home",
            ),
            "http://example.com/": FakeResponse(
                status_code=301,
                headers={"Location": "https://example.com/"},
                text="",
                url="http://example.com/",
            ),
        }
    )
    report = analyze_website_availability(
        "https://example.com/",
        session=object(),
        options=AvailabilityOptions(check_alternate_scheme=True),
        fetcher=fetch,
    )
    assert report["verdict"] == "AVAILABLE"
    assert report["dns"]["ipv4"] == ["93.184.216.34"]
    assert report["dns"]["ipv6"]
    assert report["tcp"]["ipv4_status"] == "success"
    assert report["tcp"]["ipv6_status"] == "success"
    assert report["tls"]["version"] == "TLSv1.3"
    assert report["tls"]["certificate"]["expires_at"].startswith("2030")
    assert report["http"]["status_code"] == 200
    assert len(report["http"]["redirects"]) == 2
    assert report["http"]["headers"]["Server"] == "nginx"
    assert "Set-Cookie" not in report["http"]["headers"]
    assert report["alternate_scheme"]["status_code"] == 200
    assert report["alternate_scheme"]["redirects"][0]["status_code"] == 301


def test_availability_dns_failure_skips_tcp_and_http(monkeypatch):
    monkeypatch.setattr(
        availability,
        "resolve_hostname_detailed",
        lambda host, timeout=5.0: ([], "NXDOMAIN"),
    )
    fetch = _fetcher({})
    report = analyze_website_availability(
        "https://missing.example",
        session=object(),
        fetcher=fetch,
    )
    assert report["verdict"] == "DNS FAILURE"
    assert report["errors"][0]["code"] == "DNS_RESOLUTION_FAILED"
    assert fetch.calls == []


def test_availability_tcp_refused_is_not_called_downtime(monkeypatch):
    error = classify_network_error(
        OSError(errno.ECONNREFUSED, "refused"), "tcp"
    )
    _patch_dns_and_connection(
        monkeypatch,
        addresses=["93.184.216.34"],
        connection=lambda address, scheme: _connection(
            address, scheme, tcp="failed", tls="not_tested", error=error
        ),
    )
    report = analyze_website_availability(
        "https://example.com/",
        session=object(),
        options=AvailabilityOptions(check_alternate_scheme=False),
        fetcher=_fetcher({}),
    )
    assert report["verdict"] == "TCP CONNECTION FAILED"
    assert report["errors"][0]["code"] == "CONNECTION_REFUSED"
    assert "DNS resolved" in report["assessment"]


def test_availability_tls_certificate_failure(monkeypatch):
    error = classify_network_error(
        ssl.SSLCertVerificationError("certificate verify failed"), "tls"
    )
    _patch_dns_and_connection(
        monkeypatch,
        addresses=["93.184.216.34"],
        connection=lambda address, scheme: _connection(
            address, scheme, tls="failed", error=error
        ),
    )
    report = analyze_website_availability(
        "https://example.com/",
        session=object(),
        options=AvailabilityOptions(check_alternate_scheme=False),
        fetcher=_fetcher({}),
    )
    assert report["verdict"] == "TLS FAILURE"
    assert report["errors"][0]["code"] == (
        "TLS_CERTIFICATE_VERIFICATION_FAILED"
    )


@pytest.mark.parametrize("status", [403, 404, 429, 500])
def test_availability_http_error_means_responding(monkeypatch, status):
    _patch_dns_and_connection(monkeypatch, addresses=["93.184.216.34"])
    fetch = _fetcher(
        {
            "https://example.com/": FakeResponse(
                status_code=status,
                headers={"Retry-After": "30"} if status == 429 else {},
                text="response",
                url="https://example.com/",
            )
        }
    )
    report = analyze_website_availability(
        "https://example.com/",
        session=object(),
        options=AvailabilityOptions(check_alternate_scheme=False),
        fetcher=fetch,
    )
    assert report["http"]["status_code"] == status
    assert report["availability"].startswith("responding")
    assert "is down" not in report["assessment"].lower()


def test_availability_redirect_loop_and_proxy_error(monkeypatch):
    _patch_dns_and_connection(monkeypatch, addresses=["93.184.216.34"])
    loop_fetch = _fetcher(
        {
            "https://example.com/": FakeResponse(
                status_code=302,
                headers={"Location": "/"},
                text="",
                url="https://example.com/",
            )
        }
    )
    report = analyze_website_availability(
        "https://example.com/",
        session=object(),
        options=AvailabilityOptions(check_alternate_scheme=False),
        fetcher=loop_fetch,
    )
    assert report["http"]["error"]["code"] == "REDIRECT_LOOP"

    proxy_fetch = _fetcher(
        {
            "https://example.com/": requests.exceptions.ProxyError(
                "proxy connection failed"
            )
        }
    )
    report = analyze_website_availability(
        "https://example.com/",
        session=object(),
        options=AvailabilityOptions(
            check_alternate_scheme=False, retries=0
        ),
        fetcher=proxy_fetch,
    )
    assert report["http"]["error"]["code"] == "PROXY_ERROR"


def test_tcp_tls_probe_extracts_certificate(monkeypatch):
    class FakeSocket:
        def settimeout(self, timeout):
            self.timeout = timeout

        def close(self):
            pass

    class FakeTlsSocket(FakeSocket):
        def version(self):
            return "TLSv1.3"

        def cipher(self):
            return ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256)

        def getpeercert(self):
            return {
                "subject": ((("commonName", "example.com"),),),
                "issuer": ((("organizationName", "Example CA"),),),
                "serialNumber": "1234",
                "notBefore": "Jan  1 00:00:00 2026 GMT",
                "notAfter": "Jan  1 00:00:00 2030 GMT",
                "subjectAltName": (("DNS", "example.com"),),
            }

    class FakeContext:
        check_hostname = False
        verify_mode = ssl.CERT_NONE

        def set_alpn_protocols(self, protocols):
            self.protocols = protocols

        def wrap_socket(self, sock, server_hostname):
            assert server_hostname == "example.com"
            assert self.check_hostname is True
            assert self.verify_mode == ssl.CERT_REQUIRED
            return FakeTlsSocket()

    monkeypatch.setattr(
        availability.socket,
        "create_connection",
        lambda address, timeout: FakeSocket(),
    )
    def fake_verified_context(ca_bundle=None):
        context = FakeContext()
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        from isf.core.tls_trust import CABundleInfo

        return context, CABundleInfo(
            path="/test/ca-bundle.pem", source="test"
        )

    monkeypatch.setattr(
        availability, "create_verified_tls_context", fake_verified_context
    )
    result = availability._probe_tcp_tls(
        "example.com",
        "93.184.216.34",
        443,
        "https",
        AvailabilityOptions(),
    )
    assert result["tcp"]["status"] == "success"
    assert result["tls"]["status"] == "success"
    assert result["tls"]["certificate"]["expires_at"].startswith("2030")


@pytest.mark.parametrize(
    "body,platform",
    [
        (b"wp-content/themes/x wp-includes/js", "WordPress"),
        (b"Joomla com_users form-login", "Joomla"),
        (b"Drupal.settings /sites/default/ user-login-form", "Drupal"),
        (b"Magento /static/version1 mage/ form_key", "Magento"),
        (b"Laravel Livewire Filament", "Laravel"),
        (b"Django administration /static/admin/ csrfmiddlewaretoken", "Django"),
        (b"cPanel /cpsess123 login_form", "cPanel"),
        (b"Plesk login_up.php", "Plesk"),
    ],
)
def test_cms_detection(body, platform):
    detected = detect_cms(body, {}, "https://example.com/")
    assert platform in [item["platform"] for item in detected]


def test_passive_candidate_extractors():
    base = "https://example.com"
    html = extract_html_candidates(
        b'<title>Home</title><a href="/staff/login">Login</a>'
        b'<a href="https://evil.example/admin">External</a>'
        b'<script src="/app.js"></script>',
        base,
    )
    assert [item["path"] for item in html["candidates"]] == ["/staff/login"]
    assert html["scripts"] == ["https://example.com/app.js"]

    robots = extract_robots_candidates(
        b"Disallow: /private-admin/\nSitemap: https://example.com/sitemap.xml\n",
        base,
    )
    assert robots["candidates"][0]["path"] == "/private-admin/"
    assert robots["sitemaps"] == ["https://example.com/sitemap.xml"]

    sitemap = extract_sitemap_candidates(
        b"<urlset><url><loc>https://example.com/portal/login</loc></url></urlset>",
        base,
    )
    assert sitemap["candidates"][0]["path"] == "/portal/login"

    js = extract_js_candidates(
        b'const routes=["/console/login","/assets/logo.png"];', base
    )
    assert [item["path"] for item in js] == ["/console/login"]


def test_candidate_building_priority_custom_deep_and_cap():
    passive = [
        {
            "path": "/staff/login",
            "url": "https://example.com/staff/login",
            "methods": ["homepage_html"],
            "evidence": ["link"],
        }
    ]
    options = AdminDiscoveryOptions(
        profile="deep",
        max_active_paths=5,
        custom_paths=("/custom-login", "https://evil.example/admin"),
        base_path="/app",
    )
    candidates = build_candidate_paths(
        passive,
        [{"platform": "Django", "confidence": 90, "evidence": []}],
        options,
    )
    assert len(candidates) == 5
    assert candidates[0]["path"] == "/staff/login"
    assert candidates[1]["path"] == "/custom-login"
    assert candidates[2]["path"] == "/admin/"


@pytest.mark.parametrize(
    "legacy,status,expected",
    [
        ("CONFIRMED CANDIDATE", 200, "Confirmed Login Interface"),
        ("UNVERIFIED", 200, "Potential Admin Interface"),
        ("ACCESS RESTRICTED", 401, "Authentication Protected"),
        ("ACCESS RESTRICTED", 403, "Forbidden / Access Restricted"),
        ("NOT FOUND", 404, "Not Found"),
        ("RATE LIMITED", 429, "Rate Limited"),
    ],
)
def test_professional_classification(legacy, status, expected):
    label, confidence = professional_classification(
        legacy, status, "", "https://example.com/admin"
    )
    assert label == expected
    assert 0 <= confidence <= 100


def test_passive_discovery_stops_on_429():
    fetch = _fetcher(
        {
            "https://example.com/": FakeResponse(
                status_code=429,
                headers={"Retry-After": "60"},
                text="slow down",
                url="https://example.com/",
            )
        }
    )
    result = passive_discovery(
        object(),
        "https://example.com",
        fetcher=fetch,
        timeout=5,
        allow_private=False,
        options=AdminDiscoveryOptions(delay_seconds=0),
    )
    assert "429" in result["stop_reason"]
    assert result["requests_made"] >= 1


def _admin_route_fetch(routes):
    calls = []

    def fetch(session, url, **kwargs):
        calls.append(url)
        if "zx9q-" in url:
            return FakeResponse(
                status_code=404, text="page not found", url=url
            )
        if url in routes:
            return routes[url]
        return FakeResponse(status_code=404, text="page not found", url=url)

    fetch.calls = calls
    return fetch


@pytest.mark.parametrize(
    "path,body,platform",
    [
        (
            "/wp-login.php",
            '<title>Log In</title><form id="loginform">'
            '<input type="password" name="pwd"></form>WordPress wp-content/',
            "WordPress",
        ),
        (
            "/administrator/",
            '<title>Joomla Administrator Login</title>'
            '<form id="form-login"><input type="password"></form>'
            "Joomla com_users",
            "Joomla",
        ),
        (
            "/admin/",
            '<title>Log in | Django site admin</title>'
            '<form><input type="hidden" name="csrfmiddlewaretoken">'
            '<input type="password"></form>Django administration '
            "/static/admin/",
            "Django",
        ),
    ],
)
def test_admin_login_detection(monkeypatch, path, body, platform):
    fetch = _admin_route_fetch(
        {
            "https://example.com" + path: FakeResponse(
                status_code=200,
                text=body,
                url="https://example.com" + path,
            )
        }
    )
    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://example.com",
            options={"option17_mode": "admin", "admin_delay": 0},
        )
    )
    assert result.extra["confirmed"] >= 1
    assert platform in [item["platform"] for item in result.extra["cms"]]
    finding = [
        item for item in result.extra["findings"] if item["path"] == path
    ][0]
    assert finding["professional_classification"] == (
        "Confirmed Login Interface"
    )


def test_admin_http200_false_positive_is_not_confirmed(monkeypatch):
    fetch = _admin_route_fetch(
        {
            "https://example.com/admin": FakeResponse(
                status_code=200,
                text="<title>Welcome</title>Public information page",
                url="https://example.com/admin",
            )
        }
    )
    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://example.com",
            options={"option17_mode": "admin", "admin_delay": 0},
        )
    )
    assert result.extra["confirmed"] == 0
    finding = [
        item for item in result.extra["findings"]
        if item["path"] == "/admin"
    ][0]
    assert finding["professional_classification"] == (
        "Potential Admin Interface"
    )


@pytest.mark.parametrize(
    "status,legacy,professional",
    [
        (401, "ACCESS RESTRICTED", "Authentication Protected"),
        (403, "ACCESS RESTRICTED", "Forbidden / Access Restricted"),
        (404, "NOT FOUND", "Not Found"),
        (503, "SERVER ERROR", "Server Error"),
    ],
)
def test_admin_status_classification(
    monkeypatch, status, legacy, professional
):
    fetch = _admin_route_fetch(
        {
            "https://example.com/admin": FakeResponse(
                status_code=status,
                headers={"WWW-Authenticate": 'Basic realm="admin"'}
                if status == 401 else {},
                text="response",
                url="https://example.com/admin",
            )
        }
    )
    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://example.com",
            options={"option17_mode": "admin", "admin_delay": 0},
        )
    )
    finding = [
        item for item in result.extra["findings"]
        if item["path"] == "/admin"
    ][0]
    assert finding["classification"] == legacy
    assert finding["professional_classification"] == professional


def test_admin_redirect_to_login(monkeypatch):
    fetch = _admin_route_fetch(
        {
            "https://example.com/admin": FakeResponse(
                status_code=302,
                headers={"Location": "/login"},
                text="",
                url="https://example.com/admin",
            ),
            "https://example.com/login": FakeResponse(
                status_code=200,
                text='<title>Admin Login</title><form>'
                '<input type="password"></form>',
                url="https://example.com/login",
            ),
        }
    )
    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://example.com",
            options={"option17_mode": "admin", "admin_delay": 0},
        )
    )
    finding = [
        item for item in result.extra["findings"]
        if item["path"] == "/admin"
    ][0]
    assert finding["professional_classification"] == (
        "Redirected Login Interface"
    )


def test_admin_baseline_timeout_has_detailed_error(monkeypatch):
    def fetch(session, url, **kwargs):
        raise requests.exceptions.ConnectTimeout("timed out")

    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://example.com",
            options={"option17_mode": "admin", "admin_delay": 0},
        )
    )
    assert result is not None
    assert "Could not reach the target site" not in result.summary
    assert result.extra["baseline_errors"]
    assert result.extra["baseline_errors"][0]["code"] == "HTTP_TIMEOUT"


def test_combined_option17_reports_and_passive_discovery(monkeypatch, tmp_path):
    _patch_dns_and_connection(monkeypatch, addresses=["93.184.216.34"])
    homepage = (
        '<html><title>Example</title>WordPress wp-content/'
        '<a href="/staff/login">Staff login</a>'
        '<script src="/app.js"></script></html>'
    )
    routes = {
        "https://example.com/": FakeResponse(
            status_code=200,
            headers={"Content-Type": "text/html", "Server": "nginx"},
            text=homepage,
            url="https://example.com/",
        ),
        "http://example.com/": FakeResponse(
            status_code=301,
            headers={"Location": "https://example.com/"},
            text="",
            url="http://example.com/",
        ),
        "https://example.com/robots.txt": FakeResponse(
            status_code=200,
            text=(
                "Disallow: /private-admin/\n"
                "Sitemap: https://example.com/sitemap.xml\n"
            ),
            url="https://example.com/robots.txt",
        ),
        "https://example.com/sitemap.xml": FakeResponse(
            status_code=200,
            text=(
                "<urlset><url><loc>https://example.com/portal/login"
                "</loc></url></urlset>"
            ),
            url="https://example.com/sitemap.xml",
        ),
        "https://example.com/app.js": FakeResponse(
            status_code=200,
            text='const routes=["/console/login"];',
            url="https://example.com/app.js",
        ),
        "https://example.com/staff/login": FakeResponse(
            status_code=200,
            text=(
                '<title>Admin Login</title><form id="loginform">'
                '<input type="password"></form>WordPress wp-content/'
            ),
            url="https://example.com/staff/login",
        ),
        "https://example.com/private-admin/": FakeResponse(
            status_code=403,
            text="Forbidden",
            url="https://example.com/private-admin/",
        ),
        "https://example.com/portal/login": FakeResponse(
            status_code=200,
            text='<title>Login</title><form><input type="password"></form>',
            url="https://example.com/portal/login",
        ),
    }
    fetch = _admin_route_fetch(routes)
    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://example.com/",
            options={"option17_mode": "both", "admin_delay": 0},
        )
    )
    assert result.title == "Website Availability + Admin Panel Discovery"
    assert result.extra["availability"]["verdict"] == "AVAILABLE"
    assert result.extra["authorization_confirmed"] is True
    assert "WordPress" in [
        item["platform"] for item in result.extra["cms"]
    ]
    paths = [item["path"] for item in result.extra["findings"]]
    assert "/staff/login" in paths
    assert "/private-admin/" in paths
    assert "/portal/login" in paths
    assert "/console/login" in paths

    rendered_json = render_json(result)
    rendered_txt = render_txt(result)
    rendered_html = render_html(result)
    parsed = json.loads(rendered_json)
    assert parsed["extra"]["availability"]["dns"]["ipv4"]
    assert parsed["extra"]["admin_discovery"]["passive"]["candidates"]
    for rendered in (rendered_json, rendered_txt, rendered_html):
        assert "Availability verdict" in rendered
        assert "Confirmed Login Interface" in rendered
        assert "session=secret" not in rendered

    paths_saved = [
        save_report(result, fmt, report_dir=tmp_path)
        for fmt in ("json", "txt", "html")
    ]
    assert all(path.exists() for path in paths_saved)
    assert len({str(path) for path in paths_saved}) == 3


def test_combined_dns_failure_skips_admin(monkeypatch):
    monkeypatch.setattr(
        availability,
        "resolve_hostname_detailed",
        lambda host, timeout=5.0: ([], "NXDOMAIN"),
    )
    fetch = _admin_route_fetch({})
    monkeypatch.setattr(web, "safe_fetch", fetch)
    result = web.run_admin_finder(
        make_ctx(
            target="https://missing.example/",
            options={"option17_mode": "both", "admin_delay": 0},
        )
    )
    assert result.extra["availability"]["verdict"] == "DNS FAILURE"
    assert result.extra["admin_discovery"]["status"] == "skipped"
    assert fetch.calls == []


def test_option17_cli_flags_are_registered():
    parser = build_parser()
    args = parser.parse_args(
        [
            "--tool", "admin-finder", "-t", "https://example.com",
            "--option17-mode", "both", "--dns-timeout", "3",
            "--tcp-timeout", "4", "--tls-timeout", "5",
            "--http-timeout", "6", "--availability-retries", "1",
            "--admin-profile", "deep", "--admin-path", "/staff/login",
            "--admin-threads", "2", "--authorize",
        ]
    )
    assert args.option17_mode == "both"
    assert args.admin_path == ["/staff/login"]
    assert validate_plugin_cli_flags(parser) == []


def test_missing_optional_dependency_inputs_do_not_crash():
    # dnspython/PyYAML are not required by the new modules; empty or
    # malformed optional data must degrade to empty diagnostics.
    assert detect_cms(b"", None, "") == []
    assert detect_cms(
        b"page not found", {}, "https://example.com/cpanel"
    ) == []
    assert extract_js_candidates(b"", "https://example.com") == []
    assert AdminDiscoveryOptions(profile="unknown").normalized().profile == (
        "standard"
    )
    assert admin_discovery.STANDARD_ADMIN_PATHS[0] == "/admin"
