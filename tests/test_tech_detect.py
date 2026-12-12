"""Batch 7: Professional Technology Detection (tool 20, tech-detect).

Evidence-based detection: category, CONFIRMED / POSSIBLE /
NOT DETECTED / ERROR status, confidence 0-100 with bands, exact
evidence + source + resource path, versions only from reliable
metadata (exact vs estimated), GTM and GA judged independently,
weak single signals never confirmed, classified fetch failures,
and structured per-technology data in every report format.
All network access is mocked.
"""

import json

import pytest
import requests

from isf.core.report import (render_evidence, render_html, render_json,
                             render_pdf, render_sarif, render_txt)
from isf.core.utils import (DNSResolutionError, RedirectBlockedError,
                            SSRFBlockedError)
from isf.plugins import new_tools
from isf.plugins.new_tools import (TECH_CATALOG, analyze_technologies,
                                   detect_tech, run_tech_detect)
from tests.conftest import FakeResponse, make_ctx


def _tech(analysis, name):
    for tech in analysis["technologies"]:
        if tech["technology"] == name:
            return tech
    raise AssertionError("missing technology " + name)


def _run(monkeypatch, headers=None, text="", url="https://example.com/",
         final_url=None, status_code=200):
    def fake_fetch(session, target, **kwargs):
        return FakeResponse(status_code=status_code,
                            headers=headers or {}, text=text,
                            url=final_url or target)
    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    return run_tech_detect(make_ctx(target=url))


# --- Catalog coverage -------------------------------------------------------


def test_catalog_covers_required_technologies():
    required = {
        # servers
        "Nginx", "Apache", "LiteSpeed", "IIS", "Caddy",
        # CDN / WAF
        "Cloudflare", "CloudFront", "Fastly", "Akamai", "BunnyCDN",
        "Sucuri",
        # frontend
        "Next.js", "React", "Vue.js", "Angular", "Nuxt", "Svelte",
        "Astro",
        # backend
        "Node.js", "PHP", "Django", "Flask", "Laravel", "Express",
        "ASP.NET",
        # CMS
        "WordPress", "Drupal", "Joomla", "Ghost", "Shopify",
        # analytics
        "Google Tag Manager", "Google Analytics", "Matomo",
        "Plausible", "Microsoft Clarity",
    }
    assert required <= set(TECH_CATALOG)


@pytest.mark.parametrize("headers,html,name", [
    ({"Server": "LiteSpeed"}, "", "LiteSpeed"),
    ({"Server": "Microsoft-IIS/10.0"}, "", "IIS"),
    ({"Server": "Caddy"}, "", "Caddy"),
    ({"X-Amz-Cf-Id": "abc"}, "", "CloudFront"),
    ({"X-Served-By": "cache-iad1", "Via": "1.1 varnish, Fastly"},
     "", "Fastly"),
    ({"Server": "AkamaiGHost"}, "", "Akamai"),
    ({"Server": "BunnyCDN"}, "", "BunnyCDN"),
    ({"X-Sucuri-ID": "123"}, "", "Sucuri"),
    ({}, '<script src="/_nuxt/entry.js"></script>', "Nuxt"),
    ({}, '<div class="svelte-abc1234"></div><link href="/_app/immutable/x.css">',
     "Svelte"),
    ({}, '<astro-island></astro-island>', "Astro"),
    ({}, '<script src="/js/vue.global.min.js"></script>', "Vue.js"),
    ({}, '<app-root ng-version="17.0.0"></app-root>', "Angular"),
    ({"X-Powered-By": "Express"}, "", "Express"),
    ({"Server": "Werkzeug/3.0.1 Python/3.12"}, "", "Flask"),
    ({"Set-Cookie": "laravel_session=abc; Path=/"}, "", "Laravel"),
    ({"Set-Cookie": "ASP.NET_SessionId=abc"}, "", "ASP.NET"),
    ({}, '<meta name="generator" content="Drupal 10.2.0">', "Drupal"),
    ({}, '<meta name="generator" content="Joomla! 4.4.0">', "Joomla"),
    ({}, '<meta name="generator" content="Ghost 5.75.0">', "Ghost"),
    ({}, '<script src="https://cdn.shopify.com/s/x.js"></script>',
     "Shopify"),
    ({}, '<script src="https://example.com/matomo.js"></script>',
     "Matomo"),
    ({}, '<script defer data-domain="example.com" '
         'src="https://plausible.io/js/script.js"></script>',
     "Plausible"),
    ({}, '<script src="https://www.clarity.ms/tag/abc123"></script>',
     "Microsoft Clarity"),
])
def test_catalog_technology_detected(headers, html, name):
    tech = _tech(analyze_technologies(headers, html), name)
    assert tech["status"] == "CONFIRMED"
    assert tech["category"]
    assert 0 <= tech["confidence"] <= 100
    assert tech["evidence"]


# --- Named scenarios ----------------------------------------------------------


def test_cloudflare_multiple_signals():
    analysis = analyze_technologies(
        {"Server": "cloudflare", "CF-Ray": "8abc-IAD",
         "Set-Cookie": "__cf_bm=secretvalue; Path=/"},
        '<a href="/cdn-cgi/l/email-protection">mail</a>')
    tech = _tech(analysis, "Cloudflare")
    assert tech["status"] == "CONFIRMED"
    assert tech["confidence_band"] == "High"
    sources = {item["source"] for item in tech["evidence"]}
    assert {"header", "cookie", "HTML"} <= sources
    # Cookie values are session material: name only in evidence.
    assert "secretvalue" not in tech["evidence_summary"]


def test_nextjs_detected_without_inventing_react_version():
    html = ('<script src="/_next/static/chunks/main.js"></script>'
            '<script id="__NEXT_DATA__">{"buildId":"abc"}</script>')
    analysis = analyze_technologies({}, html)
    tech = _tech(analysis, "Next.js")
    assert tech["status"] == "CONFIRMED"
    assert tech["version"] == "" and tech["version_type"] == "none"
    assert any(item["resource"] == "/_next/static/chunks/main.js"
               or "_next/static" in item["evidence"]
               for item in tech["evidence"])


def test_react_from_script_and_root_attribute():
    html = ('<div id="root" data-reactroot=""></div>'
            '<script src="/static/react-dom.production.min.js"></script>')
    tech = _tech(analyze_technologies({}, html), "React")
    assert tech["status"] == "CONFIRMED"
    assert len(tech["evidence"]) >= 2


def test_gtm_does_not_prove_ga():
    html = ('<script src="https://www.googletagmanager.com/gtm.js'
            '?id=GTM-ABC123"></script>'
            "<script>window.dataLayer=[];</script>")
    analysis = analyze_technologies({}, html)
    assert _tech(analysis, "Google Tag Manager")["status"] == "CONFIRMED"
    assert _tech(analysis, "Google Analytics")["status"] == "NOT DETECTED"


def test_ga_does_not_prove_gtm():
    html = ('<script src="https://www.googletagmanager.com/gtag/js'
            '?id=G-ABC123XYZ"></script>'
            "<script>window.dataLayer=[];"
            "gtag('config','G-ABC123XYZ');</script>")
    analysis = analyze_technologies(
        {"Set-Cookie": "_ga=GA1.2.123; Path=/"}, html)
    assert _tech(analysis, "Google Analytics")["status"] == "CONFIRMED"
    assert _tech(analysis, "Google Tag Manager")["status"] == "NOT DETECTED"


def test_nginx_and_apache_servers():
    nginx = _tech(analyze_technologies({"Server": "nginx/1.24.0"}, ""),
                  "Nginx")
    assert nginx["status"] == "CONFIRMED"
    assert nginx["version"] == "1.24.0"
    assert nginx["version_type"] == "exact"
    apache = _tech(analyze_technologies({"Server": "Apache/2.4.57"}, ""),
                   "Apache")
    assert apache["status"] == "CONFIRMED"
    assert apache["version"] == "2.4.57"


def test_wordpress_cms_with_generator_version():
    html = ('<meta name="generator" content="WordPress 6.4.2">'
            '<link href="/wp-content/themes/x/style.css">'
            '<script src="/wp-includes/js/wp-emoji.js?ver=6.4.2">'
            '</script>')
    tech = _tech(analyze_technologies({}, html), "WordPress")
    assert tech["status"] == "CONFIRMED"
    assert tech["category"] == "CMS"
    assert tech["version"] == "6.4.2"
    assert tech["version_type"] == "exact"


# --- Version handling ---------------------------------------------------------


def test_version_exact_from_asset_filename():
    html = '<script src="/js/jquery-3.7.1.min.js"></script>'
    tech = _tech(analyze_technologies({}, html), "jQuery")
    assert tech["version"] == "3.7.1"
    assert tech["version_type"] == "exact"


def test_version_estimated_from_asset_query():
    html = ('<script src="/wp-includes/js/jquery/jquery.min.js'
            '?ver=6.4.2"></script>')
    tech = _tech(analyze_technologies({}, html), "WordPress")
    assert tech["version"] == "6.4.2"
    assert tech["version_type"] == "estimated"


def test_version_never_guessed_from_fingerprint():
    tech = _tech(analyze_technologies(
        {}, '<link href="/wp-content/themes/x/style.css">'),
        "WordPress")
    assert tech["status"] == "CONFIRMED"
    assert tech["version"] == "" and tech["version_type"] == "none"


def test_werkzeug_version_not_claimed_as_flask_version():
    tech = _tech(analyze_technologies(
        {"Server": "Werkzeug/3.0.1 Python/3.12"}, ""), "Flask")
    assert tech["status"] == "CONFIRMED"
    assert tech["version"] == ""


# --- False-positive prevention / conflicts / unknown --------------------------


def test_single_weak_signal_is_possible_not_confirmed():
    analysis = analyze_technologies(
        {}, "<p>Our blog compares Laravel and Django frameworks.</p>")
    for name in ("Laravel", "Django"):
        tech = _tech(analysis, name)
        assert tech["status"] == "POSSIBLE"
        assert tech["confidence"] == 45
        assert "Insufficient evidence" in tech["reason"]


def test_bare_gtag_call_is_possible_not_confirmed():
    tech = _tech(analyze_technologies(
        {}, "<script>gtag('event','click');</script>"),
        "Google Analytics")
    assert tech["status"] == "POSSIBLE"


def test_two_medium_signals_can_confirm():
    # csrftoken cookie (60) + Django admin static path (60).
    analysis = analyze_technologies(
        {"Set-Cookie": "csrftoken=abc; Path=/"},
        '<link href="/static/admin/css/base.css">')
    tech = _tech(analysis, "Django")
    assert tech["status"] == "CONFIRMED"
    assert len(tech["evidence"]) == 2


def test_conflicting_server_evidence_noted():
    analysis = analyze_technologies(
        {"Server": "nginx/1.24.0"},
        "<address>Apache/2.4.57 Server at example.com</address>")
    for name in ("Nginx", "Apache"):
        tech = _tech(analysis, name)
        assert tech["status"] == "CONFIRMED"
        assert tech["conflicts"]


def test_conflicting_exact_versions_noted():
    analysis = analyze_technologies(
        {"Server": "nginx/1.24.0"},
        "<center>nginx/1.18.0</center>")
    tech = _tech(analysis, "Nginx")
    assert tech["version"] == "1.24.0"
    assert any("Conflicting exact versions" in c
               for c in tech["conflicts"])


def test_unknown_server_value_reported_not_guessed():
    analysis = analyze_technologies({"Server": "MysteryServer/9.9"}, "")
    assert analysis["counts"]["confirmed"] == 0
    assert analysis["unknown_signals"]
    assert "MysteryServer" in analysis["unknown_signals"][0]["evidence"]


def test_empty_and_malformed_html():
    for html in ("", "<<<not html", "\x00\x01 broken <script src="):
        analysis = analyze_technologies({}, html)
        assert analysis["counts"]["confirmed"] == 0
        assert analysis["counts"]["error"] == 0
        assert detect_tech({}, html) == [] or html != ""


def test_not_detected_entries_and_counts():
    analysis = analyze_technologies({"Server": "nginx"}, "")
    counts = analysis["counts"]
    assert counts["total_checked"] == len(TECH_CATALOG)
    assert (counts["confirmed"] + counts["possible"]
            + counts["not_detected"] + counts["error"]
            == counts["total_checked"])
    assert _tech(analysis, "WordPress")["status"] == "NOT DETECTED"
    assert _tech(analysis, "WordPress")["confidence"] == 0


def test_one_bad_rule_does_not_crash_module(monkeypatch):
    broken = dict(TECH_CATALOG)
    broken["Nginx"] = ("Web Server", [
        new_tools._rule("header", "([unclosed", 85, "broken rule",
                        header="Server"),
        new_tools._rule("header", r"nginx", 85, "good rule",
                        header="Server"),
    ])
    monkeypatch.setattr(new_tools, "TECH_CATALOG", broken)
    analysis = analyze_technologies({"Server": "nginx"}, "")
    assert _tech(analysis, "Nginx")["status"] == "CONFIRMED"
    assert analysis["rule_errors"]


def test_bad_rule_only_marks_that_technology_error(monkeypatch):
    broken = dict(TECH_CATALOG)
    broken["Caddy"] = ("Web Server", [
        new_tools._rule("header", "([unclosed", 85, "broken rule",
                        header="Server"),
    ])
    monkeypatch.setattr(new_tools, "TECH_CATALOG", broken)
    analysis = analyze_technologies({"Server": "nginx"}, "")
    assert _tech(analysis, "Caddy")["status"] == "ERROR"
    assert _tech(analysis, "Nginx")["status"] == "CONFIRMED"


def test_detect_tech_back_compat_shape():
    found = detect_tech({"Server": "nginx/1.24.0"},
                        '<link href="/wp-content/x.css">')
    by_name = {item["technology"]: item for item in found}
    assert by_name["Nginx"]["evidence"] == "Server: nginx/1.24.0"
    assert by_name["Nginx"]["confidence"] == 85
    assert by_name["WordPress"]["status"] == "CONFIRMED"
    assert detect_tech({}, "") == []


# --- run_tech_detect: output, observations, reports ---------------------------


def test_run_output_table_and_summary_counts(monkeypatch):
    result = _run(monkeypatch,
                  headers={"Server": "nginx/1.24.0",
                           "CF-Ray": "8abc-IAD"},
                  text='<link href="/wp-content/x.css">')
    assert result.rows
    assert set(result.rows[0]) == {"Technology", "Category", "Status",
                                   "Version", "Confidence", "Evidence"}
    names = {row["Technology"] for row in result.rows}
    assert {"Nginx", "Cloudflare", "WordPress"} <= names
    nginx_row = [r for r in result.rows
                 if r["Technology"] == "Nginx"][0]
    assert nginx_row["Version"] == "1.24.0"
    assert "confirmed" in result.summary
    assert "not detected" in result.summary
    counts = result.extra["counts"]
    assert counts["confirmed"] >= 3
    assert len(result.extra["technologies"]) == len(TECH_CATALOG)


def test_run_passive_observations_are_configuration_only(monkeypatch):
    result = _run(monkeypatch, headers={"Server": "nginx/1.24.0"},
                  text="<p>hello</p>")
    assert result.findings
    for finding in result.findings:
        assert finding["status"] == "configuration"
        assert "configuration observation" in finding["title"]
    titles = " ".join(f["title"] for f in result.findings)
    assert "Version disclosure" in titles
    assert "Missing Content-Security-Policy" in titles
    assert result.extra["security_observations"]


def test_run_debug_metadata_observation(monkeypatch):
    result = _run(monkeypatch, headers={},
                  text="<p>You're seeing this error because you have "
                       "DEBUG = True</p>")
    assert any("Debug metadata" in f["title"] for f in result.findings)


def test_run_no_technology_is_unknown_row(monkeypatch):
    result = _run(monkeypatch, headers={"Server": "Mystery/1.0"},
                  text="<p>plain</p>")
    assert result.rows[0]["Technology"] == "Unknown"
    assert result.extra["unknown_signals"]


def test_run_redirect_recorded(monkeypatch):
    result = _run(monkeypatch, headers={"Server": "Apache"},
                  url="https://example.com/old",
                  final_url="https://example.com/new")
    assert result.extra["redirected"] is True
    assert result.extra["final_url"] == "https://example.com/new"
    assert "https://example.com/new" in result.summary


def test_reports_carry_structured_technologies(monkeypatch):
    result = _run(monkeypatch, headers={"Server": "nginx/1.24.0"},
                  text='<link href="/wp-content/x.css">')
    payload = json.loads(render_json(result))
    techs = payload["extra"]["technologies"]
    nginx = [t for t in techs if t["technology"] == "Nginx"][0]
    assert nginx["status"] == "CONFIRMED"
    assert nginx["version"] == "1.24.0"
    assert nginx["evidence"][0]["source"] == "header"
    assert "Nginx" in render_txt(result)
    assert "Nginx" in render_html(result)
    assert render_pdf(result).startswith(b"%PDF")
    sarif = json.loads(render_sarif(result))
    assert sarif["version"] == "2.1.0"
    evidence = json.loads(render_evidence(result))
    assert evidence  # bundle built from the same findings


# --- run_tech_detect: classified fetch failures -------------------------------


def _run_raising(monkeypatch, exc, url="https://example.com/"):
    calls = []

    def fake_fetch(session, target, **kwargs):
        calls.append(target)
        raise exc
    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    result = run_tech_detect(make_ctx(target=url))
    return result, calls


def test_dns_failure_classified(monkeypatch):
    result, _calls = _run_raising(
        monkeypatch, DNSResolutionError("no such host"))
    assert result.extra["error_class"] == "DNS_FAILURE"
    assert result.extra["counts"]["error"] == len(TECH_CATALOG)
    assert "not a clean result" in result.summary


def test_ssl_failure_classified_no_retry(monkeypatch):
    result, calls = _run_raising(
        monkeypatch,
        requests.exceptions.SSLError("certificate verify failed"))
    assert result.extra["error_class"] == "TLS_FAILURE"
    assert len(calls) == 1


def test_http_timeout_retried_once_then_error(monkeypatch):
    result, calls = _run_raising(
        monkeypatch, requests.exceptions.ReadTimeout("slow"))
    assert result.extra["error_class"] == "TIMEOUT"
    assert len(calls) == 2


def test_timeout_then_success(monkeypatch):
    calls = []

    def fake_fetch(session, target, **kwargs):
        calls.append(target)
        if len(calls) == 1:
            raise requests.exceptions.ConnectTimeout("slow")
        return FakeResponse(headers={"Server": "Caddy"}, url=target)
    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    result = run_tech_detect(make_ctx(target="https://example.com/"))
    assert result.extra["status"] == "SUCCESS"
    assert any(row["Technology"] == "Caddy" for row in result.rows)


def test_redirect_blocked_classified(monkeypatch):
    result, _calls = _run_raising(
        monkeypatch, RedirectBlockedError("redirect to private IP"))
    assert result.extra["error_class"] == "REDIRECT_BLOCKED"


def test_ssrf_block_still_blocked(monkeypatch):
    result, _calls = _run_raising(
        monkeypatch,
        SSRFBlockedError("IP address 127.0.0.1 is not public."),
        url="http://127.0.0.1/")
    assert result.extra["error_class"] == "BLOCKED"
    assert "ERROR" in result.rows[1]["value"]


@pytest.mark.parametrize("url", ["ftp://example.com/", "https://",
                                 "http://[::1"])
def test_invalid_url_is_error_result(monkeypatch, url):
    def fake_fetch(session, target, **kwargs):  # pragma: no cover
        raise AssertionError("must not fetch an invalid URL")
    monkeypatch.setattr("isf.plugins.new_tools.safe_fetch", fake_fetch)
    result = run_tech_detect(make_ctx(target=url))
    assert result is not None
    assert result.extra["error_class"] == "INVALID_URL"


def test_empty_url_returns_none():
    assert run_tech_detect(make_ctx(target="")) is None
