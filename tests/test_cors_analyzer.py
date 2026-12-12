"""Batch 8: Professional CORS Security Analyzer (tool 21, cors-check).

All 20 required cases with mocked network: missing ACAO, wildcard,
fixed allowlist, reflection, null origin, wildcard+credentials,
reflected+credentials, preflight vs actual, invalid methods,
invalid headers, Vary present/absent, redirect, 403, 500, DNS
failure, timeout, SSL error, malformed URL, multiple conflicting
ACAO headers and report generation in every format. Verdicts are
evidence-based configuration statements, never confirmed
vulnerability or demonstrated data-exposure claims.
"""

import json

import pytest
import requests

from isf.core.report import (render_evidence, render_html, render_json,
                             render_pdf, render_sarif, render_txt)
from isf.core.utils import DNSResolutionError, SSRFBlockedError
from isf.plugins import new_tools
from isf.plugins.new_tools import (CORS_VERDICTS, analyze_cors_response,
                                   check_cors, parse_cors_headers,
                                   run_cors_check)
from tests.conftest import FakeResponse, make_ctx

EVIL = "https://evil.example.com"
TARGET = "https://example.com/api"


def _run(monkeypatch, handler, target=TARGET, options=None):
    """Run cors-check with both transports mocked by ``handler``.

    handler(method, origin, url, headers) -> FakeResponse (or raise).
    Also asserts no credential material is ever sent.
    """
    calls = []

    def fake(method):
        def transport(session, url, **kwargs):
            headers = kwargs.get("headers") or {}
            assert "Cookie" not in headers
            assert "Authorization" not in headers
            assert not list(session.cookies)
            assert "verify" not in kwargs  # TLS verification stays on
            calls.append((method, headers.get("Origin"), url,
                          dict(headers)))
            return handler(method, headers.get("Origin"), url, headers)
        return transport

    monkeypatch.setattr(new_tools, "safe_fetch", fake("GET"))
    monkeypatch.setattr(new_tools, "safe_options", fake("OPTIONS"))
    monkeypatch.setattr(new_tools, "_CORS_RETRY_DELAY", 0)
    result = run_cors_check(make_ctx(target=target, options=options))
    return result, calls


def _respond(headers, status=200):
    def handler(method, origin, url, sent):
        return FakeResponse(status_code=status, headers=headers, url=url)
    return handler


def _probe(result, kind, method="GET"):
    for probe in result.extra["probes"]:
        if probe["probe_kind"] == kind and probe["method"] == method:
            return probe
    raise AssertionError("missing probe {} {}".format(method, kind))


# --- 1-7: core allow-origin shapes -------------------------------------------

def test_01_missing_acao_no_permission_observed(monkeypatch):
    result, calls = _run(monkeypatch, _respond({}))
    assert result.extra["verdict"] == "NO CORS PERMISSION OBSERVED"
    # Never "the site is CORS secure": scoped to observed responses.
    assert "secure" not in result.summary.lower()
    assert "responses checked" in result.summary
    assert result.findings == []
    origins = [origin for _m, origin, _u, _h in calls]
    assert EVIL in origins and "null" in origins
    assert "https://example.com" in origins  # same-origin baseline


def test_02_wildcard_origin_detected_not_a_vulnerability(monkeypatch):
    result, _ = _run(monkeypatch, _respond(
        {"Access-Control-Allow-Origin": "*"}))
    assert result.extra["verdict"] == "WILDCARD ORIGIN DETECTED"
    assert result.findings[0]["status"] == "configuration"
    assert "vulnerab" not in result.summary.lower()


def test_03_fixed_allowlist_appears_restrictive(monkeypatch):
    result, _ = _run(monkeypatch, _respond(
        {"Access-Control-Allow-Origin": "https://app.example.com",
         "Access-Control-Allow-Credentials": "true",
         "Vary": "Origin"}))
    assert result.extra["verdict"] == "CONFIGURATION APPEARS RESTRICTIVE"
    assert "allowlist" in result.summary
    assert result.findings == []


def test_04_reflection_detected(monkeypatch):
    def handler(method, origin, url, sent):
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": origin, "Vary": "Origin"},
            url=url)
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "REFLECTED ORIGIN DETECTED"
    assert "reflection rather than a fixed allowlist" in result.summary
    assert result.findings[0]["status"] == "potential_candidate"


def test_05_null_origin(monkeypatch):
    result, _ = _run(monkeypatch, _respond(
        {"Access-Control-Allow-Origin": "null"}))
    assert result.extra["verdict"] == "POTENTIAL MISCONFIGURATION"
    assert _probe(result, "null")["allow_origin_kind"] == "null"


def test_05b_null_origin_with_credentials(monkeypatch):
    verdict, why = check_cors("null", "true", EVIL)
    assert verdict == "CREDENTIALS CONFIGURATION RISK"
    assert "sandboxed" in why.lower()


def test_06_wildcard_with_credentials(monkeypatch):
    result, _ = _run(monkeypatch, _respond(
        {"Access-Control-Allow-Origin": "*",
         "Access-Control-Allow-Credentials": "true"}))
    assert result.extra["verdict"] == "CREDENTIALS CONFIGURATION RISK"
    assert "Browsers refuse credentialed reads" in result.summary


def test_07_reflected_with_credentials(monkeypatch):
    def handler(method, origin, url, sent):
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Vary": "Origin"}, url=url)
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "CREDENTIALS CONFIGURATION RISK"
    # No credentials were sent, so no exposure is claimed.
    assert "no data exposure was demonstrated" in result.summary
    assert result.findings[0]["status"] == "potential_candidate"


# --- 8: preflight vs actual ---------------------------------------------------

def test_08_preflight_grants_but_actual_does_not(monkeypatch):
    def handler(method, origin, url, sent):
        if method == "OPTIONS":
            assert sent["Access-Control-Request-Method"] == "GET"
            return FakeResponse(status_code=204, headers={
                "Access-Control-Allow-Origin": EVIL,
                "Access-Control-Allow-Methods": "GET, POST",
                "Access-Control-Allow-Headers": "X-ISF-Cors-Test",
                "Access-Control-Max-Age": "600",
                "Vary": "Origin"}, url=url)
        return FakeResponse(headers={}, url=url)
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "NO CORS PERMISSION OBSERVED"
    assert "preflight alone proves no readability" in result.summary
    preflight = _probe(result, "preflight", "OPTIONS")
    assert preflight["max_age"] == 600
    assert preflight["allow_methods"]["values"] == ["GET", "POST"]


def test_08b_actual_grants_but_preflight_does_not(monkeypatch):
    def handler(method, origin, url, sent):
        if method == "OPTIONS":
            return FakeResponse(status_code=204, headers={}, url=url)
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": "*"}, url=url)
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "WILDCARD ORIGIN DETECTED"
    assert "preflighted requests are blocked" in result.summary


# --- 9-11: invalid tokens and Vary -------------------------------------------

def test_09_invalid_methods(monkeypatch):
    def handler(method, origin, url, sent):
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, BAD METHOD, "},
            url=url)
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "POTENTIAL MISCONFIGURATION"
    probe = _probe(result, "unrelated")
    assert "BAD METHOD" in probe["allow_methods"]["invalid"]


def test_10_invalid_headers(monkeypatch):
    analysis = analyze_cors_response(
        {"Access-Control-Allow-Origin": "*",
         "Access-Control-Allow-Headers": "X-Ok, Bad Header",
         "Access-Control-Expose-Headers": "X-Total, @@bad@@"}, EVIL)
    assert analysis["verdict"] == "POTENTIAL MISCONFIGURATION"
    assert analysis["allow_headers"]["invalid"] == ["Bad Header"]
    assert analysis["expose_headers"]["invalid"]


def test_11_vary_present_and_absent(monkeypatch):
    def reflected(vary):
        def handler(method, origin, url, sent):
            headers = {"Access-Control-Allow-Origin": origin}
            if vary:
                headers["Vary"] = "Accept-Encoding, Origin"
            return FakeResponse(headers=headers, url=url)
        return handler
    with_vary, _ = _run(monkeypatch, reflected(True))
    probe = _probe(with_vary, "unrelated")
    assert probe["vary_origin"] is True
    assert not any("Vary: Origin" in note
                   for note in probe["observations"])
    without, _ = _run(monkeypatch, reflected(False))
    probe = _probe(without, "unrelated")
    assert probe["vary_origin"] is False
    assert any("no 'Vary: Origin'" in note
               for note in probe["observations"])


# --- 12: redirects -------------------------------------------------------------

def test_12_redirect_hop_headers_recorded_final_judged(monkeypatch):
    def handler(method, origin, url, sent):
        if url.endswith("/api"):
            return FakeResponse(status_code=302, headers={
                "Location": "https://example.com/api/v2",
                "Access-Control-Allow-Origin": "*"}, url=url)
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": "https://app.example.com",
            "Vary": "Origin"}, url=url)
    result, _ = _run(monkeypatch, handler)
    probe = _probe(result, "unrelated")
    assert len(probe["redirect_hops"]) == 2
    assert probe["redirect_hops"][0]["allow_origin"] == "*"
    assert probe["final_url"] == "https://example.com/api/v2"
    assert result.extra["verdict"] == "CONFIGURATION APPEARS RESTRICTIVE"
    assert any("Redirect chain CORS headers" in note
               for note in probe["observations"])


def test_12b_https_downgrade_redirect_not_followed(monkeypatch):
    result, calls = _run(monkeypatch, _respond(
        {"Location": "http://example.com/api"}, status=302))
    probe = _probe(result, "unrelated")
    assert any("downgrade" in note for note in probe["observations"])
    assert all(url.startswith("https://") for _m, _o, url, _h in calls)


# --- 13-14: error statuses ------------------------------------------------------

@pytest.mark.parametrize("status", [403, 500])
def test_13_14_error_status_without_acao_is_inconclusive(
        monkeypatch, status):
    result, _ = _run(monkeypatch, _respond({}, status=status))
    assert result.extra["verdict"] == "INCONCLUSIVE"
    assert result.findings == []


# --- 15-18: transport failures --------------------------------------------------

def test_15_dns_failure_classified(monkeypatch):
    def handler(method, origin, url, sent):
        raise DNSResolutionError("no such host")
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "ERROR"
    assert _probe(result, "unrelated")["error_class"] == "DNS_FAILURE"
    assert "not a clean result" in result.summary


def test_16_timeout_retried_once_then_error(monkeypatch):
    def handler(method, origin, url, sent):
        raise requests.exceptions.Timeout("slow")
    result, calls = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "ERROR"
    assert _probe(result, "unrelated")["error_class"] == "TIMEOUT"
    assert _probe(result, "unrelated")["attempts"] == 2
    assert len(calls) == 8  # 4 probes x (1 attempt + 1 retry)


def test_17_ssl_error_classified_no_retry(monkeypatch):
    def handler(method, origin, url, sent):
        raise requests.exceptions.SSLError("certificate verify failed")
    result, calls = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "ERROR"
    assert _probe(result, "unrelated")["error_class"] == "TLS_FAILURE"
    assert _probe(result, "unrelated")["attempts"] == 1
    assert len(calls) == 4


def test_18_malformed_url(monkeypatch):
    result, calls = _run(monkeypatch, _respond({}),
                         target="ftp://example.com/")
    assert result.extra["verdict"] == "ERROR"
    assert result.extra["error_class"] == "INVALID_URL"
    assert calls == []


def test_18b_ssrf_block_is_error_not_clean(monkeypatch):
    def handler(method, origin, url, sent):
        raise SSRFBlockedError("IP address 10.0.0.5 is not public.")
    result, _ = _run(monkeypatch, handler, target="http://10.0.0.5/")
    assert result.extra["verdict"] == "ERROR"
    assert _probe(result, "unrelated")["error_class"] == "BLOCKED"


def test_one_failed_probe_does_not_crash_module(monkeypatch):
    def handler(method, origin, url, sent):
        if origin == "null":
            raise requests.exceptions.ConnectionError("reset")
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": "*"}, url=url)
    result, _ = _run(monkeypatch, handler)
    assert result.extra["verdict"] == "WILDCARD ORIGIN DETECTED"
    assert result.extra["counts"] == {"probes": 4, "completed": 3,
                                      "errors": 1}
    assert "provided no evidence" in result.summary


# --- 19: multiple / malformed ACAO ---------------------------------------------

def test_19_multiple_conflicting_acao_headers(monkeypatch):
    result, _ = _run(monkeypatch, _respond(
        {"Access-Control-Allow-Origin": "*, https://app.example.com"}))
    assert result.extra["verdict"] == "POTENTIAL MISCONFIGURATION"
    probe = _probe(result, "unrelated")
    assert probe["allow_origin_kind"] == "multiple"
    assert probe["allow_origin_values"] == [
        "*", "https://app.example.com"]


def test_19b_duplicate_header_names_different_cases():
    parsed = parse_cors_headers({
        "Access-Control-Allow-Origin": "*",
        "access-control-allow-origin": "https://app.example.com"})
    assert parsed["allow_origin_kind"] == "multiple"


def test_19c_malformed_acao_and_invalid_credentials():
    analysis = analyze_cors_response(
        {"Access-Control-Allow-Origin": "https://app.example.com/path",
         "Access-Control-Allow-Credentials": "yes"}, EVIL)
    assert analysis["verdict"] == "POTENTIAL MISCONFIGURATION"
    assert analysis["allow_origin_kind"] == "malformed"
    assert analysis["allow_credentials"] == "invalid"


# --- parsing details -------------------------------------------------------------

@pytest.mark.parametrize("acac,expected", [
    ("true", "true"), ("True", "true"), ("false", "false"),
    (None, "missing"), ("1", "invalid"),
])
def test_credentials_parsing(acac, expected):
    headers = {"Access-Control-Allow-Origin": "*"}
    if acac is not None:
        headers["Access-Control-Allow-Credentials"] = acac
    assert parse_cors_headers(headers)["allow_credentials"] == expected


def test_wildcard_methods_headers_expose_and_max_age():
    parsed = parse_cors_headers({
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "*",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Expose-Headers": "*",
        "Access-Control-Max-Age": "86400",
        "Vary": "*"})
    assert parsed["allow_methods"]["wildcard"] is True
    assert parsed["allow_headers"]["wildcard"] is True
    assert parsed["expose_headers"]["wildcard"] is True
    assert parsed["max_age"] == 86400
    assert parsed["vary_origin"] is True
    bad = parse_cors_headers({"Access-Control-Max-Age": "soon"})
    assert bad["max_age_invalid"] is True


def test_expected_origin_probe(monkeypatch):
    def handler(method, origin, url, sent):
        allowed = origin == "https://app.example.com"
        headers = {"Vary": "Origin"}
        if allowed:
            headers["Access-Control-Allow-Origin"] = origin
            headers["Access-Control-Allow-Credentials"] = "true"
        return FakeResponse(headers=headers, url=url)
    result, calls = _run(
        monkeypatch, handler,
        options={"expected_origin": "https://app.example.com/"})
    assert result.extra["expected_origin"] == "https://app.example.com"
    assert _probe(result, "expected")["verdict"] == \
        "CONFIGURATION APPEARS RESTRICTIVE"
    assert result.extra["verdict"] == "CONFIGURATION APPEARS RESTRICTIVE"
    assert "https://app.example.com" in [o for _m, o, _u, _h in calls]


def test_invalid_expected_origin_not_probed(monkeypatch):
    result, calls = _run(monkeypatch, _respond({}),
                         options={"expected_origin": "not an origin"})
    assert result.extra["expected_origin"] is None
    assert "was not probed" in result.summary
    assert all(origin != "not an origin" for _m, origin, _u, _h in calls)


def test_check_cors_back_compat_vocabulary():
    cases = [
        (None, None, "NO CORS PERMISSION OBSERVED"),
        ("*", None, "WILDCARD ORIGIN DETECTED"),
        ("*", "true", "CREDENTIALS CONFIGURATION RISK"),
        (EVIL, None, "REFLECTED ORIGIN DETECTED"),
        (EVIL, "true", "CREDENTIALS CONFIGURATION RISK"),
        ("HTTPS://EVIL.EXAMPLE.COM", "True",
         "CREDENTIALS CONFIGURATION RISK"),
        ("null", None, "POTENTIAL MISCONFIGURATION"),
        ("https://good.example.com", None,
         "CONFIGURATION APPEARS RESTRICTIVE"),
    ]
    for acao, acac, expected in cases:
        verdict, why = check_cors(acao, acac, EVIL)
        assert verdict == expected
        assert verdict in CORS_VERDICTS
        assert why


def test_field_value_table_shape(monkeypatch):
    result, _ = _run(monkeypatch, _respond(
        {"Access-Control-Allow-Origin": "*"}))
    assert all(set(row) == {"Field", "Value"} for row in result.rows)
    fields = [row["Field"] for row in result.rows]
    for suffix in ("Target", "Test Origin", "Method", "Status",
                   "Allow-Origin", "Allow-Credentials",
                   "Allow-Methods", "Allow-Headers", "Vary",
                   "Verdict", "Confidence", "Evidence", "Why"):
        assert any(field.endswith(suffix) for field in fields), suffix


# --- 20: report generation, all formats -----------------------------------------

def test_20_reports_all_formats(monkeypatch):
    def handler(method, origin, url, sent):
        return FakeResponse(headers={
            "Access-Control-Allow-Origin": origin,
            "Access-Control-Allow-Credentials": "true",
            "Vary": "Origin"}, url=url)
    result, _ = _run(monkeypatch, handler)
    payload = json.loads(render_json(result))
    assert payload["extra"]["verdict"] == "CREDENTIALS CONFIGURATION RISK"
    assert payload["extra"]["probes"][0]["test_origin"] == EVIL
    assert payload["findings"][0]["status"] == "potential_candidate"
    assert "CREDENTIALS CONFIGURATION RISK" in render_txt(result)
    assert "CREDENTIALS CONFIGURATION RISK" in render_html(result)
    assert render_pdf(result).startswith(b"%PDF")
    sarif = json.loads(render_sarif(result))
    assert sarif["version"] == "2.1.0"
    results = sarif["runs"][0]["results"]
    assert results
    for entry in results:
        # Observations / potential candidates, never confirmed.
        assert entry["properties"]["status"] in (
            "configuration", "potential_candidate")
        assert "CONFIRMED" not in entry["message"]["text"]
    evidence = json.loads(render_evidence(result))
    assert evidence


def test_safe_options_uses_pinned_transport(monkeypatch):
    from isf.core import utils
    seen = {}

    def fake_safe_request(session, method, url, **kwargs):
        seen.update(method=method, url=url, **kwargs)
        return FakeResponse(status_code=204, url=url)

    monkeypatch.setattr(utils, "_safe_request", fake_safe_request)
    utils.safe_options(object(), TARGET, headers={"Origin": EVIL},
                       timeout=5)
    assert seen["method"] == "OPTIONS"
    assert seen["follow_redirects"] is False
    assert seen["headers"] == {"Origin": EVIL}
