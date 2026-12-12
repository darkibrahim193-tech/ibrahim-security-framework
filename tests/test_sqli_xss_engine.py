"""Tests for the ISF Option 24 upgrade (isf/plugins/sqli_engine.py).

Covers input discovery (GET, POST forms, JSON, duplicates), boolean
differential and timing analysis, false positives, HTTP error and
timeout handling, redirects, scope enforcement, rate limiting and
the request limit, coverage reporting, and JSON/HTML/TXT reports.

No public third-party website is ever tested: mocked transports
cover the unit cases, and a local http.server lab on 127.0.0.1
(allow_private=True) covers the real-transport integration cases.
"""

import json
import threading
from datetime import timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from isf.core.report import ToolResult, render_html, render_txt, save_report
from isf.plugins.ethical_tools import run_sqli_xss
from isf.plugins.sqli_engine import (
    BOOLEAN_FALSE_PROBE,
    BOOLEAN_TRUE_PROBE,
    XSS_PAYLOAD,
    XSS_TOKEN,
    assess_url,
    classify_fetch_error,
    discover_forms,
    discover_inputs,
    discover_json_inputs,
    reflection_context,
    reflection_found,
)
from tests.conftest import FakeResponse, make_ctx

URL_SINGLE = "https://example.com/search?q=1"
URL_MULTI = "https://example.com/search?q=1&id=2&name=test"


# ---------------------------------------------------------------------------
# Mock transports
# ---------------------------------------------------------------------------

def _clean_get(session, url, timeout=None, allow_private=False):
    return FakeResponse(status_code=200, text="hello world results page", url=url)


def _error_get(session, url, timeout=None, allow_private=False):
    if "%27" in url or "'" in url:
        return FakeResponse(
            status_code=200, text="You have an error in your SQL syntax", url=url)
    if XSS_TOKEN in url:
        return FakeResponse(
            status_code=200,
            text="reflected {} <script>alert(1)</script>".format(XSS_TOKEN), url=url)
    return FakeResponse(status_code=200, text="hello world results page", url=url)


def _boolean_get(session, url, timeout=None, allow_private=False):
    """True condition behaves like the baseline; false does not."""
    if "AND+%271%27%3D%271" in url or "AND '1'='1" in url:
        return FakeResponse(status_code=200, text="hello world results page", url=url)
    if "AND+%271%27%3D%272" in url or "AND '1'='2" in url:
        return FakeResponse(status_code=200, text="no results found", url=url)
    return FakeResponse(status_code=200, text="hello world results page", url=url)


def _run(url, **kwargs):
    kwargs.setdefault("get_fn", _clean_get)
    return assess_url(url, **kwargs)


# ---------------------------------------------------------------------------
# Discovery: GET / duplicates / forms / JSON (pure functions)
# ---------------------------------------------------------------------------

def test_discover_get_params_preserves_duplicates():
    found = discover_inputs("https://example.com/search?q=1&q=2&id=3")
    assert [i["name"] for i in found["inputs"]] == ["q", "id"]
    assert found["inputs"][0]["occurrences"] == 2
    assert found["inputs"][0]["source"] == "url-query"
    assert found["duplicate_params"] == ["q"]
    assert any("Duplicate" in limit for limit in found["coverage_notes"])


def test_discover_no_inputs_invents_labelled_default_q():
    found = discover_inputs("https://example.com/page")
    assert [i["name"] for i in found["inputs"]] == ["q"]
    assert found["inputs"][0]["source"] == "default"
    assert any("synthetic default" in limit for limit in found["coverage_notes"])


def test_discover_forms_get_and_post_and_external():
    html = (
        '<form action="/search" method="get">'
        '<input name="q" value="x"><input name="page" value="1"></form>'
        '<form action="/login" method="post">'
        '<input name="user"><input name="pass" type="password">'
        '<input type="submit" name="go" value="Go">'
        '<input type="file" name="upload"></form>'
        '<form action="https://other.example.com/x" method="post">'
        '<input name="z"></form>'
    )
    inputs, skipped, _limits = discover_forms(html, "https://example.com/page")
    assert (inputs[0]["name"], inputs[0]["source"]) == ("q", "form-get")
    assert (inputs[2]["name"], inputs[2]["source"]) == ("user", "form-post")
    assert inputs[2]["method"] == "POST"
    assert inputs[2]["action"] == "https://example.com/login"
    # Submit + file inputs are discovered but skipped, never probed.
    assert {s["name"] for s in skipped} >= {"go", "upload", "(form 3)"}
    assert any("out of scope" in s["reason"] for s in skipped)


def test_discover_json_inputs_top_level_and_nested_limit():
    inputs, limits = discover_json_inputs(
        {"id": 1, "name": "x", "deep": {"a": {"b": {"c": 1}}}, "tags": [1, 2]})
    assert {i["name"] for i in inputs} == {"id", "name"}
    # Depth-2 keys are still discovered (deep.a.b is depth 2).
    inputs2, _limits2 = discover_json_inputs({"deep": {"a": {"b": 1}}})
    assert {i["name"] for i in inputs2} == {"deep.a.b"}
    assert all(i["source"] == "json" for i in inputs)
    assert any("deeper than" in limit for limit in limits)
    assert any("is a list" in limit for limit in limits)


def test_discover_inputs_reports_js_coverage_note():
    found = discover_inputs(URL_SINGLE)
    assert any("JavaScript" in limit for limit in found["coverage_notes"])


# ---------------------------------------------------------------------------
# Assessment with mocked transports
# ---------------------------------------------------------------------------

def test_assess_get_params_clean_no_candidates():
    result = _run(URL_MULTI, mode="both")
    assert result["verdict"] == "no_candidates"
    assert result["params"] == ["q", "id", "name"]
    assert result["coverage"]["discovered"] == 3
    assert result["coverage"]["assessed"] == 3
    assert result["coverage"]["coverage_percent"] == 100.0
    assert result["coverage"]["coverage_complete"] is True
    assert result["complete"] is True


def test_assess_duplicate_param_tested_once_with_all_replaced():
    seen = []

    def recording_get(session, url, timeout=None, allow_private=False):
        seen.append(url)
        return FakeResponse(status_code=200, text="hello world", url=url)

    result = assess_url(
        "https://example.com/search?q=1&q=2", mode="xss", get_fn=recording_get)
    assert result["params"] == ["q"]
    assert result["duplicate_params"] == ["q"]
    probe_urls = [u for u in seen if XSS_TOKEN in u]
    assert len(probe_urls) == 1
    # Both occurrences of q are replaced by the probe value.
    assert probe_urls[0].count("q=") == 1


def test_assess_multiple_params_max_params_cap_skips_rest():
    result = _run(
        "https://example.com/?a=1&b=2&c=3&d=4&e=5&f=6",
        mode="xss", max_params=4)
    assert result["params"] == ["a", "b", "c", "d"]
    assert result["params_skipped"] == ["e", "f"]
    assert result["coverage"]["discovered"] == 6
    assert result["coverage"]["assessed"] == 4
    assert result["coverage"]["coverage_percent"] == pytest.approx(66.7, abs=0.1)
    assert result["coverage"]["coverage_complete"] is False
    assert result["verdict"] == "no_candidates"  # skipped != incomplete verdict
    assert any(s["name"] == "e" for s in result["skipped_inputs"])


def test_assess_boolean_differential_finds_candidate():
    result = assess_url(URL_SINGLE, mode="sqli", get_fn=_boolean_get)
    assert result["verdict"] == "potential_candidate"
    kinds = {(f["parameter"], f["test"], f["method"]) for f in result["findings"]}
    assert ("q", "SQLi", "boolean_differential") in kinds
    finding = result["findings"][0]
    assert finding["confidence"] == 55
    assert finding["severity"] == "Medium"
    assert finding["result"] == "POTENTIAL CANDIDATE"


def test_assess_db_error_finding_has_confidence_and_severity():
    result = assess_url(URL_SINGLE, mode="sqli", get_fn=_error_get)
    assert result["verdict"] == "potential_candidate"
    finding = result["findings"][0]
    assert finding["method"] == "db_error"
    assert finding["confidence"] == 70
    assert finding["severity"] == "Medium"
    assert "CONFIRMED" not in finding["result"]


def test_assess_never_reports_verified_vulnerability():
    result = assess_url(URL_SINGLE, mode="both", get_fn=_error_get)
    assert result["verdict"] == "potential_candidate"
    assert "verified" not in json.dumps(result["findings"]).lower()
    assert all(f["severity"] != "Critical" for f in result["findings"])
    assert all(f["severity"] != "High" for f in result["findings"])


# ---------------------------------------------------------------------------
# False positives
# ---------------------------------------------------------------------------

def test_false_positive_baseline_error_is_not_a_finding():
    def baseline_error_get(session, url, timeout=None, allow_private=False):
        return FakeResponse(
            status_code=200, text="You have an error in your SQL syntax", url=url)

    result = assess_url(URL_SINGLE, mode="sqli", get_fn=baseline_error_get)
    assert result["findings"] == []
    assert result["verdict"] == "no_candidates"


def test_false_positive_token_without_script_tag_is_not_xss():
    def token_only_get(session, url, timeout=None, allow_private=False):
        if XSS_TOKEN in url:
            return FakeResponse(
                status_code=200, text="echo {} &lt;script&gt;".format(XSS_TOKEN), url=url)
        return FakeResponse(status_code=200, text="hello world", url=url)

    result = assess_url(URL_SINGLE, mode="xss", get_fn=token_only_get)
    assert result["findings"] == []
    assert reflection_found("echo {} &lt;script&gt;".format(XSS_TOKEN)) is False


def test_reflection_found_requires_adjacent_payload():
    # P0 B1: the exact payload reflected is a finding; the token
    # echoed as plain text on a page with an unrelated <script>
    # elsewhere is NOT; a token far from a <script> tag is NOT.
    assert reflection_found("reflected {} <script>alert(1)</script>".format(XSS_TOKEN)) is True
    assert reflection_context(XSS_PAYLOAD)["payload_reflected"] is True
    assert reflection_context(
        "reflected {} <script>alert(1)</script>".format(XSS_TOKEN))["reflected"] is True
    unrelated = (
        "<script>console.log(1)</script>"
        "<p>search results for {}</p>".format(XSS_TOKEN))
    assert reflection_found(unrelated) is False
    assert reflection_context(unrelated)["context"] == "escaped_or_unrelated"
    far = "{}".format(XSS_TOKEN) + ("x" * 200) + "<script>alert(1)</script>"
    assert reflection_found(far) is False
    # M-20: the page's own script next to the token is not our
    # payload, and an escaped payload next to a real script tag is
    # correctly encoded output -- neither is a reflection.
    near = "{}<script>console.log(1)</script>".format(XSS_TOKEN)
    assert reflection_found(near) is False
    escaped = ("{}&lt;script&gt;alert(1)&lt;/script&gt;"
               '<script src="/app.js"></script>').format(XSS_TOKEN)
    assert reflection_found(escaped) is False


def test_assess_xss_unrelated_script_is_not_a_finding():
    # P0 B1 regression: token as escaped/plain text + a bare
    # <script> block on the same page must not be an XSS candidate.
    def unrelated_script_get(session, url, timeout=None, allow_private=False):
        if XSS_TOKEN in url:
            return FakeResponse(
                status_code=200,
                text="<script>console.log(1)</script><p>echo {}</p>".format(XSS_TOKEN),
                url=url)
        return FakeResponse(status_code=200, text="hello world", url=url)

    result = assess_url(URL_SINGLE, mode="xss", get_fn=unrelated_script_get)
    assert result["findings"] == []
    assert result["verdict"] == "no_candidates"


def test_false_positive_boolean_both_like_baseline_is_clean():
    result = assess_url(URL_SINGLE, mode="sqli", get_fn=_clean_get)
    assert result["findings"] == []
    assert result["verdict"] == "no_candidates"
    assert result["inconclusive_reasons"] == []


# ---------------------------------------------------------------------------
# HTTP errors, empty responses, timeouts
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("status", [403, 404, 500])
def test_http_error_baseline_is_scan_incomplete_not_clean(status):
    # P0 B2: a baseline HTTP error means the probes are blocked too,
    # so the scan is incomplete — never "inconclusive" with 100%
    # coverage, and never a clean verdict.
    def error_status_get(session, url, timeout=None, allow_private=False):
        return FakeResponse(status_code=status, text="error page", url=url)

    result = assess_url(URL_SINGLE, mode="both", get_fn=error_status_get)
    assert result["baseline_status"] == status
    assert result["findings"] == []
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    assert result["coverage"]["coverage_percent"] == 0.0
    assert result["coverage"]["coverage_complete"] is False
    assert result["probes_completed"] == 0
    assert result["probes_failed"] > 0
    assert any(str(status) in reason for reason in result["inconclusive_reasons"])
    assert any(check["reason"] == "http_{}".format(status)
               for check in result["failed_checks"])


def test_blocked_probes_are_failed_not_completed():
    # P0 B2: baseline 200, every probe 403 (WAF) — nothing was
    # tested, so the verdict must be scan_incomplete, not
    # no_candidates, and coverage must be 0%, not 100%.
    def blocked_get(session, url, timeout=None, allow_private=False):
        if url == URL_SINGLE:
            return FakeResponse(status_code=200, text="hello world results page", url=url)
        return FakeResponse(status_code=403, text="Forbidden", url=url)

    result = assess_url(URL_SINGLE, mode="both", get_fn=blocked_get)
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    assert result["probes_completed"] == 0
    assert result["probes_failed"] == result["probes_attempted"] > 0
    assert result["coverage"]["coverage_percent"] == 0.0
    assert result["coverage"]["coverage_complete"] is False
    assert result["coverage"]["verified"] == 0


def test_coverage_percent_counts_only_verified_inputs():
    # P0 B3: 1 form field assessed + 1 submit input skipped at
    # discovery => verified coverage is 50%, not 100%.
    form_html = (
        '<form action="/search" method="get">'
        '<input name="q" value="x">'
        '<input type="submit" name="go" value="Go"></form>')

    def form_get(session, url, timeout=None, allow_private=False):
        if XSS_TOKEN in url or "%27" in url or "'" in url:
            return FakeResponse(status_code=200, text="hello world", url=url)
        return FakeResponse(status_code=200, text=form_html, url=url)

    result = assess_url("https://example.com/page", mode="xss", get_fn=form_get)
    assert result["params"] == ["q"]
    assert result["coverage"]["discovered"] == 1
    assert result["coverage"]["total"] == 2
    assert result["coverage"]["verified"] == 1
    assert result["coverage"]["coverage_percent"] == 50.0
    assert result["coverage"]["verified_coverage_percent"] == 50.0
    assert result["coverage"]["coverage_complete"] is False


def test_empty_response_is_inconclusive():
    result = _run(URL_SINGLE, mode="both", get_fn=lambda *a, **k: FakeResponse(
        status_code=200, text="", url=URL_SINGLE))
    assert result["findings"] == []
    assert result["verdict"] == "inconclusive"
    assert any("empty" in reason.lower() for reason in result["inconclusive_reasons"])


def test_timeout_is_scan_incomplete_with_reason():
    def timeout_get(session, url, timeout=None, allow_private=False):
        raise requests.exceptions.ConnectTimeout("timed out")

    result = assess_url(URL_SINGLE, mode="both", get_fn=timeout_get)
    assert result["verdict"] == "scan_incomplete"
    assert result["error"] != ""
    assert result["failed_checks"][0]["reason"] == "timeout"


def test_timeout_wrapped_in_connection_error_is_timeout():
    # P0 B7: urllib3 wraps ReadTimeoutError in a ConnectionError;
    # the structured reason must still be "timeout", not "connection".
    wrapped = requests.exceptions.ConnectionError("HTTPSConnectionPool")
    wrapped.__cause__ = requests.exceptions.ReadTimeout("Read timed out.")
    assert classify_fetch_error(wrapped)[0] == "timeout"
    plain_timeout = requests.exceptions.ConnectTimeout("timed out")
    assert classify_fetch_error(plain_timeout)[0] == "timeout"

    def wrapped_timeout_get(session, url, timeout=None, allow_private=False):
        raise wrapped

    result = assess_url(URL_SINGLE, mode="both", get_fn=wrapped_timeout_get)
    assert result["verdict"] == "scan_incomplete"
    assert result["failed_checks"][0]["reason"] == "timeout"


def test_connection_error_is_scan_incomplete_with_reason():
    def failing_get(session, url, timeout=None, allow_private=False):
        raise requests.ConnectionError("connection reset")

    result = assess_url(URL_SINGLE, mode="both", get_fn=failing_get)
    assert result["verdict"] == "scan_incomplete"
    assert result["failed_checks"][0]["reason"] == "connection"


# ---------------------------------------------------------------------------
# Redirects and scope
# ---------------------------------------------------------------------------

def test_redirect_baseline_not_followed_by_mock_is_inconclusive():
    # P0 B2: the mock does not follow the redirect, so every probe
    # gets a 302 and fails — the scan is incomplete, not inconclusive.
    def redirect_get(session, url, timeout=None, allow_private=False):
        return FakeResponse(status_code=302, text="", url=url,
                            headers={"Location": "/other"})

    result = assess_url(URL_SINGLE, mode="both", get_fn=redirect_get)
    assert result["baseline_status"] == 302
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    assert result["probes_completed"] == 0


def test_out_of_scope_redirect_stops_testing():
    def redirect_out_get(session, url, timeout=None, allow_private=False):
        return FakeResponse(status_code=200, text="hello world",
                            url="https://other.example.com/page")

    result = assess_url(URL_SINGLE, mode="both", get_fn=redirect_out_get)
    assert result["verdict"] == "scan_incomplete"
    assert result["scope"]["verified"] is False
    assert "outside the authorized scope" in result["error"]
    assert result["probes_attempted"] == 0


def test_no_host_scope_cannot_be_verified():
    result = assess_url("https:///no-host", mode="both", get_fn=_clean_get)
    assert result["verdict"] == "scan_incomplete"
    assert "Scope could not be verified" in result["error"]


# ---------------------------------------------------------------------------
# Timing anomaly (measured only — no delay payload is ever sent)
# ---------------------------------------------------------------------------

def test_timing_anomaly_is_inconclusive_not_a_finding(monkeypatch):
    def slow_probe_get(session, url, timeout=None, allow_private=False):
        response = FakeResponse(status_code=200, text="hello world", url=url)
        if "%27" in url or "'" in url:
            response.elapsed = timedelta(seconds=5)
        else:
            response.elapsed = timedelta(milliseconds=42)
        return response

    result = assess_url(URL_SINGLE, mode="sqli", get_fn=slow_probe_get)
    assert result["findings"] == []
    assert result["timing"]["anomalies"]
    assert result["verdict"] == "inconclusive"
    assert any("slower than the baseline" in r for r in result["inconclusive_reasons"])
    # The slow probe URL contains no delay-inducing payload.
    assert "sleep" not in result["timing"]["anomalies"][0]["probe"].lower()


# ---------------------------------------------------------------------------
# Rate limiting and request limit
# ---------------------------------------------------------------------------

def test_rate_limiting_sleeps_between_requests(monkeypatch):
    sleeps = []
    monkeypatch.setattr(
        "isf.plugins.sqli_engine._sleep_func", lambda seconds: sleeps.append(seconds))
    result = assess_url(URL_SINGLE, mode="xss", get_fn=_clean_get, min_delay=0.3)
    assert result["verdict"] == "no_candidates"
    assert sleeps, "expected at least one rate-limit sleep"
    assert all(abs(s - 0.3) < 0.05 for s in sleeps)


def test_request_limit_stops_scan_and_marks_skipped():
    result = _run(URL_MULTI, mode="both", max_requests=3)
    assert result["verdict"] == "scan_incomplete"
    assert result["requests_made"] == 3
    assert any(s["reason"] == "request limit reached"
               for s in result["skipped_inputs"])
    assert any("Request limit" in limit for limit in result["coverage_notes"])


def test_max_params_option_is_clamped():
    result = _run(URL_MULTI, mode="xss", max_params=99)
    assert result["params"] == ["q", "id", "name"]  # clamped to 20, only 3 exist
    result = _run(URL_MULTI, mode="xss", max_params=0)
    assert result["params"] == ["q"]  # clamped to at least 1


# ---------------------------------------------------------------------------
# Report generation (JSON / HTML / TXT carry the full assessment)
# ---------------------------------------------------------------------------

def test_report_generation_from_assessment(monkeypatch, tmp_path):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _error_get)
    result = run_sqli_xss(make_ctx(target=URL_SINGLE))
    assert result is not None
    assert result.extra["assessment"]["verdict"] == "potential_candidate"
    assert result.extra["assessment"]["coverage"]["discovered"] == 1
    for fmt in ("json", "html", "txt"):
        path = save_report(result, fmt, report_dir=tmp_path)
        text = path.read_text(encoding="utf-8")
        assert "SQLi / XSS Checker" in text
        assert "potential_candidate" in text
        assert "Authorization" in text
        if fmt == "json":
            data = json.loads(text)
            assert data["extra"]["assessment"]["findings"][0]["confidence"] == 70
            assert "timestamp" in data
    html = render_html(result)
    assert "Extra details" in html
    assert "potential_candidate" in html
    txt = render_txt(result)
    assert "Extra details:" in txt
    assert "Coverage" in txt


def test_run_result_rows_include_coverage_notes(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_get)
    result = run_sqli_xss(make_ctx(target=URL_MULTI))
    labels = {row.get("label") for row in result.rows}
    assert {"Authorization", "Scope", "Coverage", "Discovered inputs",
            "Coverage notes", "Verdict"} <= labels
    assert "This scanner can never report" not in str(result.rows)
    assert "POTENTIAL CANDIDATE" in str(result.rows) or "No SQLi/XSS candidates" in str(result.rows)


def test_cli_mode_digits_map_to_sqli_and_xss(monkeypatch):
    # P0 B4: CLI "--mode 1/2" must mean sqli/xss, not both.
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _error_get)
    result = run_sqli_xss(make_ctx(target=URL_SINGLE, options={"mode": "1"}))
    assert result is not None
    assert result.extra["assessment"]["mode"] == "sqli"
    assert {p["test"] for p in result.extra["assessment"]["injection_points"]} == {"SQLi"}
    result = run_sqli_xss(make_ctx(target=URL_SINGLE, options={"mode": "2"}))
    assert result.extra["assessment"]["mode"] == "xss"
    assert {p["test"] for p in result.extra["assessment"]["injection_points"]} == {"XSS"}
    # Direct engine call with a digit works too.
    assert assess_url(URL_SINGLE, mode="1", get_fn=_error_get)["mode"] == "sqli"


def test_report_findings_visible_in_txt_and_html_tables(monkeypatch):
    # P0 B8: findings must appear in the human-readable TXT/HTML
    # tables (parameter, method, confidence), not only in the JSON blob.
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _error_get)
    result = run_sqli_xss(make_ctx(target=URL_SINGLE))
    assert result is not None
    txt = render_txt(result)
    table_part = txt.split("Extra details:")[0]
    assert "Finding: q / SQLi" in table_part
    assert "db_error" in table_part
    assert "confidence 70" in table_part
    html = render_html(result)
    assert "Finding: q / SQLi" in html
    assert "db_error" in html
    assert "confidence 70" in html


def test_render_mixed_rows_uses_union_of_keys():
    # P0 B8 (renderer): a mixed label/value + table row result
    # must not lose the table columns.
    mixed = ToolResult(
        "sqli-xss", "SQLi / XSS Checker", "https://example.com/?q=1",
        [{"label": "URL", "value": "https://example.com/?q=1"},
         {"parameter": "q", "test": "SQLi", "confidence": 70}],
        "1 candidate(s).")
    txt = render_txt(mixed)
    assert "parameter" in txt and "confidence" in txt
    assert "q" in txt and "70" in txt
    html = render_html(mixed)
    assert "parameter" in html and "confidence" in html


def test_run_max_params_option_is_respected(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_get)
    result = run_sqli_xss(make_ctx(
        target="https://example.com/?a=1&b=2&c=3&d=4&e=5",
        options={"max_params": 2, "mode": "xss"}))
    assert result is not None
    assert result.extra["assessment"]["params"] == ["a", "b"]
    assert result.extra["assessment"]["coverage"]["assessed"] == 2


# ---------------------------------------------------------------------------
# Local lab server (real transport: safe_fetch + POST, 127.0.0.1)
# ---------------------------------------------------------------------------

class _LabHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep test output clean
        pass

    def _search_body(self, values):
        for value in values:
            if BOOLEAN_TRUE_PROBE in value:
                return "results page 10 items"
            if BOOLEAN_FALSE_PROBE in value:
                return "no results found"
        for value in values:
            if "'" in value:
                return "You have an error in your SQL syntax"
            if XSS_TOKEN in value:
                return "reflected {} <script>alert(1)</script>".format(XSS_TOKEN)
        return "results page 10 items"

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/redir":
            self.send_response(302)
            self.send_header("Location", "/search?q=1")
            self.end_headers()
            return
        if parsed.path == "/forbidden":
            self._send(403, "Forbidden")
            return
        if parsed.path == "/form":
            self._send(200, (
                '<html><body>'
                '<form action="/search" method="get">'
                '<input name="q" value="x"></form>'
                '<form action="/login" method="post">'
                '<input name="user" value="bob">'
                '<input name="pass" value="secret"></form>'
                '<form action="https://other.example.com/x" method="post">'
                '<input name="z"></form>'
                '</body></html>'), "text/html")
            return
        if parsed.path == "/json":
            self._send(200, '{"id": "1", "name": "test"}', "application/json")
            return
        values = [v for vs in parse_qs(parsed.query).values() for v in vs]
        self._send(200, self._search_body(values))

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length).decode("utf-8", errors="ignore")
        values = []
        if "application/json" in (self.headers.get("Content-Type") or ""):
            try:
                data = json.loads(raw or "{}")
                values = [str(v) for v in data.values() if isinstance(v, (str, int))]
            except ValueError:
                values = []
        else:
            values = [v for vs in parse_qs(raw).values() for v in vs]
        self._send(200, self._search_body(values))

    def _send(self, status, body, content_type="text/html"):
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


@pytest.fixture(scope="module")
def lab_base():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _LabHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield "http://127.0.0.1:{}".format(server.server_address[1])
    server.shutdown()
    server.server_close()


def test_lab_vulnerable_search_finds_candidates(lab_base):
    result = assess_url("{}/search?q=1".format(lab_base), mode="both",
                        allow_private=True, min_delay=0.0)
    assert result["verdict"] == "potential_candidate"
    assert result["baseline_status"] == 200
    assert {(f["parameter"], f["test"]) for f in result["findings"]} >= {
        ("q", "SQLi"), ("q", "XSS")}
    assert result["coverage"]["coverage_complete"] is True


def test_lab_xss_reflection_on_real_server(lab_base):
    # The lab reflects the token payload, so xss mode reports a real
    # (not mocked) XSS candidate for the reflected parameter.
    result = assess_url("{}/search?q=zzz".format(lab_base), mode="xss",
                        allow_private=True, min_delay=0.0)
    assert result["verdict"] == "potential_candidate"
    assert result["findings"][0]["test"] == "XSS"


def test_lab_form_discovery_and_post_assessment(lab_base):
    # H-4: the POST form on this page is a login form. It is never
    # submitted -- not by default, and not even with the POST
    # opt-in -- and the skip is reported with its reason. The GET
    # search form is still assessed.
    for opt_in in (False, True):
        result = assess_url("{}/form".format(lab_base), mode="both",
                            allow_private=True, min_delay=0.0,
                            probe_post_forms=opt_in)
        assert result["forms_found"] == 3
        names = {i["name"] for i in result["discovered_inputs"]}
        assert {"q", "user", "pass"} <= names
        assert result["verdict"] == "potential_candidate"
        # Skipped forms mean coverage is not complete.
        assert result["coverage"]["coverage_complete"] is False
        assert any("out of scope" in s["reason"] for s in result["skipped_inputs"])
        assert [f for f in result["findings"]
                if f["input_source"] == "form-post"] == []
        assert any("login" in s["reason"] for s in result["skipped_inputs"])
        assert any(form["endpoint"].endswith("/login")
                   for form in result["skipped_forms"])


def test_lab_json_inputs_are_discovered_and_assessed(lab_base):
    # H-4: JSON inputs are probed with a POST, so they need the
    # same explicit opt-in as POST forms. Default: discovered,
    # reported skipped, nothing submitted, scan incomplete.
    result = assess_url("{}/json".format(lab_base), mode="sqli",
                        allow_private=True, min_delay=0.0)
    assert set(result["json_keys"]) == {"id", "name"}
    assert result["verdict"] == "scan_incomplete"
    assert result["findings"] == []
    assert any("opt-in" in s["reason"] for s in result["skipped_inputs"])
    result = assess_url("{}/json".format(lab_base), mode="sqli",
                        allow_private=True, min_delay=0.0,
                        probe_post_forms=True)
    assert set(result["json_keys"]) == {"id", "name"}
    assert result["verdict"] == "potential_candidate"
    assert any(f["input_source"] == "json" for f in result["findings"])


def test_lab_redirect_is_followed_in_scope(lab_base):
    result = assess_url("{}/redir".format(lab_base), mode="xss",
                        allow_private=True, min_delay=0.0)
    assert result["verdict"] == "potential_candidate"
    assert result["baseline_status"] == 200
    assert result["scope"]["final_url"].endswith("/search?q=1")
    assert result["scope"]["redirect_chain"]


def test_lab_forbidden_baseline_is_inconclusive(lab_base):
    # P0 B2: baseline 403 + all probes 403 => scan_incomplete with
    # 0% verified coverage, never "inconclusive" at 100%.
    result = assess_url("{}/forbidden?q=1".format(lab_base), mode="both",
                        allow_private=True, min_delay=0.0)
    assert result["baseline_status"] == 403
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    assert result["coverage"]["coverage_percent"] == 0.0
    assert result["coverage"]["coverage_complete"] is False
    assert result["probes_completed"] == 0


def test_lab_boolean_differential_on_real_server(lab_base):
    result = assess_url("{}/search?q=1".format(lab_base), mode="sqli",
                        allow_private=True, min_delay=0.0)
    # The lab returns a DB error on the quote probe, so the boolean
    # pair is not needed; the finding must be the db_error one.
    assert result["findings"][0]["method"] == "db_error"


def test_dns_failure_is_not_reported_as_ssrf_block():
    """Regression: validation-stage DNS failure must read as dns."""
    from isf.core.utils import DNSResolutionError, RedirectBlockedError

    reason, detail = classify_fetch_error(
        DNSResolutionError("Could not resolve host 'www.example.com' "
                           "(gaierror: Name or service not known)."))
    assert reason == "dns"
    assert "Blocked by SSRF" not in detail
    reason, _ = classify_fetch_error(
        RedirectBlockedError("Redirect blocked: private target"))
    assert reason == "redirect_blocked"
    reason, _ = classify_fetch_error(
        requests.exceptions.SSLError("certificate verify failed"))
    assert reason == "tls"


def test_baseline_dns_failure_zero_probes_never_clean():
    from isf.core.utils import DNSResolutionError

    calls = {"n": 0}

    def dns_fail_get(session, url, timeout=None, allow_private=False):
        calls["n"] += 1
        raise DNSResolutionError("Could not resolve host 'www.example.com'.")

    result = assess_url(URL_SINGLE, mode="both", get_fn=dns_fail_get)
    assert calls["n"] == 1  # baseline only, zero probes
    assert result["verdict"] == "scan_incomplete"
    assert result["coverage"]["assessed"] == 0
    assert result["coverage"]["coverage_percent"] == 0
    assert result["failed_checks"][0]["reason"] == "dns"
    assert "Blocked by SSRF" not in result["error"]
