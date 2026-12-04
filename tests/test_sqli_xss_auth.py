"""Tests for the SQLi / XSS Checker authorization flow and scan
coverage reporting (isf/plugins/ethical_tools.py).

No live network calls: safe_fetch is mocked in every test. Covers
the y/n authorization gate (no contradictory warning after a yes,
no probe at all after a denial), exact parameter / injection-point
coverage, and the verdicts no_candidates / potential_candidate /
scan_incomplete.
"""

import io

import pytest
import requests
from rich.console import Console

from isf.plugins import ToolContext
from isf.plugins.ethical_tools import (
    XSS_PAYLOAD,
    probe_sqli_xss,
    run_sqli_xss,
)
from tests.conftest import FakeResponse, make_ctx

URL_MULTI = "https://example.com/search?q=1&id=2&search=3"
URL_SINGLE = "https://example.com/search?q=1"
URL_NO_PARAMS = "https://example.com/page"


def _interactive_ctx(monkeypatch, answers, target=None, options=None):
    """A menu-mode ToolContext whose input() returns ``answers``."""
    iterator = iter(answers)

    def fake_input(prompt=""):
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError

    monkeypatch.setattr("builtins.input", fake_input)
    console = Console(file=io.StringIO(), force_terminal=False, width=100)
    return ToolContext(console=console, config={"timeout": 5, "threads": 4},
                       interactive=True, target=target,
                       options=dict(options or {}))


def _clean_fetch(session, url, timeout=None, allow_private=False):
    """A fake site that never reflects errors or the XSS token."""
    return FakeResponse(status_code=200, text="hello world", url=url)


def _reflecting_fetch(session, url, timeout=None, allow_private=False):
    """A fake site that reflects SQL errors and the XSS token."""
    if "%27" in url or "'" in url:
        return FakeResponse(
            status_code=200, text="You have an error in your SQL syntax", url=url)
    if "isfxss7d3" in url:
        return FakeResponse(
            status_code=200, text="reflected isfxss7d3 <script>alert(1)</script>", url=url)
    return FakeResponse(status_code=200, text="hello world", url=url)


def _row(result, label):
    """Return the value of the first label/value row with ``label``."""
    for row in result.rows:
        if row.get("label") == label:
            return row["value"]
    return None


# ---------------------------------------------------------------------------
# (a) Interactive y: runs, no contradictory warning
# ---------------------------------------------------------------------------

def test_interactive_y_runs_without_contradictory_warning(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_fetch)
    ctx = _interactive_ctx(monkeypatch, ["y", "3"], target=URL_SINGLE)
    result = run_sqli_xss(ctx)
    assert result is not None
    out = ctx.console.file.getvalue()
    assert "Only test targets you own" not in out
    assert "Authorization confirmed for" in out
    assert "https://example.com/search?q=1" in out
    assert _row(result, "Verdict") == "No candidates detected"


# ---------------------------------------------------------------------------
# (b) Interactive n / empty: returns None, safe_fetch never called
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("answer", ["n", ""])
def test_interactive_denied_returns_none_without_any_fetch(monkeypatch, answer):
    def must_not_be_called(*args, **kwargs):
        raise AssertionError("safe_fetch must not be called without authorization")

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", must_not_be_called)
    ctx = _interactive_ctx(monkeypatch, [answer], target=URL_SINGLE)
    assert run_sqli_xss(ctx) is None
    out = ctx.console.file.getvalue()
    assert "Aborted" in out
    assert "Authorization confirmed" not in out


def test_require_authorization_helper_y_and_n(monkeypatch):
    ctx = _interactive_ctx(monkeypatch, ["y"])
    assert ctx.require_authorization("example.com") is True
    assert "Authorization confirmed for example.com" in ctx.console.file.getvalue()
    ctx = _interactive_ctx(monkeypatch, ["n"])
    assert ctx.require_authorization("example.com") is False
    assert "Aborted" in ctx.console.file.getvalue()


# ---------------------------------------------------------------------------
# (c) Multiple parameters: all tested, injection points list each
# ---------------------------------------------------------------------------

def test_probe_multiple_params_all_tested(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _reflecting_fetch)
    result = probe_sqli_xss(URL_MULTI, mode="both", timeout=5)
    assert result["params"] == ["q", "id", "search"]
    assert result["params_from_url"] == ["q", "id", "search"]
    assert result["param_source"] == "url"
    assert result["params_skipped"] == []
    points = {(p["parameter"], p["test"]) for p in result["injection_points"]}
    for param in ("q", "id", "search"):
        assert (param, "SQLi") in points
        assert (param, "XSS") in points
    assert result["verdict"] == "potential_candidate"
    assert result["complete"] is True


def test_probe_more_than_four_params_skips_the_rest(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_fetch)
    result = probe_sqli_xss(
        "https://example.com/?a=1&b=2&c=3&d=4&e=5&f=6", mode="both", timeout=5)
    assert result["params"] == ["a", "b", "c", "d"]
    assert result["params_skipped"] == ["e", "f"]
    assert result["verdict"] == "no_candidates"


# ---------------------------------------------------------------------------
# (d) Single parameter: no_candidates verdict, coverage note present
# ---------------------------------------------------------------------------

def test_single_param_clean_scan_reports_coverage_note(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_fetch)
    result = run_sqli_xss(make_ctx(target=URL_SINGLE))
    assert result is not None
    assert _row(result, "Verdict") == "No candidates detected"
    note = _row(result, "Coverage note")
    assert note is not None
    assert "Only 1 parameter" in note
    assert "q" in note
    assert result.summary.startswith("SQLi/XSS check: 0 candidate(s) on 1 parameter(s).")
    assert _row(result, "Parameters tested") == "q"
    # v7.9.0 upgrade: 5 probes per parameter (2 SQLi error + 2 boolean
    # differential + 1 XSS), not 3.
    assert _row(result, "Probes") == "5 attempted, 5 completed, 0 failed"


# ---------------------------------------------------------------------------
# (e) No parameters in URL: default "q" is invented and labelled
# ---------------------------------------------------------------------------

def test_no_param_url_uses_default_q(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_fetch)
    result = probe_sqli_xss(URL_NO_PARAMS, mode="xss", timeout=5)
    assert result["params"] == ["q"]
    assert result["param_source"] == "default"
    assert result["params_from_url"] == []
    assert result["verdict"] == "no_candidates"

    run_result = run_sqli_xss(make_ctx(target=URL_NO_PARAMS,
                                        options={"mode": "xss"}))
    assert run_result is not None
    source = _row(run_result, "Parameter source")
    assert source is not None
    assert "no query parameters" in source
    assert '"q"' in source
    assert _row(run_result, "Coverage note") is not None


# ---------------------------------------------------------------------------
# (f) Clean site: no findings, no_candidates verdict
# ---------------------------------------------------------------------------

def test_clean_site_verdict_no_candidates(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _clean_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    assert result["findings"] == []
    assert result["verdict"] == "no_candidates"
    assert result["complete"] is True
    assert result["probes_failed"] == 0
    assert result["baseline_status"] == 200
    assert result["error"] == ""


# ---------------------------------------------------------------------------
# (g) Reflecting site: potential candidate, never "confirmed"
# ---------------------------------------------------------------------------

def test_reflecting_site_verdict_potential_candidate(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _reflecting_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    assert result["verdict"] == "potential_candidate"
    assert result["complete"] is True
    kinds = {(f["parameter"], f["test"]) for f in result["findings"]}
    assert ("q", "SQLi") in kinds
    assert ("q", "XSS") in kinds
    for finding in result["findings"]:
        assert finding["result"] == "POTENTIAL CANDIDATE"
        assert "CONFIRMED" not in finding["result"]
        assert "confirmed" not in finding["result"].lower()

    run_result = run_sqli_xss(make_ctx(target=URL_SINGLE))
    assert _row(run_result, "Verdict") == (
        "Potential candidate(s) — manual verification required")
    assert run_result.summary.startswith("SQLi/XSS check: 2 candidate(s) on 1 parameter(s).")
    assert "manual verification required" in run_result.summary.lower()
    assert "CONFIRMED" not in str(run_result.rows)


# ---------------------------------------------------------------------------
# (h) Probe fetch fails after a good baseline: scan_incomplete
# ---------------------------------------------------------------------------

def test_probe_fetch_failure_is_scan_incomplete(monkeypatch):
    def flaky_fetch(session, url, timeout=None, allow_private=False):
        # Baseline (no probe payload in the URL) succeeds; every probe fails.
        if "%27" in url or "'" in url or "isfxss7d3" in url:
            return None
        return FakeResponse(status_code=200, text="hello world", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", flaky_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    assert result["error"] == ""
    assert result["baseline_status"] == 200
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    # v7.9.0 upgrade: 4 probes were attempted, not 5 — the boolean
    # false probe is only sent when the boolean true probe succeeds,
    # and here every probe failed, so the false probe was skipped.
    assert result["probes_attempted"] == 4
    assert result["probes_completed"] == 0
    assert result["probes_failed"] == 4
    assert len(result["failed_probes"]) == 4

    run_result = run_sqli_xss(make_ctx(target=URL_SINGLE))
    assert _row(run_result, "Verdict") == (
        "Scan incomplete — 4 probe(s) failed, results partial")
    assert _row(run_result, "Failed probes") is not None


def test_probe_fetch_raising_is_scan_incomplete(monkeypatch):
    def raising_fetch(session, url, timeout=None, allow_private=False):
        if "%27" in url or "'" in url or "isfxss7d3" in url:
            raise requests.ConnectionError("connection reset")
        return FakeResponse(status_code=200, text="hello world", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", raising_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    assert result["verdict"] == "scan_incomplete"
    # v7.9.0 upgrade: 4 failed (boolean false skipped, see above).
    assert result["probes_failed"] == 4


def test_incomplete_scan_still_reports_candidates_found(monkeypatch):
    def partial_fetch(session, url, timeout=None, allow_private=False):
        if "%27" in url or "'" in url:
            return FakeResponse(
                status_code=200, text="You have an error in your SQL syntax", url=url)
        if "isfxss7d3" in url:
            return None  # the XSS probe fails after the SQLi candidate
        return FakeResponse(status_code=200, text="hello world", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", partial_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    assert result["findings"] != []
    assert result["verdict"] == "scan_incomplete"
    assert result["probes_failed"] == 1


# ---------------------------------------------------------------------------
# (i) Baseline unreachable: error set, scan_incomplete
# ---------------------------------------------------------------------------

def test_baseline_unreachable_is_scan_incomplete(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.safe_fetch",
        lambda *a, **k: None)
    result = probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    assert result["error"] != ""
    assert result["baseline_status"] is None
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    assert result["probes_attempted"] == 0
    assert result["injection_points"] == []

    run_result = run_sqli_xss(make_ctx(target=URL_SINGLE))
    assert run_result is not None
    assert "Check failed" in run_result.summary
    assert _row(run_result, "Verdict") is not None
    assert "Scan incomplete" in _row(run_result, "Verdict")


# ---------------------------------------------------------------------------
# (j) Mode sqli-only / xss-only: injection points contain only that test
# ---------------------------------------------------------------------------

def test_mode_sqli_only_probes_no_xss(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _reflecting_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="sqli", timeout=5)
    assert result["mode"] == "sqli"
    assert {p["test"] for p in result["injection_points"]} == {"SQLi"}
    assert {(f["parameter"], f["test"]) for f in result["findings"]} == {("q", "SQLi")}
    assert result["probes_attempted"] == 1  # first SQLi probe already finds an error


def test_mode_xss_only_probes_no_sqli(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _reflecting_fetch)
    result = probe_sqli_xss(URL_SINGLE, mode="xss", timeout=5)
    assert result["mode"] == "xss"
    assert {p["test"] for p in result["injection_points"]} == {"XSS"}
    assert {(f["parameter"], f["test"]) for f in result["findings"]} == {("q", "XSS")}
    assert result["probes_attempted"] == 1


def test_run_mode_option_is_respected(monkeypatch):
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _reflecting_fetch)
    result = run_sqli_xss(make_ctx(target=URL_SINGLE, options={"mode": "xss"}))
    assert _row(result, "Mode") == "xss"
    assert _row(result, "Injection points tested") == "q — XSS: 1 probe(s)"


def test_xss_payload_unchanged_and_non_destructive(monkeypatch):
    """Only the allowed probes are sent: the two SQLi error probes, the
    boolean true/false pair and the single XSS token payload — nothing
    else, no data extraction, no delay-inducing payload.

    v7.9.0 upgrade: 5 probe URLs per parameter (was 3 before the
    boolean differential pair was added)."""
    seen = []

    def recording_fetch(session, url, timeout=None, allow_private=False):
        seen.append(url)
        return FakeResponse(status_code=200, text="hello world", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", recording_fetch)
    probe_sqli_xss(URL_SINGLE, mode="both", timeout=5)
    probe_urls = [u for u in seen if u != URL_SINGLE]
    assert len(probe_urls) == 5
    assert any("1%27+OR+%271%27%3D%271" in u or "1' OR '1'='1" in u for u in probe_urls)
    assert any(XSS_PAYLOAD.split("<")[0] in u for u in probe_urls)
    assert any("AND+%271%27%3D%271" in u for u in probe_urls)  # boolean true
    assert any("AND+%271%27%3D%272" in u for u in probe_urls)  # boolean false
    joined = " ".join(probe_urls).lower()
    for forbidden in ("sleep(", "benchmark(", "union", "drop table",
                      "delete from", "insert into", "load_file"):
        assert forbidden not in joined
