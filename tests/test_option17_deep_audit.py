"""Deep-audit regression tests for ISF Option 17 classification.

All HTTP is mocked. These tests pin the confirmed counter-mismatch
bug (20 paths redirecting 301 to the www homepage were each labelled
"Inconclusive" while the summary reported 0 inconclusive) and the
full primary-classification / summary-counter contract.
"""

import json
import threading
import time

import pytest
import requests

from isf.core.admin_discovery import (
    PRIMARY_CLASSIFICATIONS,
    dedupe_admin_results,
    finalize_admin_result,
    is_same_site_url,
    normalize_hostname,
    summarize_admin_results,
    validate_admin_summary,
)
from isf.core.report import (
    render_evidence,
    render_html,
    render_json,
    render_pdf,
    render_sarif,
    render_txt,
)
from isf.plugins import web
from tests.conftest import FakeResponse, make_ctx

LOGIN_BODY = (
    '<html><title>Admin Login</title><form>'
    '<input type="text" name="user">'
    '<input type="password" name="password"></form></html>'
)


def _fetch_factory(routes=None, baseline_status=404,
                   baseline_text="page not found", default=None):
    """Mock safe_fetch: baselines + routed URLs, 404 elsewhere."""
    routes = routes or {}
    calls = []

    def fetch(session, url, **kwargs):
        calls.append(url)
        if "zx9q-" in url:
            return FakeResponse(
                status_code=baseline_status, text=baseline_text, url=url
            )
        if url in routes:
            value = routes[url]
            if isinstance(value, BaseException):
                raise value
            return value
        if default is not None:
            if isinstance(default, BaseException):
                raise default
            return FakeResponse(
                status_code=default[0], headers=default[1],
                text=default[2], url=url,
            )
        return FakeResponse(status_code=404, text="page not found", url=url)

    fetch.calls = calls
    return fetch


def _run(monkeypatch, fetch, target="https://example.com", **options):
    monkeypatch.setattr(web, "safe_fetch", fetch)
    merged = {
        "option17_mode": "admin",
        "admin_delay": 0,
        "passive_discovery": False,
    }
    merged.update(options)
    result = web.run_admin_finder(make_ctx(target=target, options=merged))
    assert result is not None
    return result


def _finding(result, path):
    return [
        item for item in result.extra["findings"] if item["path"] == path
    ][0]


def _assert_consistent(result):
    summary = result.extra["summary"]
    assert summary["consistent"] is True
    assert summary["consistency"]["errors"] == []
    assert sum(summary["primary_counts"].values()) == summary["checked"]
    assert sum(summary["legacy_counts"].values()) == summary["checked"]
    assert (
        sum(summary["professional_counts"].values())
        == summary["checked"]
    )
    assert summary["checked"] + summary["skipped"] == summary["planned"]
    assert len(result.extra["findings"]) == summary["checked"]
    for item in result.extra["findings"]:
        assert item["primary_classification"] in PRIMARY_CLASSIFICATIONS
    return summary


# --- 1. Confirmed bug: 20 x 301 to the www homepage --------------------


def test_gadgetgarden_twenty_canonical_redirects_agree(monkeypatch):
    fetch = _fetch_factory(
        default=(
            301,
            {"Location": "https://www.gadgetgarden.com.bd/"},
            "",
        ),
        baseline_status=301,
        baseline_text="",
    )
    # Baselines redirect the same way on the real site.
    base_fetch = fetch

    def fetch_all(session, url, **kwargs):
        if "zx9q-" in url:
            fetch.calls.append(url)
            return FakeResponse(
                status_code=301,
                headers={"Location": "https://www.gadgetgarden.com.bd/"},
                text="", url=url,
            )
        return base_fetch(session, url, **kwargs)

    fetch_all.calls = fetch.calls
    result = _run(
        monkeypatch, fetch_all, target="https://gadgetgarden.com.bd"
    )
    summary = _assert_consistent(result)
    assert result.extra["checked"] == 20
    assert result.extra["redirects"] == 20
    assert result.extra["same_host_redirects"] == 20
    assert result.extra["external_redirects"] == 0
    assert result.extra["canonical_redirects"] == 20
    assert result.extra["inconclusive"] == 0
    assert summary["primary_counts"]["SAME_HOST_REDIRECT"] == 20
    assert summary["primary_counts"]["INCONCLUSIVE"] == 0
    assert result.extra["professional_counts"] == {
        "Same-Host Redirect": 20
    }
    assert "20 same-host redirect(s)" in result.summary
    assert "0 external redirect(s)" in result.summary
    assert "0 inconclusive" in result.summary
    for item in result.extra["findings"]:
        assert item["classification"] == "REDIRECT"
        assert item["primary_classification"] == "SAME_HOST_REDIRECT"
        assert item["professional_classification"] == "Same-Host Redirect"
        assert item["canonical_redirect"] is True
        assert item["redirect_external"] is False
        assert item["redirect_status"] == 301
        assert item["redirect_destination"] == (
            "https://www.gadgetgarden.com.bd/"
        )
    # The canonical homepage was never fetched as an admin path.
    assert not any(
        "www.gadgetgarden.com.bd" in url for url in fetch.calls
    )


def test_twenty_external_redirects(monkeypatch):
    fetch = _fetch_factory(
        default=(301, {"Location": "https://external.example.net/"}, "")
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["EXTERNAL_REDIRECT"] == 20
    assert result.extra["external_redirects"] == 20
    assert result.extra["same_host_redirects"] == 0
    assert result.extra["inconclusive"] == 0
    assert result.extra["found"] == 0
    assert result.extra["professional_counts"] == {
        "External Redirect": 20
    }
    assert "20 external redirect(s)" in result.summary
    assert not any(
        "external.example.net" in url for url in fetch.calls
    )


# --- 2/3. Same-host, canonical both ways, mixed destinations ----------


@pytest.mark.parametrize(
    "target,location",
    [
        ("https://example.com", "https://www.example.com/"),
        ("https://www.example.com", "https://example.com/"),
        ("http://example.com", "https://www.example.com/"),
        ("https://example.com", "http://example.com/"),
    ],
)
def test_canonical_redirect_both_directions(monkeypatch, target, location):
    fetch = _fetch_factory(default=(301, {"Location": location}, ""))
    result = _run(monkeypatch, fetch, target=target)
    _assert_consistent(result)
    assert result.extra["same_host_redirects"] == 20
    assert result.extra["external_redirects"] == 0
    assert result.extra["inconclusive"] == 0


def test_same_host_internal_redirect_observation(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/home": FakeResponse(
                status_code=404, text="page not found",
                url="https://example.com/home",
            )
        },
        default=(302, {"Location": "/home"}, ""),
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    # Followed same-host, final answer 404: primary is NOT_FOUND,
    # the same-host redirect stays a secondary observation.
    assert summary["primary_counts"]["NOT_FOUND"] == 20
    assert summary["same_host_redirect_observations"] == 20
    assert summary["primary_counts"]["SAME_HOST_REDIRECT"] == 0


def test_mixed_redirect_destinations(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=302,
                headers={"Location": "https://evil.example.net/admin"},
                text="", url="https://example.com/admin",
            ),
            "https://example.com/manager": FakeResponse(
                status_code=301, headers={"Location": "/"},
                text="", url="https://example.com/manager",
            ),
            "https://example.com/backend": FakeResponse(
                status_code=403, text="Forbidden",
                url="https://example.com/backend",
            ),
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["EXTERNAL_REDIRECT"] == 1
    assert summary["primary_counts"]["SAME_HOST_REDIRECT"] == 1
    assert summary["primary_counts"]["ACCESS_RESTRICTED"] == 1
    assert summary["primary_counts"]["NOT_FOUND"] == 17
    assert _finding(result, "/admin")["primary_classification"] == (
        "EXTERNAL_REDIRECT"
    )
    assert _finding(result, "/manager")["primary_classification"] == (
        "SAME_HOST_REDIRECT"
    )
    assert not any("evil.example.net" in url for url in fetch.calls)


# --- 4/5. Redirect status codes ----------------------------------------


@pytest.mark.parametrize("status", [301, 302, 307, 308])
def test_redirect_status_codes(monkeypatch, status):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=status,
                headers={"Location": "https://www.example.com/"},
                text="", url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    _assert_consistent(result)
    finding = _finding(result, "/admin")
    assert finding["primary_classification"] == "SAME_HOST_REDIRECT"
    assert finding["redirect_status"] == status
    assert finding["status_code"] == status


# --- 6/7/8. Login, restricted, inconclusive ----------------------------


def test_confirmed_login_primary(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=200, text=LOGIN_BODY,
                url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    finding = _finding(result, "/admin")
    assert finding["classification"] == "CONFIRMED CANDIDATE"
    assert finding["primary_classification"] == "CONFIRMED_LOGIN"
    assert summary["primary_counts"]["CONFIRMED_LOGIN"] == 1
    assert result.extra["found"] == 1


@pytest.mark.parametrize("status", [401, 403])
def test_access_restricted_primary(monkeypatch, status):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=status,
                headers={"WWW-Authenticate": 'Basic realm="admin"'}
                if status == 401 else {},
                text="restricted", url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["ACCESS_RESTRICTED"] == 1
    assert _finding(result, "/admin")["primary_classification"] == (
        "ACCESS_RESTRICTED"
    )


def test_inconclusive_js_shell(monkeypatch):
    shell = (
        '<html><head><title>App</title></head><body>'
        '<div id="root"></div><script src="/app.js"></script>'
        "</body></html>"
    )
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=200, text=shell,
                url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["INCONCLUSIVE"] == 1
    assert result.extra["inconclusive"] == 1
    assert _finding(result, "/admin")[
        "professional_classification"
    ] == "Inconclusive"


def test_inconclusive_missing_location(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=301, headers={}, text="",
                url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["INCONCLUSIVE"] == 1
    finding = _finding(result, "/admin")
    assert finding["error"]["code"] == "REDIRECT_WITHOUT_LOCATION"
    assert finding["redirect_destination_kind"] == "missing"


# --- 9/10/11/12/13. Catch-all, soft-404, 404, 429, 500 ----------------


def test_catch_all_primary(monkeypatch):
    shell = (
        "<html><title>Welcome</title><body>Welcome to our site. "
        "Please enable JavaScript to continue browsing our pages."
        "</body></html>"
    )
    fetch = _fetch_factory(default=(200, {}, shell))
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert result.extra["catch_all_detected"] is True
    assert summary["primary_counts"]["CATCH_ALL"] == 20
    assert result.extra["professional_counts"] == {"Catch-All": 20}
    assert result.extra["found"] == 0


def test_soft_404_primary(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=200, text="page not found",
                url="https://example.com/admin",
            )
        },
        baseline_status=200,
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["SOFT_404"] == 1
    finding = _finding(result, "/admin")
    assert finding["classification"] == "SOFT-404"
    assert finding["professional_classification"] == "Soft-404"


def test_not_found_primary(monkeypatch):
    result = _run(monkeypatch, _fetch_factory())
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["NOT_FOUND"] == 20
    assert result.extra["not_found"] == 20
    assert result.extra["inconclusive"] == 0


def test_rate_limited_primary_and_stop(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=429, headers={"Retry-After": "30"},
                text="slow down", url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch, admin_threads=1)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["RATE_LIMITED"] == 1
    assert summary["checked"] == 1
    assert summary["skipped"] == 19
    assert _finding(result, "/admin")[
        "professional_classification"
    ] == "Rate Limited"
    assert result.extra["inconclusive"] == 0


def test_server_error_primary(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=500, text="error",
                url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["SERVER_ERROR"] == 1
    assert _finding(result, "/admin")[
        "professional_classification"
    ] == "Server Error"
    assert result.extra["inconclusive"] == 0


# --- 14/15. Connection failure and timeout -----------------------------


def test_connection_failure_primary(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": requests.exceptions.ConnectionError(
                "connection refused"
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["CONNECTION_ERROR"] == 1
    assert summary["failed"] == 1
    assert result.extra["connection_errors"] == 1
    assert result.extra["inconclusive"] == 0
    assert _finding(result, "/admin")[
        "professional_classification"
    ] == "Connection Error"


def test_timeout_primary(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": requests.exceptions.ReadTimeout(
                "read timed out"
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["TIMEOUT"] == 1
    assert result.extra["timeouts"] == 1
    assert result.extra["inconclusive"] == 0
    assert _finding(result, "/admin")[
        "professional_classification"
    ] == "Timeout"


# --- 16. Malformed redirect destinations -------------------------------


@pytest.mark.parametrize(
    "location",
    [
        "javascript:alert(1)",
        "ftp://example.com/admin",
        "data:text/html;base64,SGVsbG8=",
        "http://[invalid",
        "https://example.com:99999/admin",
        "https://exa mple.com/admin",
        "https://user:pass@example.com/admin",
        "\\\\evil.example.net/admin",
    ],
)
def test_malformed_redirect_destination(monkeypatch, location):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=302, headers={"Location": location},
                text="", url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    finding = _finding(result, "/admin")
    assert finding["primary_classification"] == "INCONCLUSIVE"
    assert finding["redirect_destination_kind"] == "malformed"
    assert finding["error"]["code"] == "MALFORMED_REDIRECT_LOCATION"
    assert summary["primary_counts"]["INCONCLUSIVE"] == 1
    assert result.extra["found"] == 0


def test_redirect_loop_and_too_many(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=301, headers={"Location": "/admin/"},
                text="", url="https://example.com/admin",
            ),
            "https://example.com/admin/": FakeResponse(
                status_code=301, headers={"Location": "/admin"},
                text="", url="https://example.com/admin/",
            ),
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["INCONCLUSIVE"] == 2
    assert _finding(result, "/admin")["error"]["code"] == "REDIRECT_LOOP"
    assert summary["same_host_redirect_observations"] == 2


# --- 17/19. Duplicates, unknown states, counter consistency ------------


def test_duplicate_results_counted_once():
    results = [
        {"path": "/admin", "classification": "NOT FOUND",
         "status_code": 404},
        {"path": "/admin", "classification": "CONFIRMED CANDIDATE",
         "status_code": 200},
        {"path": "/login", "classification": "NOT FOUND",
         "status_code": 404},
    ]
    unique, duplicates = dedupe_admin_results(results)
    assert len(unique) == 2
    assert duplicates == ["/admin"]
    summary = summarize_admin_results(results, planned=3)
    assert summary["checked"] == 2
    assert summary["skipped"] == 1
    assert summary["duplicate_count"] == 1
    assert summary["primary_counts"]["NOT_FOUND"] == 2
    assert summary["primary_counts"]["CONFIRMED_LOGIN"] == 0
    assert summary["consistent"] is True


def test_unknown_classification_is_safe():
    summary = summarize_admin_results(
        [
            {"path": "/admin", "classification": "SOMETHING NEW",
             "status_code": 200},
            {"path": "/login", "classification": "",
             "status_code": None},
        ],
        planned=2,
    )
    assert summary["primary_counts"]["INCONCLUSIVE"] == 2
    assert summary["checked"] == 2
    assert summary["consistent"] is True
    assert summary["warnings"]


def test_summary_validation_detects_tampering():
    summary = summarize_admin_results(
        [{"path": "/admin", "classification": "NOT FOUND",
          "status_code": 404}],
        planned=1,
    )
    assert validate_admin_summary(summary)["consistent"] is True
    summary["primary_counts"]["NOT_FOUND"] = 5
    check = validate_admin_summary(summary)
    assert check["consistent"] is False
    assert check["errors"]


def test_primary_counts_zero_filled():
    summary = summarize_admin_results([], planned=0)
    assert set(summary["primary_counts"]) == set(PRIMARY_CLASSIFICATIONS)
    assert all(value == 0 for value in summary["primary_counts"].values())
    assert summary["consistent"] is True


def test_host_normalization_rules():
    assert normalize_hostname("WWW.Example.COM.") == "example.com"
    assert normalize_hostname("www.www.example.com") == (
        "www.example.com"
    )
    assert is_same_site_url(
        "https://www.example.com/admin", "https://example.com"
    )
    assert is_same_site_url(
        "http://example.com/admin", "https://example.com"
    )
    assert not is_same_site_url(
        "https://api.example.com/admin", "https://example.com"
    )
    assert not is_same_site_url(
        "https://example.com:8443/admin", "https://example.com"
    )
    assert is_same_site_url(
        "https://example.com:443/admin", "https://example.com"
    )


def test_finalize_keeps_labels_in_sync():
    item = finalize_admin_result(
        {
            "path": "/admin", "classification": "CATCH-ALL",
            "status_code": 200, "final_url": "https://example.com/admin",
            "chain": [],
        }
    )
    assert item["primary_classification"] == "CATCH_ALL"
    assert item["professional_classification"] == "Catch-All"


# --- 18. Concurrent processing ------------------------------------------


def test_concurrent_processing_no_lost_results(monkeypatch):
    lock = threading.Lock()
    state = {"active": 0, "max_active": 0}

    def fetch(session, url, **kwargs):
        with lock:
            state["active"] += 1
            state["max_active"] = max(
                state["max_active"], state["active"]
            )
        try:
            time.sleep(0.01)
            if "zx9q-" in url:
                return FakeResponse(
                    status_code=404, text="page not found", url=url
                )
            if url.endswith("/admin"):
                return FakeResponse(
                    status_code=200, text=LOGIN_BODY, url=url
                )
            return FakeResponse(
                status_code=404, text="page not found", url=url
            )
        finally:
            with lock:
                state["active"] -= 1

    result = _run(monkeypatch, fetch, admin_threads=4)
    summary = _assert_consistent(result)
    assert summary["checked"] == 20
    paths = [item["path"] for item in result.extra["findings"]]
    assert len(paths) == len(set(paths)) == 20
    assert summary["primary_counts"]["CONFIRMED_LOGIN"] == 1
    assert summary["primary_counts"]["NOT_FOUND"] == 19
    assert state["max_active"] > 1


# --- 20. All report formats ---------------------------------------------


def test_all_report_formats_consistent(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=200, text=LOGIN_BODY,
                url="https://example.com/admin",
            ),
            "https://example.com/manager": FakeResponse(
                status_code=301,
                headers={"Location": "https://external.example.net/"},
                text="", url="https://example.com/manager",
            ),
            "https://example.com/backend": FakeResponse(
                status_code=403, text="Forbidden",
                url="https://example.com/backend",
            ),
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert summary["target"] == "https://example.com"
    assert summary["authorization_confirmed"] is True
    assert summary["scan_mode"] == "admin"
    assert summary["timestamp"]

    parsed = json.loads(render_json(result))
    json_summary = parsed["extra"]["summary"]
    assert json_summary["primary_counts"] == summary["primary_counts"]
    assert json_summary["consistent"] is True
    assert parsed["extra"]["findings"][0]["primary_classification"]

    for rendered in (render_txt(result), render_html(result)):
        assert "EXTERNAL_REDIRECT" in rendered
        assert "CONFIRMED_LOGIN" in rendered
        assert "1 external redirect(s)" in rendered
        assert "Classification summary" in rendered

    pdf = render_pdf(result)
    assert pdf.startswith(b"%PDF")
    assert len(pdf) > 1000

    sarif = json.loads(render_sarif(result))
    run = sarif["runs"][0]
    assert run["properties"]["classification_summary"][
        "primary_counts"
    ] == summary["primary_counts"]
    sarif_primaries = {
        item["properties"]["primary_classification"]
        for item in run["results"]
    }
    assert "CONFIRMED_LOGIN" in sarif_primaries
    assert "ACCESS_RESTRICTED" in sarif_primaries

    evidence = json.loads(render_evidence(result))
    assert evidence["finding_count"] == len(result.findings)
    assert evidence["evidence"]
    assert evidence["target"] == "https://example.com"


def test_waf_blocked_reclassification_stays_in_sync(monkeypatch):
    fetch = _fetch_factory(
        default=(403, {}, "Forbidden"), baseline_status=403,
        baseline_text="Forbidden",
    )
    result = _run(monkeypatch, fetch, admin_threads=2)
    summary = _assert_consistent(result)
    assert result.extra["waf_blocked"] is True
    assert summary["checked"] == 2
    assert summary["skipped"] == 18
    assert summary["primary_counts"]["INCONCLUSIVE"] == 2
    assert summary["primary_counts"]["ACCESS_RESTRICTED"] == 0
    assert result.extra["professional_counts"] == {"Inconclusive": 2}
    assert all(
        item["confidence"] == 25 for item in result.extra["findings"]
    )


def test_budget_skipped_distinguished_from_checked(monkeypatch):
    result = _run(
        monkeypatch, _fetch_factory(), admin_max_total_requests=10
    )
    summary = _assert_consistent(result)
    assert summary["planned"] == 20
    assert summary["checked"] == 6
    assert summary["skipped"] == 14
    assert summary["budget_skipped"] == 14
    assert len(result.extra["admin_discovery"]["planned_paths"]) == 20


def test_503_retry_after_stops_remaining(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=503, headers={"Retry-After": "60"},
                text="unavailable", url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch, admin_threads=1)
    summary = _assert_consistent(result)
    assert summary["primary_counts"]["SERVER_ERROR"] == 1
    assert summary["checked"] == 1
    assert summary["skipped"] == 19
    assert "Retry-After: 60" in _finding(result, "/admin")["evidence"]


def test_304_redirect_response_counted_once(monkeypatch):
    fetch = _fetch_factory(
        routes={
            "https://example.com/admin": FakeResponse(
                status_code=304, headers={}, text="",
                url="https://example.com/admin",
            )
        }
    )
    result = _run(monkeypatch, fetch)
    summary = _assert_consistent(result)
    assert _finding(result, "/admin")["primary_classification"] == (
        "INCONCLUSIVE"
    )
    assert summary["primary_counts"]["INCONCLUSIVE"] == 1
    assert "0 redirect(s) (0 external redirect(s)" in result.summary


def test_passive_canonical_candidate_accepted():
    from isf.core.admin_discovery import normalize_candidate_url

    candidate = normalize_candidate_url(
        "https://www.example.com/staff/login", "https://example.com"
    )
    assert candidate["path"] == "/staff/login"
    assert normalize_candidate_url(
        "https://api.example.com/staff/login", "https://example.com"
    ) is None
    assert normalize_candidate_url(
        "https://example.com:99999/staff/login", "https://example.com"
    ) is None
