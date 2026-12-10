"""Tests for the OSINT plugins (isf/plugins/osint.py).

Covers the v5.0.2 changes: the 014 prefix now maps to Banglalink
(it was misidentified before), the IP tracker validates with the
shared ``is_valid_ipv4``, and the IP lookup is shared with core.
All network access is mocked.
"""

import pytest

from isf.plugins.osint import (
    parse_phone_basic,
    run_ip_tracker,
    run_my_ip,
    run_phone_info,
    run_username_search,
)
from tests.conftest import FakeResponse, make_ctx


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """Fixed-host API calls now go through safe_fetch, which resolves
    and validates DNS before the (mocked) transport runs. Resolve
    every name to a public address so no live DNS is needed."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )


@pytest.mark.parametrize("number,expected_operator", [
    ("+8801312345678", "Grameenphone (Bangladesh)"),   # 013
    ("+8801412345678", "Banglalink (Bangladesh)"),     # 014 — was wrong before
    ("+8801512345678", "Teletalk (Bangladesh)"),       # 015
    ("+8801612345678", "Robi (Bangladesh)"),           # 016
    ("+8801712345678", "Grameenphone (Bangladesh)"),   # 017
    ("+8801812345678", "Robi (Bangladesh)"),           # 018
    ("+8801912345678", "Banglalink (Bangladesh)"),     # 019
])
def test_bd_operator_mapping(number, expected_operator):
    result = parse_phone_basic(number)
    assert result["valid"] == "yes"
    assert result["operator"] == expected_operator
    assert result["country"] == "Bangladesh (+880)"


@pytest.mark.parametrize("number", [
    "+8801",            # too short
    "not-a-number",
    "+8801212345678",   # 012 is not a Bangladeshi operator prefix
])
def test_parse_phone_basic_invalid(number):
    result = parse_phone_basic(number)
    assert result["valid"] == "no" or result["operator"] == ""


def test_phone_info_uses_builtin_check_when_phonenumbers_missing(monkeypatch):
    import isf.plugins.osint as osint

    # Force the "library missing" state instead of assuming the environment:
    # CI installs phonenumbers, so asserting it is None fails there.
    # The library is lazy-loaded now, so stub the loader.
    monkeypatch.setattr(osint, "_load_phonenumbers",
                        lambda: (None, None, None, None))
    ctx = make_ctx(target="+8801412345678")
    result = run_phone_info(ctx)
    assert result is not None
    assert any(row["label"] == "Operator" and "Banglalink" in row["value"]
               for row in result.rows)
    assert "Built-in phone check" in result.summary


def test_phone_info_invalid_number():
    ctx = make_ctx(target="abc")
    assert run_phone_info(ctx) is None


# --- IP Tracker --------------------------------------------------------------


def _detailed(data, source="ip-api.com"):
    return {"data": data, "source": source, "error": None}


def test_ip_tracker_success(monkeypatch):
    data = {
        "query": "8.8.8.8", "country": "United States",
        "countryCode": "US", "regionName": "Virginia", "city": "Ashburn",
        "zip": "20149", "timezone": "America/New_York", "isp": "Google LLC",
        "org": "Google LLC", "as": "AS15169 Google LLC",
        "lat": 39.03, "lon": -77.5, "source": "ip-api.com",
    }
    monkeypatch.setattr(
        "isf.plugins.osint.ip_api_lookup_detailed",
        lambda ip, timeout=5: _detailed(data))
    ctx = make_ctx(target="8.8.8.8")
    result = run_ip_tracker(ctx)
    assert result is not None
    assert any(row["label"] == "Country" and row["value"] == "United States"
               for row in result.rows)
    assert any(row["label"] == "Map" and "39.03" in row["value"]
               for row in result.rows)
    assert any(row["label"] == "Provider" and row["value"] == "ip-api.com"
               for row in result.rows)
    assert "Ashburn" in result.summary
    assert result.extra["provider"] == "ip-api.com"
    assert result.extra["source"] == "ip-api.com"


@pytest.mark.parametrize("bad_ip", [
    "999.999.999.999",   # octets out of range
    "256.1.1.1",
    "01.2.3.4",          # leading zero
    "1.2.3",             # too few octets
    "example.com",       # not an IP at all
    "",
])
def test_ip_tracker_rejects_invalid_ipv4(bad_ip):
    ctx = make_ctx(target=bad_ip)
    assert run_ip_tracker(ctx) is None


def test_ip_tracker_lookup_failure(monkeypatch):
    """A 403 prints the exact reason — never the old 'no internet?'."""
    monkeypatch.setattr(
        "isf.plugins.osint.ip_api_lookup_detailed",
        lambda ip, timeout=5: {"data": None, "source": None, "error": {
            "reason": "rejected",
            "detail": "ipwho.is rejected the request (HTTP 403). "
                      "Fallback (ip-api.com) also failed: ip-api.com rejected "
                      "the request (HTTP 403)."}})
    ctx = make_ctx(target="8.8.8.8")
    assert run_ip_tracker(ctx) is None
    output = ctx.console.file.getvalue()
    assert "403" in output
    assert "no internet" not in output


def test_ip_tracker_partial_data_shows_not_available(monkeypatch):
    """Unavailable fields are 'not available' — different from a failure."""
    data = {"query": "8.8.8.8", "country": "United States",
            "countryCode": "US", "regionName": None, "city": None,
            "zip": None, "timezone": None, "isp": None, "org": None,
            "as": None, "lat": None, "lon": None, "source": "ipwho.is"}
    monkeypatch.setattr(
        "isf.plugins.osint.ip_api_lookup_detailed",
        lambda ip, timeout=5: _detailed(data, source="ipwho.is"))
    ctx = make_ctx(target="8.8.8.8")
    result = run_ip_tracker(ctx)
    assert result is not None
    rows = {row["label"]: row["value"] for row in result.rows}
    assert rows["Country"] == "United States"
    assert rows["City"] == "not available"
    assert rows["ISP"] == "not available"
    assert rows["Provider"] == "ipwho.is"
    assert not any(row["label"] == "Map" for row in result.rows)
    assert "United States" in result.summary
    assert "ipwho.is" in result.summary


# --- My IP -------------------------------------------------------------------


def test_my_ip_success(monkeypatch):
    monkeypatch.setattr("isf.plugins.osint.get_public_ip", lambda: "203.0.113.42")
    monkeypatch.setattr(
        "isf.plugins.osint.ip_api_lookup_detailed",
        lambda ip, timeout=5: _detailed(
            {"country": "Bangladesh", "city": "Dhaka", "isp": "Example ISP",
             "source": "ip-api.com"}),
    )
    ctx = make_ctx()
    result = run_my_ip(ctx)
    assert result is not None
    assert any(row["label"] == "Public IP" and row["value"] == "203.0.113.42"
               for row in result.rows)
    assert any(row["label"] == "Country" and row["value"] == "Bangladesh"
               for row in result.rows)
    assert "203.0.113.42" in result.summary


def test_my_ip_no_public_ip(monkeypatch):
    monkeypatch.setattr("isf.plugins.osint.get_public_ip", lambda: None)
    ctx = make_ctx()
    result = run_my_ip(ctx)
    assert result is not None
    assert "could not be determined" in result.summary.lower()


# --- Username Search ------------------------------------------------------------


class _FakeSession:
    def __init__(self, response):
        self._response = response

    def get(self, url, **kwargs):
        assert url.startswith("https://api.github.com/users/")
        return self._response


def test_username_search_exists(monkeypatch):
    resp = FakeResponse(
        status_code=200,
        json_data={"name": "MD Ibrahim", "html_url": "https://github.com/darkibrahim193-tech",
                   "public_repos": 19, "followers": 5, "following": 0},
        url="https://api.github.com/users/darkibrahim193-tech",
    )
    resp.raise_for_status = lambda: None
    monkeypatch.setattr(
        "isf.plugins.osint.get_session", lambda timeout=5: _FakeSession(resp)
    )
    ctx = make_ctx(target="darkibrahim193-tech")
    result = run_username_search(ctx)
    assert result is not None
    assert any(row["label"] == "Exists" and row["value"] == "Yes"
               for row in result.rows)
    assert "EXISTS" in result.summary


def test_username_search_not_found(monkeypatch):
    resp = FakeResponse(status_code=404, url="https://api.github.com/users/nope123")
    monkeypatch.setattr(
        "isf.plugins.osint.get_session", lambda timeout=5: _FakeSession(resp)
    )
    ctx = make_ctx(target="nope123")
    result = run_username_search(ctx)
    assert result is not None
    assert any(row["label"] == "Exists" and row["value"] == "No"
               for row in result.rows)


def test_username_search_invalid_format():
    ctx = make_ctx(target="bad username!!")
    assert run_username_search(ctx) is None
