"""Tests for the System Info plugins (isf/plugins/system.py).

Covers the v5.0.2 changes: the VPN check now uses the shared
``ip_api_lookup`` helper and handles free-tier replies that lack the
hosting/proxy fields, and the system-info username lookup cannot
crash when the user has no passwd entry.
All network access is mocked.
"""

import pytest

from isf.plugins.system import _safe_username, run_sysinfo, run_vpn_check
from tests.conftest import make_ctx


def test_sysinfo_runs(monkeypatch):
    ctx = make_ctx()
    result = run_sysinfo(ctx)
    assert result is not None
    assert any(row["label"] == "OS" for row in result.rows)
    assert any(row["label"] == "Python" for row in result.rows)
    assert any(row["label"] == "User" for row in result.rows)


def test_safe_username_falls_back_when_no_passwd_entry(monkeypatch):
    import getpass

    def boom():
        raise KeyError("getpwuid(): uid not found")

    monkeypatch.setattr("isf.plugins.system.getpass.getuser", boom)
    assert _safe_username() == "unknown"


def test_safe_username_returns_real_user():
    name = _safe_username()
    assert isinstance(name, str)
    assert name != ""


# --- VPN check ---------------------------------------------------------------


def _patch_ip(monkeypatch, data):
    monkeypatch.setattr("isf.plugins.system.get_public_ip", lambda: "203.0.113.42")
    monkeypatch.setattr(
        "isf.plugins.system.ip_api_lookup_detailed",
        lambda ip, timeout=5: {"data": data, "source": "ip-api.com", "error": None})


def _base_data(**overrides):
    data = {
        "status": "success", "country": "Bangladesh", "countryCode": "BD",
        "city": "Dhaka", "isp": "Example ISP", "org": "Example Org",
        "timezone": "Asia/Dhaka",
    }
    data.update(overrides)
    return data


def test_vpn_check_hosting_flag(monkeypatch):
    _patch_ip(monkeypatch, _base_data(hosting=True, proxy=False))
    result = run_vpn_check(make_ctx())
    assert result is not None
    assert "hosting / datacenter" in result.rows[-1]["value"]


def test_vpn_check_proxy_flag(monkeypatch):
    _patch_ip(monkeypatch, _base_data(hosting=False, proxy=True))
    result = run_vpn_check(make_ctx())
    assert "PROXY" in result.rows[-1]["value"]


def test_vpn_check_clean_residential_ip(monkeypatch):
    _patch_ip(monkeypatch, _base_data(hosting=False, proxy=False))
    result = run_vpn_check(make_ctx())
    assert "normal residential" in result.rows[-1]["value"]


def test_vpn_check_free_tier_without_flags(monkeypatch):
    """Free-tier ip-api replies have no hosting/proxy fields — the
    verdict must say so instead of claiming a clean result."""
    _patch_ip(monkeypatch, _base_data())
    result = run_vpn_check(make_ctx())
    assert result is not None
    assert "verdict unavailable" in result.rows[-1]["value"]


def test_vpn_check_no_public_ip(monkeypatch):
    monkeypatch.setattr("isf.plugins.system.get_public_ip", lambda: None)
    assert run_vpn_check(make_ctx()) is None


def test_vpn_check_lookup_failure(monkeypatch):
    monkeypatch.setattr("isf.plugins.system.get_public_ip", lambda: "203.0.113.42")
    monkeypatch.setattr(
        "isf.plugins.system.ip_api_lookup_detailed",
        lambda ip, timeout=5: {"data": None, "source": None, "error": {
            "reason": "rate_limited",
            "detail": "ip-api.com rate-limited the request (HTTP 429). "
                      "Wait a minute and try again."}})
    ctx = make_ctx()
    assert run_vpn_check(ctx) is None
    output = ctx.console.file.getvalue()
    assert "429" in output
    assert "no internet" not in output
