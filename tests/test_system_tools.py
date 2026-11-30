"""Tests for plugins/system_tools.py (mocked - no live network)."""
from unittest import mock

from plugins import system_tools


def test_system_info_runs(capsys):
    system_tools.system_info()
    out = capsys.readouterr().out
    assert "OS" in out
    assert "Python" in out


def test_get_public_ip(monkeypatch):
    resp = mock.Mock()
    resp.text = "9.9.9.9"
    monkeypatch.setattr(system_tools.requests, "get", lambda *a, **k: resp)
    assert system_tools._get_public_ip() == "9.9.9.9"


def _ipapi_response(hosting=False, proxy=False):
    resp = mock.Mock()
    resp.json.return_value = {
        "status": "success",
        "country": "Bangladesh",
        "countryCode": "BD",
        "city": "Dhaka",
        "isp": "Test ISP",
        "org": "Test Org",
        "timezone": "Asia/Dhaka",
        "hosting": hosting,
        "proxy": proxy,
    }
    return resp


def test_vpn_check_clean(monkeypatch, capsys):
    monkeypatch.setattr(system_tools, "_get_public_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(
        system_tools.requests, "get", lambda *a, **k: _ipapi_response()
    )
    system_tools.vpn_check()
    assert "No VPN/proxy flags" in capsys.readouterr().out


def test_vpn_check_proxy_flagged(monkeypatch, capsys):
    monkeypatch.setattr(system_tools, "_get_public_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(
        system_tools.requests, "get", lambda *a, **k: _ipapi_response(proxy=True)
    )
    system_tools.vpn_check()
    assert "flagged as a PROXY" in capsys.readouterr().out


def test_vpn_check_hosting_flagged(monkeypatch, capsys):
    monkeypatch.setattr(system_tools, "_get_public_ip", lambda: "1.2.3.4")
    monkeypatch.setattr(
        system_tools.requests, "get", lambda *a, **k: _ipapi_response(hosting=True)
    )
    system_tools.vpn_check()
    assert "hosting / datacenter" in capsys.readouterr().out


def test_vpn_check_no_ip(monkeypatch, capsys):
    monkeypatch.setattr(system_tools, "_get_public_ip", lambda: None)
    system_tools.vpn_check()
    assert "Could not determine public IP" in capsys.readouterr().out
