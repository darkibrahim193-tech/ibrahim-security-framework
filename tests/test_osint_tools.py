"""Tests for plugins/osint_tools.py (mocked - no live network)."""
from unittest import mock

import pytest

from plugins import osint_tools


class FakeUDPSocket:
    def __init__(self, *args, **kwargs):
        pass

    def connect(self, address):
        pass

    def getsockname(self):
        return ("192.168.1.5", 12345)

    def close(self):
        pass


def _ipapi_response():
    resp = mock.Mock()
    resp.json.return_value = {
        "status": "success",
        "query": "8.8.8.8",
        "country": "United States",
        "countryCode": "US",
        "regionName": "California",
        "city": "Mountain View",
        "zip": "94043",
        "timezone": "America/Los_Angeles",
        "isp": "Google LLC",
        "org": "Google LLC",
        "as": "AS15169 Google LLC",
        "lat": 37.4056,
        "lon": -122.0775,
    }
    return resp


def test_ip_tracker_success(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "8.8.8.8")
    monkeypatch.setattr(osint_tools.requests, "get", lambda *a, **k: _ipapi_response())
    osint_tools.ip_tracker()
    out = capsys.readouterr().out
    assert "United States" in out
    assert "Mountain View" in out
    assert "Google LLC" in out


def test_ip_tracker_invalid_format(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "not-an-ip")
    osint_tools.ip_tracker()
    assert "Invalid IPv4" in capsys.readouterr().out


def test_get_public_ip_first_service(monkeypatch):
    resp = mock.Mock()
    resp.text = "1.2.3.4"
    monkeypatch.setattr(osint_tools.requests, "get", lambda *a, **k: resp)
    assert osint_tools.get_public_ip() == "1.2.3.4"


def test_get_public_ip_falls_back(monkeypatch):
    def fake_get(url, timeout=8):
        if "ipify" in url or "ifconfig" in url:
            raise osint_tools.requests.RequestException("down")
        resp = mock.Mock()
        resp.text = "5.6.7.8"
        return resp

    monkeypatch.setattr(osint_tools.requests, "get", fake_get)
    assert osint_tools.get_public_ip() == "5.6.7.8"


def test_get_public_ip_none_when_all_down(monkeypatch):
    def boom(*a, **k):
        raise osint_tools.requests.RequestException("down")

    monkeypatch.setattr(osint_tools.requests, "get", boom)
    assert osint_tools.get_public_ip() is None


def test_my_ip_info(monkeypatch, capsys):
    monkeypatch.setattr(osint_tools.socket, "gethostname", lambda: "testhost")
    monkeypatch.setattr(osint_tools.socket, "gethostbyname", lambda h: "192.168.1.5")
    monkeypatch.setattr(osint_tools.socket, "socket", FakeUDPSocket)
    monkeypatch.setattr(osint_tools, "get_public_ip", lambda: "8.8.8.8")
    monkeypatch.setattr(osint_tools.requests, "get", lambda *a, **k: _ipapi_response())
    osint_tools.my_ip_info()
    out = capsys.readouterr().out
    assert "testhost" in out
    assert "8.8.8.8" in out
    assert "United States" in out


@pytest.mark.parametrize(
    "number,expected",
    [
        ("+8801712345678", "Grameenphone"),
        ("+8801912345678", "Banglalink"),
        ("+442071234567", "United Kingdom"),
    ],
)
def test_phone_info(monkeypatch, capsys, number, expected):
    monkeypatch.setattr("builtins.input", lambda prompt="": number)
    osint_tools.phone_info()
    assert expected in capsys.readouterr().out


def test_phone_info_invalid(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "abc")
    osint_tools.phone_info()
    assert "Invalid format" in capsys.readouterr().out


def test_username_search_found(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "torvalds")
    resp = mock.Mock(status_code=200)
    resp.json.return_value = {
        "login": "torvalds",
        "name": "Linus Torvalds",
        "html_url": "https://github.com/torvalds",
        "public_repos": 7,
        "followers": 100,
        "following": 0,
        "location": "Portland",
        "company": None,
        "blog": "",
        "bio": "Linux",
        "created_at": "2011-09-03T15:26:22Z",
    }
    monkeypatch.setattr(osint_tools.requests, "get", lambda *a, **k: resp)
    osint_tools.username_search()
    out = capsys.readouterr().out
    assert "EXISTS" in out
    assert "Linus Torvalds" in out


def test_username_search_not_found(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "nosuchuser12345")
    resp = mock.Mock(status_code=404)
    monkeypatch.setattr(osint_tools.requests, "get", lambda *a, **k: resp)
    osint_tools.username_search()
    assert "does NOT exist" in capsys.readouterr().out
