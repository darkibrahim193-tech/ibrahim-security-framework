"""Tests for plugins/network_tools.py (mocked - no live network)."""
from unittest import mock

from plugins import network_tools


class FakeSocket:
    """Minimal socket stub: connect_ex returns 0 for ports in OPEN."""

    OPEN = {22, 443}

    def __init__(self, *args, **kwargs):
        pass

    def settimeout(self, timeout):
        pass

    def connect_ex(self, address):
        return 0 if address[1] in self.OPEN else 1

    def close(self):
        pass


def test_ip_pinger_success(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")
    fake = mock.Mock(stdout="64 bytes from example.com", stderr="", returncode=0)
    monkeypatch.setattr(network_tools.subprocess, "run", lambda *a, **k: fake)
    network_tools.ip_pinger()
    assert "64 bytes from example.com" in capsys.readouterr().out


def test_ip_pinger_falls_back_to_tcp(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")
    fake = mock.Mock(stdout="", stderr="", returncode=1)
    monkeypatch.setattr(network_tools.subprocess, "run", lambda *a, **k: fake)
    monkeypatch.setattr("socket.gethostbyname", lambda host: "93.184.216.34")
    monkeypatch.setattr(FakeSocket, "OPEN", {80})
    monkeypatch.setattr("socket.socket", FakeSocket)
    network_tools.ip_pinger()
    assert "reachable on TCP port 80" in capsys.readouterr().out


def test_ip_pinger_empty_input(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    network_tools.ip_pinger()
    assert "No host entered" in capsys.readouterr().out


def test_port_scanner_reports_open_ports(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")
    monkeypatch.setattr("socket.gethostbyname", lambda host: "93.184.216.34")
    monkeypatch.setattr("socket.socket", FakeSocket)
    network_tools.port_scanner()
    out = capsys.readouterr().out
    assert "OPEN" in out
    assert "22/tcp" in out and "443/tcp" in out
    assert "2 open port(s)" in out


def test_port_scanner_unresolvable_host(monkeypatch, capsys):
    import socket

    monkeypatch.setattr("builtins.input", lambda prompt="": "bad.invalid")
    monkeypatch.setattr("socket.gethostbyname", mock.Mock(side_effect=socket.gaierror))
    network_tools.port_scanner()
    assert "Could not resolve host" in capsys.readouterr().out


def test_dns_lookup(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")
    monkeypatch.setattr(
        "socket.gethostbyname_ex", lambda d: ("example.com", [], ["93.184.216.34"])
    )
    monkeypatch.setattr("socket.getaddrinfo", lambda *a, **k: [])
    network_tools.dns_lookup()
    out = capsys.readouterr().out
    assert "example.com" in out
    assert "93.184.216.34" in out


def test_header_grabber(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "https://example.com")
    resp = mock.Mock(
        status_code=200,
        reason="OK",
        url="https://example.com",
        headers={"Server": "nginx", "Content-Type": "text/html"},
    )
    monkeypatch.setattr(network_tools.requests, "head", lambda *a, **k: resp)
    network_tools.header_grabber()
    out = capsys.readouterr().out
    assert "200" in out
    assert "nginx" in out


def test_header_grabber_connection_error(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "https://down.example")

    def boom(*a, **k):
        raise network_tools.requests.exceptions.ConnectionError("fail")

    monkeypatch.setattr(network_tools.requests, "head", boom)
    monkeypatch.setattr(network_tools.requests, "get", boom)
    network_tools.header_grabber()
    assert "Connection failed" in capsys.readouterr().out
