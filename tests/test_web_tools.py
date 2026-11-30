"""Tests for plugins/web_tools.py (mocked - no live network)."""
from unittest import mock

from plugins import web_tools


def test_url_scanner_up(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")
    elapsed = mock.Mock()
    elapsed.total_seconds.return_value = 123.0
    resp = mock.Mock(
        status_code=200,
        reason="OK",
        url="https://example.com",
        elapsed=elapsed,
        headers={"Server": "nginx"},
    )
    monkeypatch.setattr(web_tools.requests, "get", lambda *a, **k: resp)
    web_tools.url_scanner()
    out = capsys.readouterr().out
    assert "UP" in out
    assert "200" in out
    assert "nginx" in out


def test_url_scanner_down(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "https://down.example")

    def boom(*a, **k):
        raise web_tools.requests.exceptions.ConnectionError("fail")

    monkeypatch.setattr(web_tools.requests, "get", boom)
    web_tools.url_scanner()
    assert "DOWN" in capsys.readouterr().out


def test_admin_panel_finder(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "https://example.com")

    def fake_get(url, timeout=5, allow_redirects=False):
        resp = mock.Mock()
        resp.status_code = 200 if url.endswith("/admin") else 404
        return resp

    monkeypatch.setattr(web_tools.requests, "get", fake_get)
    web_tools.admin_panel_finder()
    out = capsys.readouterr().out
    assert "FOUND" in out
    assert "/admin" in out
    assert "Possible admin panels: 1" in out


def test_subdomain_finder(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")

    def fake_gethostbyname(host):
        if host in ("www.example.com", "api.example.com"):
            return "93.184.216.34"
        raise web_tools.socket.gaierror("nope")

    monkeypatch.setattr(web_tools.socket, "gethostbyname", fake_gethostbyname)
    web_tools.subdomain_finder()
    out = capsys.readouterr().out
    assert "www.example.com" in out
    assert "api.example.com" in out
    assert "Live subdomains: 2" in out


def _cert(not_after):
    return {
        "subject": [(("commonName", "example.com"),)],
        "issuer": [(("organizationName", "Test CA"),)],
        "notBefore": "Jan 01 00:00:00 2025 GMT",
        "notAfter": not_after,
        "subjectAltName": [("DNS", "example.com"), ("DNS", "www.example.com")],
    }


def _fake_tls(cert):
    secure = mock.MagicMock()
    secure.getpeercert.return_value = cert
    secure.__enter__.return_value = secure
    secure.__exit__.return_value = False
    context = mock.MagicMock()
    context.wrap_socket.return_value = secure
    return context


def _patch_tls(monkeypatch, cert):
    monkeypatch.setattr("builtins.input", lambda prompt="": "example.com")
    monkeypatch.setattr(web_tools.ssl, "create_default_context", lambda: _fake_tls(cert))
    conn = mock.MagicMock()
    conn.__enter__.return_value = conn
    conn.__exit__.return_value = False
    monkeypatch.setattr(web_tools.socket, "create_connection", lambda *a, **k: conn)


def test_ssl_info_valid(monkeypatch, capsys):
    _patch_tls(monkeypatch, _cert("Jan 01 00:00:00 2030 GMT"))
    web_tools.ssl_info()
    out = capsys.readouterr().out
    assert "example.com" in out
    assert "Valid for" in out


def test_ssl_info_expired(monkeypatch, capsys):
    _patch_tls(monkeypatch, _cert("Jan 01 00:00:00 2020 GMT"))
    web_tools.ssl_info()
    assert "EXPIRED" in capsys.readouterr().out


def test_ssl_info_unresolvable(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "bad.invalid")
    monkeypatch.setattr(
        web_tools.socket,
        "create_connection",
        mock.Mock(side_effect=web_tools.socket.gaierror("nope")),
    )
    web_tools.ssl_info()
    assert "Could not resolve domain" in capsys.readouterr().out
