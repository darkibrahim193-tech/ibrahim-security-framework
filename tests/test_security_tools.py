"""Tests for plugins/security_tools.py (mocked - no live network)."""
import re
import string
from unittest import mock

from plugins import security_tools


def test_md5_generator(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "hello")
    security_tools.md5_generator()
    assert "5d41402abc4b2a76b9719d911017c592" in capsys.readouterr().out


def test_sha256_generator(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "hello")
    security_tools.sha256_generator()
    assert "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824" in capsys.readouterr().out


def test_password_generator_default_length(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "")
    security_tools.password_generator()
    out = capsys.readouterr().out
    match = re.search(r"Password\s*:\s*(\S+)", out)
    assert match, out
    password = match.group(1)
    assert len(password) == 16
    assert any(c.islower() for c in password)
    assert any(c.isupper() for c in password)
    assert any(c.isdigit() for c in password)
    assert any(c in string.punctuation for c in password)


def test_password_generator_custom_length(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "24")
    security_tools.password_generator()
    out = capsys.readouterr().out
    match = re.search(r"Password\s*:\s*(\S+)", out)
    assert match, out
    assert len(match.group(1)) == 24


def test_base64_encode(monkeypatch, capsys):
    answers = iter(["1", "hello"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    security_tools.base64_tool()
    assert "aGVsbG8=" in capsys.readouterr().out


def test_base64_decode(monkeypatch, capsys):
    answers = iter(["2", "aGVsbG8="])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    security_tools.base64_tool()
    assert "hello" in capsys.readouterr().out


def test_base64_invalid(monkeypatch, capsys):
    answers = iter(["2", "!!!not-base64!!!"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    security_tools.base64_tool()
    assert "Invalid Base64" in capsys.readouterr().out


def test_mac_lookup_found(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "00:1A:2B:3C:4D:5E")
    resp = mock.Mock(status_code=200, text="Apple, Inc.")
    monkeypatch.setattr(security_tools.requests, "get", lambda *a, **k: resp)
    security_tools.mac_lookup()
    assert "Apple, Inc." in capsys.readouterr().out


def test_mac_lookup_bad_format(monkeypatch, capsys):
    monkeypatch.setattr("builtins.input", lambda prompt="": "not-a-mac")
    security_tools.mac_lookup()
    assert "Invalid MAC format" in capsys.readouterr().out
