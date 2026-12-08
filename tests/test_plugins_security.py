"""Tests for the Security plugins (isf/plugins/security.py).

Covers the v5.0.2 changes: the JWT decoder no longer crashes on
oversized ``exp``/``iat``/``nbf`` values (OverflowError is caught),
malformed tokens raise a clean ValueError, the password generator
accepts whole-number decimals, and the Base64 CLI error message
points at ``--mode``. JWT output shows header, payload and expiry.
"""

import base64
import json

import pytest

from isf.plugins.security import (
    _format_ts,
    decode_jwt,
    identify_hash,
    run_base64,
    run_hash_id,
    run_jwt_decode,
    run_md5,
    run_password_gen,
    run_sha256,
)
from tests.conftest import make_ctx


def _make_jwt(payload, header=None, signature="c2ln"):
    header = header or {"alg": "HS256", "typ": "JWT"}

    def b64(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    return "{}.{}.{}".format(b64(header), b64(payload), signature)


def test_decode_jwt_valid_token():
    token = _make_jwt({"sub": "123", "name": "MD", "exp": 4102444800})
    decoded = decode_jwt(token)
    assert decoded["payload"]["sub"] == "123"
    assert decoded["signature_present"] is True
    assert any("confirm the signature with your server secret" in w for w in decoded["warnings"])
    assert any("expires on" in w for w in decoded["warnings"])


def test_decode_jwt_huge_exp_does_not_crash():
    """An ``exp`` of 10**30 used to raise OverflowError; now it warns."""
    token = _make_jwt({"sub": "1", "exp": 10 ** 30})
    decoded = decode_jwt(token)
    assert decoded["payload"]["exp"] == 10 ** 30
    assert any("out of range" in w for w in decoded["warnings"])


def test_decode_jwt_negative_exp_does_not_crash():
    token = _make_jwt({"sub": "1", "exp": -(10 ** 20)})
    decoded = decode_jwt(token)
    assert any("out of range" in w for w in decoded["warnings"])


def test_format_ts_handles_huge_values():
    assert _format_ts(10 ** 30) == "invalid timestamp"
    assert _format_ts(-(10 ** 20)) == "invalid timestamp"
    assert _format_ts(4102444800) == "2100-01-01 00:00:00 UTC"


@pytest.mark.parametrize("bad_token", [
    "onlyonepart",
    "two.parts",
    "a.b.c.d",                 # four parts
    "!!!.@@@.###",            # bad base64
    "e30.W10.c2ln",            # payload is a list, not an object
])
def test_decode_jwt_malformed_tokens(bad_token):
    with pytest.raises(ValueError):
        decode_jwt(bad_token)


def test_decode_jwt_none_alg_warns():
    token = _make_jwt({"sub": "1"}, header={"alg": "none", "typ": "JWT"}, signature="")
    decoded = decode_jwt(token)
    assert any("none" in w for w in decoded["warnings"])
    assert any("unsigned" in w for w in decoded["warnings"])


def test_run_jwt_decode_huge_exp(monkeypatch):
    token = _make_jwt({"sub": "1", "exp": 10 ** 30, "iat": 10 ** 25})
    ctx = make_ctx(options={"token": token})
    result = run_jwt_decode(ctx)
    assert result is not None
    assert any("invalid timestamp" in row["value"] for row in result.rows)
    assert any("confirm the signature" in row["value"] for row in result.rows
               if row["label"] == "Note")
    assert "expiry report complete" in result.summary


def test_run_jwt_decode_malformed_returns_none():
    ctx = make_ctx(options={"token": "not-a-jwt"})
    assert run_jwt_decode(ctx) is None


# --- Hash tools ---------------------------------------------------------------


def test_md5_known_value():
    ctx = make_ctx(options={"text": "hello"})
    result = run_md5(ctx)
    assert result.rows[1]["value"] == "5d41402abc4b2a76b9719d911017c592"


def test_sha256_known_value():
    ctx = make_ctx(options={"text": "hello"})
    result = run_sha256(ctx)
    assert result.rows[1]["value"] == (
        "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
    )


def test_hash_id_md5():
    assert "MD5" in identify_hash("5d41402abc4b2a76b9719d911017c592")


def test_hash_id_unknown():
    assert identify_hash("zzzz") == []


def test_run_hash_id_cli():
    ctx = make_ctx(options={"hash": "5d41402abc4b2a76b9719d911017c592"})
    result = run_hash_id(ctx)
    assert "MD5" in result.rows[2]["value"]


# --- Password generator --------------------------------------------------------


def test_password_gen_decimal_length():
    """Whole-number decimals such as "16.0" are accepted as 16."""
    ctx = make_ctx(options={"length": "16.0"})
    result = run_password_gen(ctx)
    assert result is not None
    assert result.rows[0]["value"] == "16"
    assert len(result.rows[1]["value"]) == 16


def test_password_gen_clamps_to_limits():
    ctx = make_ctx(options={"length": "100"})
    result = run_password_gen(ctx)
    assert len(result.rows[1]["value"]) == 64
    ctx = make_ctx(options={"length": "2"})
    result = run_password_gen(ctx)
    assert len(result.rows[1]["value"]) == 8


def test_password_gen_invalid_length():
    ctx = make_ctx(options={"length": "abc"})
    assert run_password_gen(ctx) is None


# --- Base64 ----------------------------------------------------------------------


def test_base64_encode_and_decode():
    ctx = make_ctx(options={"mode": "encode", "text": "hello"})
    result = run_base64(ctx)
    assert result.rows[1]["value"] == "aGVsbG8="
    ctx = make_ctx(options={"mode": "decode", "text": "aGVsbG8="})
    result = run_base64(ctx)
    assert result.rows[1]["value"] == "hello"


def test_base64_invalid_input():
    ctx = make_ctx(options={"mode": "decode", "text": "!!!not-base64!!!"})
    assert run_base64(ctx) is None


def test_base64_no_mode_mentions_cli_flag():
    """Without --mode in CLI mode the error must tell the user about --mode."""
    ctx = make_ctx(options={})
    assert run_base64(ctx) is None
    assert "--mode" in ctx.console.file.getvalue()
