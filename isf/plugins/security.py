"""ISF security plugins: hashes, password generator, Base64, MAC lookup,
hash identifier and JWT decoder.

Pure helpers: ``identify_hash`` and ``decode_jwt`` are unit-testable
without network access. The JWT decoder never verifies the signature
— it only decodes — and says so in its output.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import secrets
import string
from datetime import datetime, timezone
from typing import Optional

import requests

from isf.core.report import ToolResult
from isf.core.utils import escape_markup
from isf.core.utils import SSRFBlockedError, get_session, safe_fetch
from isf.plugins import Plugin, ToolContext

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def identify_hash(value: str) -> list[str]:
    """Identify the likely hash type(s) from length and charset.

    Returns a list of candidate names (possibly empty). Hex hashes are
    matched by length; prefixed formats (bcrypt, argon2, crypt) by
    their prefix.
    """
    text = (value or "").strip()
    if not text:
        return []
    if text.startswith(("$2a$", "$2b$", "$2y$")):
        return ["bcrypt"]
    if text.startswith("$argon2i$"):
        return ["Argon2i"]
    if text.startswith("$argon2d$"):
        return ["Argon2d"]
    if text.startswith("$argon2id$"):
        return ["Argon2id"]
    if text.startswith("$1$"):
        return ["MD5crypt"]
    if text.startswith("$5$"):
        return ["SHA-256crypt"]
    if text.startswith("$6$"):
        return ["SHA-512crypt"]
    if text.startswith("$scrypt$"):
        return ["scrypt"]
    if re.fullmatch(r"[0-9a-fA-F]+", text):
        length = len(text)
        return {
            32: ["MD5", "NTLM", "MD4"],
            40: ["SHA-1"],
            56: ["SHA-224"],
            64: ["SHA-256"],
            96: ["SHA-384"],
            128: ["SHA-512"],
        }.get(length, [])
    return []


def _b64url_decode(segment: str) -> bytes:
    """Base64url-decode one JWT segment, adding missing padding."""
    padded = segment + "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _format_ts(value) -> str:
    """Format a JWT numeric timestamp, or 'invalid timestamp' if it is
    out of range (e.g. a huge ``exp`` that overflows ``time_t``)."""
    try:
        return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (OverflowError, OSError, ValueError):
        return "invalid timestamp"


def decode_jwt(token: str) -> dict:
    """Decode a JWT into header/payload dicts with expiry details.

    Returns a dict with ``header``, ``payload``, ``signature_present``
    and ``warnings``. Raises ValueError for a malformed token.
    """
    token = (token or "").strip()
    parts = token.split(".")
    if len(parts) != 3:
        raise ValueError("A JWT must have 3 parts separated by dots (header.payload.signature).")
    try:
        header = json.loads(_b64url_decode(parts[0]).decode("utf-8"))
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except (ValueError, binascii.Error, UnicodeDecodeError) as exc:
        raise ValueError("Could not decode JWT: {}".format(exc)) from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("JWT header and payload must be JSON objects.")
    warnings: list[str] = []
    if str(header.get("alg", "")).lower() == "none":
        warnings.append("Algorithm is 'none' - this token has no signature protection.")
    if not parts[2]:
        warnings.append("Signature part is empty - this token is unsigned.")
    warnings.append("Decoded token contents shown above - confirm the signature with your server secret before trusting this token.")
    exp = payload.get("exp")
    if isinstance(exp, (int, float)):
        try:
            exp_dt = datetime.fromtimestamp(exp, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            warnings.append("Token 'exp' value is out of range (invalid expiry).")
        else:
            if exp_dt < datetime.now(timezone.utc):
                warnings.append("Token EXPIRED on {}.".format(exp_dt.strftime("%Y-%m-%d %H:%M:%S UTC")))
            else:
                warnings.append("Token expires on {}.".format(exp_dt.strftime("%Y-%m-%d %H:%M:%S UTC")))
    return {
        "header": header,
        "payload": payload,
        "signature_present": bool(parts[2]),
        "warnings": warnings,
    }


def run_md5(ctx: ToolContext) -> Optional[ToolResult]:
    """[17] Generate an MD5 hash of input text."""
    text = ctx.options.get("text") or ctx.ask("[?] Enter text to hash (MD5): ", key="text")
    if text == "":
        ctx.console.print("[red][!] Empty input - nothing to hash.[/red]")
        return None
    digest = hashlib.md5(text.encode("utf-8")).hexdigest()
    return ToolResult("md5", "MD5 Hash Generator", "",
                      [{"label": "Text", "value": text}, {"label": "MD5", "value": digest}],
                      "MD5: {}".format(digest))


def run_sha256(ctx: ToolContext) -> Optional[ToolResult]:
    """[18] Generate a SHA-256 hash of input text."""
    text = ctx.options.get("text") or ctx.ask("[?] Enter text to hash (SHA-256): ", key="text")
    if text == "":
        ctx.console.print("[red][!] Empty input - nothing to hash.[/red]")
        return None
    digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
    return ToolResult("sha256", "SHA-256 Hash Generator", "",
                      [{"label": "Text", "value": text}, {"label": "SHA-256", "value": digest}],
                      "SHA-256: {}".format(digest))


def run_password_gen(ctx: ToolContext) -> Optional[ToolResult]:
    """[19] Generate a strong random password (8-64 chars)."""
    raw = ctx.options.get("length") or ctx.ask(
        "[?] Password length (default 16, 8-64): ", key="length", default="16"
    )
    try:
        length = int(str(raw).strip() or 16)
    except ValueError:
        try:
            # Accept whole-number decimals such as "16.0".
            length = int(float(str(raw).strip()))
        except (TypeError, ValueError, OverflowError):
            # OverflowError: int(float("inf")) — a non-finite
            # length is a clean input error, never a crash.
            ctx.console.print("[red][!] Length must be a whole number.[/red]")
            return None
    if length < 8:
        ctx.console.print("[yellow][!] Too short - using minimum length 8.[/yellow]")
        length = 8
    if length > 64:
        ctx.console.print("[yellow][!] Too long - using maximum length 64.[/yellow]")
        length = 64
    alphabet = string.ascii_lowercase + string.ascii_uppercase + string.digits + string.punctuation
    while True:
        password = "".join(secrets.choice(alphabet) for _ in range(length))
        if (any(c.islower() for c in password) and any(c.isupper() for c in password)
                and any(c.isdigit() for c in password)
                and any(c in string.punctuation for c in password)):
            break
    return ToolResult("password-gen", "Password Generator", "",
                      [{"label": "Length", "value": str(length)},
                       {"label": "Password", "value": password}],
                      "Store it in a password manager, never reuse it.")


def run_base64(ctx: ToolContext) -> Optional[ToolResult]:
    """[20] Encode text to Base64 or decode Base64 back to text."""
    mode = ctx.options.get("mode")
    if not mode and ctx.interactive:
        mode = ctx.ask("[1] Encode  [2] Decode\n[?] Choose (1/2): ")
    mode = str(mode or "").strip()
    if mode in ("1", "encode"):
        text = ctx.options.get("text") or ctx.ask("[?] Enter text to encode: ", key="text")
        encoded = base64.b64encode(text.encode("utf-8")).decode("utf-8")
        return ToolResult("base64", "Base64 Encoder / Decoder", "",
                          [{"label": "Text", "value": text}, {"label": "Base64", "value": encoded}],
                          "Encoded to Base64.")
    if mode in ("2", "decode"):
        data = ctx.options.get("text") or ctx.ask("[?] Enter Base64 to decode: ", key="text")
        try:
            decoded = base64.b64decode(str(data).strip(), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError):
            ctx.console.print("[red][!] Invalid Base64 input.[/red]")
            return None
        return ToolResult("base64", "Base64 Encoder / Decoder", "",
                          [{"label": "Base64", "value": str(data)}, {"label": "Text", "value": decoded}],
                          "Decoded from Base64.")
    ctx.console.print(
        "[red][!] Invalid choice. Use 1/encode or 2/decode "
        "(in CLI mode: --mode encode --text hello).[/red]"
    )
    return None


def run_mac_lookup(ctx: ToolContext) -> Optional[ToolResult]:
    """[21] Look up the vendor of a MAC address (OUI lookup)."""
    mac = ctx.target or ctx.ask("\n[?] Enter MAC address (e.g. 00:1A:2B:3C:4D:5E): ", key="target")
    mac = (mac or "").strip()
    if not mac:
        ctx.console.print("[red][!] No MAC address entered.[/red]")
        return None
    if not MAC_RE.match(mac):
        ctx.console.print("[red][!] Invalid MAC format. Use AA:BB:CC:DD:EE:FF[/red]")
        return None
    if not ctx.require_authorization(mac):
        return None
    oui = mac.upper().replace("-", ":")[:8]
    ctx.console.print("[cyan][*] Looking up vendor ...[/cyan]")
    session = get_session(timeout=ctx.timeout)
    vendor = "unknown"
    try:
        # Fixed vendor API host, fetched through the SSRF guard.
        response = safe_fetch(
            session, "https://api.macvendors.com/{}".format(mac),
            timeout=ctx.timeout)
        if response.status_code == 200 and response.text.strip():
            vendor = response.text.strip()
        elif response.status_code == 404:
            vendor = "not found in the database"
        else:
            vendor = "lookup service returned an unexpected response"
    except (requests.RequestException, SSRFBlockedError):
        vendor = "vendor API unreachable (no internet?) - OUI shown above"
    return ToolResult("mac-lookup", "MAC Address Lookup", mac,
                      [{"label": "MAC", "value": mac},
                       {"label": "OUI", "value": oui},
                       {"label": "Vendor", "value": vendor}],
                      "Vendor: {}.".format(vendor))


def run_hash_id(ctx: ToolContext) -> Optional[ToolResult]:
    """[22] Identify the type of a hash from its length and format."""
    value = ctx.options.get("hash") or ctx.ask("[?] Enter hash to identify: ", key="hash")
    value = (value or "").strip()
    if not value:
        ctx.console.print("[red][!] No hash entered.[/red]")
        return None
    candidates = identify_hash(value)
    if not candidates:
        return ToolResult("hash-id", "Hash Identifier", value,
                          [{"label": "Hash", "value": value},
                           {"label": "Possible types", "value": "unknown"}],
                          "Could not identify this hash format.")
    return ToolResult("hash-id", "Hash Identifier", value,
                      [{"label": "Hash", "value": value},
                       {"label": "Length", "value": str(len(value))},
                       {"label": "Possible types", "value": ", ".join(candidates)}],
                      "Likely type(s): {}.".format(", ".join(candidates)))


def run_jwt_decode(ctx: ToolContext) -> Optional[ToolResult]:
    """[23] Decode a JWT header, payload and expiry details."""
    token = ctx.options.get("token") or ctx.ask("[?] Enter JWT token: ", key="token")
    token = (token or "").strip()
    if not token:
        ctx.console.print("[red][!] No token entered.[/red]")
        return None
    try:
        decoded = decode_jwt(token)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    rows = [{"label": "Algorithm", "value": str(decoded["header"].get("alg", "unknown"))}]
    for key, value in decoded["header"].items():
        if key != "alg":
            rows.append({"label": "Header: " + key, "value": str(value)})
    for key, value in decoded["payload"].items():
        display = value
        if key in ("exp", "iat", "nbf") and isinstance(value, (int, float)):
            display = "{} ({})".format(value, _format_ts(value))
        rows.append({"label": "Payload: " + key, "value": str(display)})
    rows.append({"label": "Signature present", "value": "Yes" if decoded["signature_present"] else "No"})
    for warning in decoded["warnings"]:
        rows.append({"label": "Note", "value": warning})
    return ToolResult("jwt-decode", "JWT Decoder", "",
                      rows, "JWT decoded - header, payload and expiry report complete.")


PLUGINS = [
    Plugin("md5", "MD5 Hash Generator", "Security Utilities",
           "Generate an MD5 hash of any text.",
           run_md5, ["--text"]),
    Plugin("sha256", "SHA-256 Hash Generator", "Security Utilities",
           "Generate a SHA-256 hash of any text.",
           run_sha256, ["--text"]),
    Plugin("password-gen", "Password Generator", "Security Utilities",
           "Generate a strong random password (8-64 chars).",
           run_password_gen, ["--length"]),
    Plugin("base64", "Base64 Encoder / Decoder", "Security Utilities",
           "Encode text to Base64 or decode it back.",
           run_base64, ["--mode", "--text"]),
    Plugin("mac-lookup", "MAC Address Lookup", "Security Utilities",
           "Look up the vendor of a MAC address (OUI).",
           run_mac_lookup, ["-t/--target"], requires_authorization=True),
    Plugin("hash-id", "Hash Identifier", "Security Utilities",
           "Identify a hash type (MD5, SHA-1, SHA-256, bcrypt, Argon2...).",
           run_hash_id, ["--hash"]),
    Plugin("jwt-decode", "JWT Decoder", "Security Utilities",
           "Decode a JWT header, payload and expiry details.",
           run_jwt_decode, ["--token"]),
]
