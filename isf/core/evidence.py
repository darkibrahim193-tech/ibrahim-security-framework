"""Evidence management for ISF reports (Phase 4).

Each finding's evidence is redacted (secrets never reach a saved
report), hashed with SHA-256, timestamped and indexed into a
per-scan evidence bundle JSON saved alongside the report.
Identical evidence text is stored once and referenced by every
finding that produced it.

Redaction covers credential-bearing headers (Authorization, Cookie,
Set-Cookie, API-key headers) including inline scheme-plus-credential
values, ``key=value`` secret assignments under plain and compound
names (``client_secret``, ``db_password``, ``private_key``,
``session_token``, signature parameters and their camelCase forms),
quoted and escaped-JSON assignments, multi-word password values in
quoted or delimited assignments, Bearer tokens, JWTs, URL userinfo
passwords, secret query parameters, private-key blocks and
device-serial assignments. Phase 2 account headers and Phase 3 full
device serials are therefore stripped even if a future producer
accidentally places them in evidence text.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Optional

REDACTED = "[REDACTED]"

_HEADER_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|"
    r"set-cookie|x-api-key|api-key|apikey|x-auth-token|auth-token|"
    r"x-access-token)\s*:\s*).*$")
# Inline Cookie/Set-Cookie: redact EVERY name=value pair, not just
# the first token (``Cookie: a=1; b=2`` must not leak ``b=2``).
_INLINE_COOKIE_RE = re.compile(
    r"(?i)\b(cookie|set-cookie)(\s*:\s*)"
    r"(?:[^\s;=]+=[^\s;,]*)(?:\s*;\s*[^\s;=]+=[^\s;,]*)*")
# Inline credential headers. An Authorization value is a scheme
# plus its credential (``Basic <base64>``, ``Bearer <token>``), so
# both tokens are consumed; Digest parameters are consumed as a
# whole. Other credential headers carry a single-token value, and
# any following word is left in place by the replacement function.
_INLINE_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|"
    r"apikey|x-auth-token|auth-token|x-access-token)"
    r"(\s*:\s*)"
    r"(digest\s+[a-z][a-z0-9_-]*\s*=\s*(?:\"[^\"]*\"|[^,\s;\]]+)"
    r"(?:\s*,\s*[a-z][a-z0-9_-]*\s*=\s*(?:\"[^\"]*\"|[^,\s;\]]+))*"
    r"|[^\s;,\]]+(?:\s+[^\s;,\]]+)?)")

# Secret assignment names. A name qualifies when a secret word is
# its final separator-delimited segment (``client_secret``,
# ``db-password``, ``aws_secret_access_key``, ``x-amz-signature``),
# its final camelCase segment (``clientSecret``, ``privateKey``),
# or a concatenated suffix (``clientsecret``, ``usertoken``).
# Concatenated ``key`` is deliberately excluded so ``monkey`` and
# ``keyboard`` stay intact, and a secret word in a non-final
# segment does not qualify, so ``token_count`` stays intact.
# ``sort_key``-style names match the pattern and are then passed
# through unchanged by _is_secret_key.
_SECRET_SUFFIX = (
    r"(?:secret|password|passwd|pwd|passphrase|token|key|signature|"
    r"credentials?|auth|session|cookie|csrf|authorization)")
_SECRET_NAME = (
    r"(?i:(?:[A-Za-z0-9]+[_\.\-])*" + _SECRET_SUFFIX + r")"
    r"|(?i:[A-Za-z0-9]+(?:secret|password|passwd|passphrase|token|"
    r"signature))"
    r"|[A-Za-z0-9]+(?:Secret|Password|Passwd|Passphrase|Pwd|Token|"
    r"Key|Signature|Credentials?|Auth|Session|Cookie|Authorization)"
    r"|(?i:(?:[A-Za-z0-9]+[_\.\-])*(?:password|passwd|passphrase|"
    r"secret|token|signature|sig|auth|credentials?)[_\.\-]"
    r"(?:value|hash|digest))"
    r"|[A-Za-z0-9]*(?:Password|Secret|Token|Signature|Auth)"
    r"(?:Value|Hash|Digest)"
    r"|(?i:session[_\-]?id|api[_\-]?key|apikey|privatekey|"
    r"secretkey|accesskey|signingkey|encryptionkey|masterkey|"
    r"oauth|sig)")
# A match must start at the beginning of the name, never inside a
# longer word: the lookbehind is what keeps ``monkey=banana``
# intact while ``client_secret=...`` is caught whole.
_NAME_START = r"(?<![A-Za-z0-9_.\-])"

# Escaped-JSON assignments: ``{\"client_secret\": \"...\"}`` as it
# appears when a JSON document is embedded inside another string.
# The closing escaped quote must be followed by a structural
# character, so an escaped quote inside the value does not end it.
_ESCAPED_KV_RE = re.compile(
    r"(\\\")(" + _NAME_START + r"(?:" + _SECRET_NAME + r"))(\\\")"
    r"(\s*:\s*)(\\\")"
    r"((?:(?!\\\"\s*(?:[,}\]]|$))[\s\S])*?)(\\\")")
# Quoted assignments: JSON/dict style ``"token": "abc"``,
# ``'password': 'correct horse'``, ``token="abc"``. The value may
# contain spaces and escaped quotes.
_QUOTED_KV_RE = re.compile(
    r"(?P<q1>[\"'])?(?P<name>" + _NAME_START + r"(?:"
    + _SECRET_NAME + r"))(?P<q2>[\"'])?(?P<sep>\s*[:=]\s*)"
    r"(?P<q3>[\"'])(?P<value>(?:\\.|(?!(?P=q3))[\s\S])*)(?P=q3)")
# Password assignments with an unquoted value: a passphrase may
# contain spaces, so the value runs to the end of its delimited
# segment (end of line, ``;``, ``,``, ``&``, closing bracket...).
_PASSWORD_NAME = (
    r"(?i:(?:[A-Za-z0-9]+[_\.\-])*(?:password|passwd|pwd|"
    r"passphrase))"
    r"|(?i:[A-Za-z0-9]+(?:password|passwd|passphrase))"
    r"|[A-Za-z0-9]+(?:Password|Passwd|Passphrase|Pwd)")
_PASSWORD_KV_RE = re.compile(
    r"(?P<q1>\\\"|[\"'])?(?P<name>" + _NAME_START + r"(?:"
    + _PASSWORD_NAME + r"))(?P<q2>\\\"|[\"'])?(?P<sep>\s*[:=]\s*)"
    r"(?P<value>(?!\\\")[^\s;,&\]})<>\"'`|]"
    r"[^\r\n;,&\]})<>\"'`|]*)")
# Plain assignments: ``client_secret=abc``, ``"token": abc``. The
# optional second token is only consumed for an Authorization
# scheme-plus-credential value (``Authorization=Basic <base64>``);
# a following assignment is never swallowed into the match.
_SECRET_KV_RE = re.compile(
    r"(?P<q1>\\\"|[\"'])?(?P<name>" + _NAME_START + r"(?:"
    + _SECRET_NAME + r"))(?P<q2>\\\"|[\"'])?(?P<sep>\s*[:=]\s*)"
    r"(?P<value>(?!\\\")[^\s&,;\"'\]})<>]+)"
    r"(?P<extra>\s+(?![A-Za-z0-9_.\-]+\s*[:=])"
    r"[^\s&,;\"'\]})<>=]+)?")
# A following assignment (``token_type=Bearer`` then another
# ``name=value``) is not a Bearer credential.
_BEARER_RE = re.compile(
    r"(?i)\bbearer\s+(?![A-Za-z0-9_.\-]+\s*=(?![=\s]))"
    r"[A-Za-z0-9._\-+/=]+")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+):([^/\s@]+)@")
_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]* )?PRIVATE KEY(?: BLOCK)?-----"
    r".*?-----END (?:[A-Z0-9 ]* )?PRIVATE KEY(?: BLOCK)?-----",
    re.DOTALL)
_SERIAL_RE = re.compile(
    r"(?i)\b(serial(?:_masked)?\s*[:=]\s*)(?!\*{2,})[A-Za-z0-9]{6,}\b")

_SECRET_KEY_NAMES = {
    "password", "passwd", "pwd", "passphrase", "secret", "token",
    "access_token", "accesstoken", "access-token", "refresh_token",
    "api_key", "apikey", "api-key", "x-api-key", "x_api_key",
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "set_cookie", "session", "sessionid", "session_id",
    "credential", "credentials", "auth", "auth_token", "auth-token",
    "x-auth-token", "x-access-token", "csrf", "csrf_token", "key",
    "signature", "sig", "oauth", "private_key", "client_secret",
}
# Compound ``*_key`` names that carry no credential material.
_INNOCUOUS_KEY_SEGMENTS = {
    ("sort", "key"), ("primary", "key"), ("foreign", "key"),
    ("public", "key"), ("cache", "key"), ("partition", "key"),
    ("row", "key"), ("index", "key"),
}
_SECRET_FINAL_SEGMENTS = {
    "secret", "password", "passwd", "pwd", "passphrase", "token",
    "key", "signature", "credential", "credentials", "auth",
    "session", "cookie", "csrf", "authorization",
}
_SECRET_VALUE_SEGMENTS = {
    "password", "passwd", "passphrase", "secret", "token",
    "signature", "sig", "auth", "credential", "credentials",
}
_CONCATENATED_SECRET_SUFFIXES = (
    "password", "passwd", "passphrase", "secret", "token",
    "signature",
)
_CONCATENATED_SECRET_NAMES = {
    "apikey", "privatekey", "secretkey", "accesskey",
    "signingkey", "encryptionkey", "masterkey", "sessionid",
    "csrftoken", "oauth", "sig",
}


def _name_segments(key: Any) -> list:
    """Split a name into lowercase separator/camelCase segments."""
    segments = []
    for part in re.split(r"[^A-Za-z0-9]+", str(key or "")):
        if not part:
            continue
        for piece in re.findall(
                r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|[0-9]+",
                part):
            segments.append(piece.lower())
    return segments


def _is_secret_key(key: str) -> bool:
    """True when ``key`` names credential material.

    Plain names (``token``), compound names ending in a secret
    segment (``client_secret``, ``dbPassword``, ``private_key``,
    ``x-amz-signature``) and concatenated forms (``clientsecret``)
    qualify. Innocuous names do not: ``monkey``, ``keyboard`` and
    ``sort_key`` carry no credential, and a secret word in a
    non-final segment (``token_count``, ``password_policy``) names
    a property of the secret, not the secret itself.
    """
    segments = _name_segments(key)
    if not segments:
        return False
    if tuple(segments) in _INNOCUOUS_KEY_SEGMENTS:
        return False
    normalized = "".join(segments)
    if normalized in {
            re.sub(r"[^a-z0-9]", "", name)
            for name in _SECRET_KEY_NAMES}:
        return True
    if segments[-1] in _SECRET_FINAL_SEGMENTS:
        return True
    if segments[-2:] == ["session", "id"]:
        return True
    if segments[-1] in ("value", "hash", "digest") and any(
            segment in _SECRET_VALUE_SEGMENTS
            for segment in segments[:-1]):
        return True
    if len(segments) == 1:
        word = segments[0]
        if word in _CONCATENATED_SECRET_NAMES:
            return True
        return any(
            word.endswith(suffix) and len(word) > len(suffix)
            for suffix in _CONCATENATED_SECRET_SUFFIXES)
    return False


def _replace_inline_header(match: "re.Match") -> str:
    name, sep, value = match.group(1), match.group(2), match.group(3)
    if value.startswith(REDACTED):
        return match.group(0)
    if name.lower() in ("authorization", "proxy-authorization"):
        # Scheme plus credential (or the whole Digest parameter
        # list): the full header value is credential material.
        return name + sep + REDACTED
    # Single-token header value; keep any following word.
    first, _, rest = value.partition(" ")
    if rest:
        return name + sep + REDACTED + " " + rest
    return name + sep + REDACTED


def _replace_escaped_kv(match: "re.Match") -> str:
    if not _is_secret_key(match.group(2)):
        return match.group(0)
    if match.group(6) == REDACTED:
        return match.group(0)
    return (match.group(1) + match.group(2) + match.group(3)
            + match.group(4) + match.group(5) + REDACTED
            + match.group(7))


def _replace_quoted_kv(match: "re.Match") -> str:
    if not _is_secret_key(match.group("name")):
        return match.group(0)
    if match.group("value") == REDACTED:
        return match.group(0)
    return ((match.group("q1") or "") + match.group("name")
            + (match.group("q2") or "") + match.group("sep")
            + match.group("q3") + REDACTED + match.group("q3"))


def _replace_password_kv(match: "re.Match") -> str:
    value = match.group("value")
    if value.startswith(REDACTED):
        return match.group(0)
    trailing = value[len(value.rstrip()):]
    return ((match.group("q1") or "") + match.group("name")
            + (match.group("q2") or "") + match.group("sep")
            + REDACTED + trailing)


def _replace_secret_kv(match: "re.Match") -> str:
    name = match.group("name")
    if not _is_secret_key(name):
        return match.group(0)
    value = match.group("value")
    if value.startswith("[REDACTED"):
        return match.group(0)
    extra = match.group("extra") or ""
    head = ((match.group("q1") or "") + name
            + (match.group("q2") or "") + match.group("sep")
            + REDACTED)
    if extra and _name_segments(name)[-1:] == ["authorization"]:
        # Authorization=Basic <base64>: scheme plus credential.
        return head
    return head + extra


def redact_text(text: Any, secrets: Iterable[str] = ()) -> str:
    """Return ``text`` with credential material replaced."""
    out = str(text or "")
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), REDACTED)
    if "PRIVATE KEY" in out:
        out = _PRIVATE_KEY_BLOCK_RE.sub(REDACTED, out)
    out = _HEADER_RE.sub(r"\1" + REDACTED, out)
    out = _INLINE_COOKIE_RE.sub(r"\1\2" + REDACTED, out)
    out = _INLINE_HEADER_RE.sub(_replace_inline_header, out)
    out = _BEARER_RE.sub("Bearer " + REDACTED, out)
    out = _JWT_RE.sub(REDACTED, out)
    out = _URL_USERINFO_RE.sub(r"\1:" + REDACTED + "@", out)
    if '\\"' in out:
        out = _ESCAPED_KV_RE.sub(_replace_escaped_kv, out)
    if '"' in out or "'" in out:
        out = _QUOTED_KV_RE.sub(_replace_quoted_kv, out)
    out = _PASSWORD_KV_RE.sub(_replace_password_kv, out)
    out = _SECRET_KV_RE.sub(_replace_secret_kv, out)
    out = _SERIAL_RE.sub(r"\1" + REDACTED, out)
    return out


def redact_value(value: Any, key: str = "") -> Any:
    """Recursively redact a JSON-able structure for report export."""
    if _is_secret_key(key) and value not in (None, "", REDACTED):
        return REDACTED
    if isinstance(value, dict):
        return {redact_text(k): redact_value(v, str(k))
                for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact_value(v) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, float) and not math.isfinite(value):
        # NaN/Inf are not valid JSON; export them as null rather
        # than emitting a document strict parsers reject.
        return None
    return value


def evidence_hash(redacted_evidence: str) -> str:
    """SHA-256 of the stored (redacted) evidence text."""
    return hashlib.sha256(
        redacted_evidence.encode("utf-8")).hexdigest()


def finding_fingerprint(finding: dict[str, Any], target: str = "") -> str:
    """Stable fingerprint for SARIF partialFingerprints."""
    basis = "|".join([
        str(finding.get("finding_type") or "unmapped"),
        str(finding.get("title") or ""),
        str(target or ""),
        str(finding.get("evidence_sha256") or ""),
    ])
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def _stamp(when: Optional[datetime] = None) -> str:
    moment = when or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


def build_evidence_bundle(findings: list[dict[str, Any]], tool: str,
                          target: str = "",
                          when: Optional[datetime] = None) -> dict[str, Any]:
    """Build the evidence bundle for one scan's prepared findings.

    Findings must already be enriched; their ``evidence`` is
    redacted here again (defence in depth) and each finding gains
    ``evidence_sha256``. Identical evidence is stored once.
    """
    captured = _stamp(when)
    entries: dict[str, dict[str, Any]] = {}
    index: dict[str, list[int]] = {}
    for position, finding in enumerate(findings):
        original = str(finding.get("evidence") or "")
        redacted = redact_text(original)
        digest = evidence_hash(redacted)
        finding["evidence"] = redacted
        finding["evidence_sha256"] = digest
        index.setdefault(digest, []).append(position)
        if digest not in entries:
            entries[digest] = {
                "sha256": digest,
                "captured_at": captured,
                "source": {
                    "tool": redact_text(tool),
                    "target": redact_text(target),
                    "finding_type": finding.get("finding_type"),
                    "title": redact_text(finding.get("title")),
                },
                "evidence": redacted,
                "redacted": redacted != original,
            }
    return {
        "tool": redact_text(tool),
        "target": redact_text(target),
        "captured_at": captured,
        "finding_count": len(findings),
        "unique_evidence_count": len(entries),
        "evidence": [entries[d] for d in sorted(entries)],
        "index": {d: index[d] for d in sorted(index)},
    }


def render_evidence_bundle(bundle: dict[str, Any]) -> str:
    return json.dumps(redact_value(bundle), indent=2,
                      ensure_ascii=False, default=str,
                      allow_nan=False) + "\n"


def save_evidence_bundle(bundle: dict[str, Any], path: Path) -> Path:
    from isf.core.secure_io import write_private_file

    return write_private_file(path, render_evidence_bundle(bundle))
