"""Evidence management for ISF reports (Phase 4).

Each finding's evidence is redacted (secrets never reach a saved
report), hashed with SHA-256, timestamped and indexed into a
per-scan evidence bundle JSON saved alongside the report.
Identical evidence text is stored once and referenced by every
finding that produced it.

Redaction covers credential-bearing headers (Authorization, Cookie,
Set-Cookie, API-key headers), ``key=value`` secret assignments,
Bearer tokens, JWTs, URL userinfo passwords and secret query
parameters, and device-serial assignments. Phase 2 account headers
and Phase 3 full device serials are therefore stripped even if a
future producer accidentally places them in evidence text.
"""

from __future__ import annotations

import hashlib
import json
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
_INLINE_HEADER_RE = re.compile(
    r"(?i)\b(authorization|proxy-authorization|x-api-key|api-key|"
    r"apikey|x-auth-token|auth-token|x-access-token)"
    r"\s*:\s*(?!\[REDACTED\])[^\s;,\]]+")
# Secret names, longest first so e.g. auth_token wins over auth and
# accessToken/access_token over token. ``key`` is included for
# ``?key=...`` query parameters; \b keeps monkey/sort_key intact.
_SECRET_NAMES = (
    r"access[_-]?token|refresh[_-]?token|auth[_-]?token|"
    r"csrf[_-]?token|session[_-]?id|x-api-key|api[_-]?key|"
    r"auth-token|x-auth-token|x-access-token|password|passwd|pwd|"
    r"secret|token|csrf|session(?:id)?|auth|credentials?|cookie|"
    r"authorization|key")
# Quoted assignments: JSON/dict style ``"token": "abc"``,
# ``'password': 'hunter2'``, ``token="abc"``.
_QUOTED_KV_RE = re.compile(
    r"(?i)([\"']?\b(?:" + _SECRET_NAMES + r")\b[\"']?\s*[:=]\s*[\"'])"
    r"(?!\[REDACTED\])[^\"']*([\"'])")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(" + _SECRET_NAMES + r")"
    r"(\s*[:=]\s*)(?!\[REDACTED\])[^\s&,;\"'\]})]+")
_BEARER_RE = re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-+/=]+")
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")
_URL_USERINFO_RE = re.compile(
    r"([a-zA-Z][a-zA-Z0-9+.\-]*://[^/\s:@]+):([^/\s@]+)@")
_SERIAL_RE = re.compile(
    r"(?i)\b(serial(?:_masked)?\s*[:=]\s*)(?!\*{2,})[A-Za-z0-9]{6,}\b")

_SECRET_KEY_NAMES = {
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "accesstoken", "access-token", "refresh_token", "api_key",
    "apikey", "api-key", "x-api-key", "x_api_key", "authorization",
    "proxy-authorization", "cookie", "set-cookie", "set_cookie",
    "session", "sessionid", "session_id", "credential",
    "credentials", "auth", "auth_token", "auth-token", "x-auth-token",
    "x-access-token", "csrf", "csrf_token", "key",
}


def _is_secret_key(key: str) -> bool:
    # Compare with separators removed so x-api-key / x_api_key /
    # accessToken / access_token all match the same entry.
    normalized = re.sub(r"[^a-z0-9]", "", str(key or "").lower())
    return normalized in {
        re.sub(r"[^a-z0-9]", "", name) for name in _SECRET_KEY_NAMES}


def redact_text(text: Any, secrets: Iterable[str] = ()) -> str:
    """Return ``text`` with credential material replaced."""
    out = str(text or "")
    for secret in secrets:
        if secret:
            out = out.replace(str(secret), REDACTED)
    out = _HEADER_RE.sub(r"\1" + REDACTED, out)
    out = _INLINE_COOKIE_RE.sub(r"\1\2" + REDACTED, out)
    out = _INLINE_HEADER_RE.sub(r"\1: " + REDACTED, out)
    out = _BEARER_RE.sub("Bearer " + REDACTED, out)
    out = _JWT_RE.sub(REDACTED, out)
    out = _URL_USERINFO_RE.sub(r"\1:" + REDACTED + "@", out)
    out = _QUOTED_KV_RE.sub(r"\1" + REDACTED + r"\2", out)
    out = _SECRET_KV_RE.sub(r"\1\2" + REDACTED, out)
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
                      ensure_ascii=False, default=str) + "\n"


def save_evidence_bundle(bundle: dict[str, Any], path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(render_evidence_bundle(bundle), encoding="utf-8")
    return path
