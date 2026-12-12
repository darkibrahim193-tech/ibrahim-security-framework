"""Command-and-Control Indicator Intelligence (defensive IOC engine).

Loads a configurable set of indicators of compromise — domains,
IPs, SHA-256 hashes, suspicious ports, URL patterns and user-agents
— and matches observables (domains, IPs, hashes, URLs, ports)
against them.

Rules are data, not code: they live in a JSON file the analyst
controls (default: ``isf/android/data/default_iocs.json``). The
default file ships with *generic* patterns (suspicious C2 ports,
RAT panel URL paths) and clearly labelled example entries only —
it is not a live threat feed. Load your own feed for real
operations and keep it updated.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import logging
import re
from pathlib import Path
from typing import Any

from isf.android import INCONCLUSIVE, MAX_OBSERVABLE_LENGTH, MAX_OBSERVABLES, grade_risk, verdict_for_score

logger = logging.getLogger("isf")

RULE_KEYS = ("domains", "ips", "hashes", "ports", "url_patterns", "user_agents")
_HEX64_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

#: Longest URL-pattern regex accepted (500 chars).
MAX_PATTERN_LENGTH = 500
#: Most entries allowed per rule list (patterns are the expensive one).
MAX_RULE_ENTRIES = 10_000
MAX_URL_PATTERNS = 1_000
#: Largest file accepted for SHA-256 hashing (500 MB).
MAX_HASH_FILE_BYTES = 500 * 1024 * 1024

# A group that is itself quantified, e.g. "(a+)+", "(?:\\w*)*" or
# "(x{1,3})+", can make the regex engine backtrack exponentially
# (ReDoS) on a crafted observable. Such patterns are dropped with a
# warning — they come from a rules file the analyst controls, but a
# shared feed must never be able to hang the matcher.
_NESTED_QUANTIFIER_RE = re.compile(r"\([^()]*[+*?][^()]*\)[+*?]")


def _is_safe_regex(pattern: str) -> bool:
    """Return False for regexes that risk catastrophic backtracking."""
    if len(pattern) > MAX_PATTERN_LENGTH:
        return False
    if _NESTED_QUANTIFIER_RE.search(pattern):
        return False
    return True


def default_rules_path() -> Path:
    """Path of the bundled default IOC rules file."""
    return Path(__file__).resolve().parent / "data" / "default_iocs.json"


def validate_rules(rules: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Validate a rules dict; return (clean_rules, warnings).

    Invalid entries are dropped with a warning, never crash the
    load. Raises TypeError when ``rules`` is not a dict.
    """
    if not isinstance(rules, dict):
        raise TypeError("IOC rules must be a JSON object (dict)")
    clean: dict[str, Any] = {key: [] for key in RULE_KEYS}
    warnings: list[str] = []
    for domain in rules.get("domains", []) or []:
        if isinstance(domain, str) and _DOMAIN_RE.match(domain.strip().lower()):
            clean["domains"].append(domain.strip().lower())
        else:
            warnings.append("Dropped invalid IOC domain: {!r}".format(domain))
    for ip in rules.get("ips", []) or []:
        if isinstance(ip, str):
            try:
                ipaddress.ip_address(ip.strip())
                clean["ips"].append(ip.strip())
            except ValueError:
                warnings.append("Dropped invalid IOC IP: {!r}".format(ip))
        else:
            warnings.append("Dropped invalid IOC IP: {!r}".format(ip))
    for value in rules.get("hashes", []) or []:
        if isinstance(value, str) and _HEX64_RE.match(value.strip()):
            clean["hashes"].append(value.strip().lower())
        else:
            warnings.append("Dropped invalid IOC hash: {!r}".format(value))
    for port in rules.get("ports", []) or []:
        if isinstance(port, bool):
            warnings.append("Dropped invalid IOC port: {!r}".format(port))
            continue
        try:
            port_int = int(port)
            if 1 <= port_int <= 65535:
                clean["ports"].append(port_int)
            else:
                warnings.append("Dropped out-of-range IOC port: {!r}".format(port))
        except (TypeError, ValueError):
            warnings.append("Dropped invalid IOC port: {!r}".format(port))
    for pattern in rules.get("url_patterns", []) or []:
        if isinstance(pattern, str) and pattern.strip():
            try:
                re.compile(pattern)
            except re.error:
                warnings.append("Dropped invalid IOC URL pattern: {!r}".format(pattern))
                continue
            if not _is_safe_regex(pattern):
                warnings.append(
                    "Dropped unsafe IOC URL pattern (too long or nested "
                    "quantifier — ReDoS risk): {!r}".format(pattern[:80])
                )
                continue
            clean["url_patterns"].append(pattern)
        else:
            warnings.append("Dropped invalid IOC URL pattern: {!r}".format(pattern))
    for agent in rules.get("user_agents", []) or []:
        if isinstance(agent, str) and agent.strip():
            clean["user_agents"].append(agent.strip())
        else:
            warnings.append("Dropped invalid IOC user-agent: {!r}".format(agent))
    # De-duplicate, keep order, then enforce per-list size caps so a
    # bloated rules file cannot make every match scan huge lists.
    for key in clean:
        seen: set[Any] = set()
        deduped: list[Any] = []
        for item in clean[key]:
            if item not in seen:
                seen.add(item)
                deduped.append(item)
        limit = MAX_URL_PATTERNS if key == "url_patterns" else MAX_RULE_ENTRIES
        if len(deduped) > limit:
            warnings.append(
                "Truncated IOC {} list to {} entries (file had {}).".format(
                    key, limit, len(deduped)
                )
            )
            deduped = deduped[:limit]
        clean[key] = deduped
    return clean, warnings


def load_rules(path: str | Path | None = None) -> tuple[dict[str, Any], list[str]]:
    """Load and validate IOC rules from a JSON file (default rules if None).

    Returns (clean_rules, warnings). Raises FileNotFoundError or
    ValueError for a missing / malformed file.
    """
    rules_path = Path(path) if path else default_rules_path()
    if not rules_path.exists():
        raise FileNotFoundError("IOC rules file not found: {}".format(rules_path))
    try:
        # Size-capped read (see isf.android.read_text_capped).
        from isf.android import MAX_RULES_FILE_BYTES, read_text_capped

        raw = json.loads(read_text_capped(rules_path, MAX_RULES_FILE_BYTES))
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON in IOC rules file: {}".format(exc)) from exc
    return validate_rules(raw)


def match_ioc(value: str, rules: dict[str, Any]) -> list[dict[str, Any]]:
    """Match one observable value against the rules (pure function).

    Returns a list of matches: {"type", "value", "severity"}.
    Severity: domain/IP/hash match = high, port = medium, URL
    pattern / user-agent = medium.
    """
    if not isinstance(value, str) or not value.strip():
        raise ValueError("No observable value given")
    value = value.strip()
    if len(value) > MAX_OBSERVABLE_LENGTH:
        raise ValueError(
            "Observable is {} chars, over the {}-char limit.".format(
                len(value), MAX_OBSERVABLE_LENGTH
            )
        )
    matches: list[dict[str, Any]] = []
    lowered = value.lower()
    if lowered in [d.lower() for d in rules.get("domains", [])]:
        matches.append({"type": "domain", "value": value, "severity": "high"})
    if value in rules.get("ips", []):
        matches.append({"type": "ip", "value": value, "severity": "high"})
    if _HEX64_RE.match(value) and value.lower() in [h.lower() for h in rules.get("hashes", [])]:
        matches.append({"type": "hash", "value": value, "severity": "high"})
    # A bare port number, or host:port.
    port_match = re.search(r":(\d{1,5})$", value)
    if port_match:
        try:
            port = int(port_match.group(1))
            if port in rules.get("ports", []):
                matches.append({"type": "port", "value": str(port), "severity": "medium"})
        except ValueError:
            pass
    elif value.isdigit():
        try:
            if int(value) in rules.get("ports", []):
                matches.append({"type": "port", "value": value, "severity": "medium"})
        except ValueError:
            pass
    for pattern in rules.get("url_patterns", []):
        try:
            if re.search(pattern, value, re.IGNORECASE):
                matches.append({"type": "url_pattern", "value": pattern, "severity": "medium"})
        except re.error:
            continue
    for agent in rules.get("user_agents", []):
        if agent.lower() in lowered:
            matches.append({"type": "user_agent", "value": agent, "severity": "medium"})
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    for match in matches:
        key = (match["type"], str(match["value"]).lower())
        if key not in seen:
            seen.add(key)
            deduped.append(match)
    return deduped


def match_indicators(
    observables: list[str], rules: dict[str, Any]
) -> dict[str, Any]:
    """Match a list of observables against the rules (pure function).

    Returns matched/total counts, per-observable matches and a
    risk score: 30 per high-severity match, 10 per medium match,
    capped at 100.
    """
    if not isinstance(observables, list) or not all(isinstance(o, str) for o in observables):
        raise TypeError("observables must be a list of strings")
    if len(observables) > MAX_OBSERVABLES:
        raise ValueError(
            "{} observables supplied, over the {} limit.".format(
                len(observables), MAX_OBSERVABLES
            )
        )
    matched: list[dict[str, Any]] = []
    score = 0
    errors = 0
    seen_observables: set[str] = set()
    for observable in observables:
        key = observable.strip().lower()
        if key in seen_observables:
            continue
        seen_observables.add(key)
        try:
            hits = match_ioc(observable, rules)
        except ValueError:
            errors += 1
            continue
        if hits:
            matched.append({"observable": observable, "matches": hits})
            for hit in hits:
                score += 30 if hit["severity"] == "high" else 10
    score = max(0, min(100, score))
    incomplete = bool(errors) or not seen_observables
    result = {
        "total": len(observables),
        "unique_total": len(seen_observables),
        "matched": len(matched),
        "errors": errors,
        "score": score,
        "grade": INCONCLUSIVE if incomplete else grade_risk(score),
        "verdict": INCONCLUSIVE if incomplete else verdict_for_score(score),
        "incomplete": incomplete,
        "matches": matched,
    }
    logger.info("IOC match: %s/%s observables matched, score %s",
                len(matched), len(observables), score)
    return result


def hash_file_sha256(path: str | Path) -> str:
    """SHA-256 of a file (streamed) — used to match sample hashes to IOCs."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("File not found: {}".format(path))
    if not file_path.is_file():
        raise ValueError("Path is not a file: {}".format(path))
    if file_path.stat().st_size > MAX_HASH_FILE_BYTES:
        raise ValueError(
            "File exceeds the {}-byte hash limit.".format(MAX_HASH_FILE_BYTES)
        )
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()
