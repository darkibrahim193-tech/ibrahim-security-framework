"""ISF network plugins: ping, port scan, DNS lookup, header analyzer,
DNS resolution timing, IPv4/IPv6 detection and network quality.

Pure, unit-testable helpers (``grade_headers``, ``parse_spf_record``,
``parse_dmarc_record``) live in this module; the plugin run functions
only do I/O and call them.
"""

from __future__ import annotations

import errno
import os
import platform
import re
import socket
import ssl
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

import requests
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn

try:
    import dns.resolver
    import dns.exception
except ImportError:  # dnspython is optional at runtime
    dns = None

from isf.core.dns_engine import (
    overall_status as dns_overall_status,
    query_dns,
    reverse_name,
)
from isf.core.report import ToolResult, make_finding
from isf.core.utils import (
    escape_markup,
    TOP_100_PORTS,
    TOP_1000_PORTS,
    SSRFBlockedError,
    describe_fetch_error,
    enforce_scope_host,
    get_session,
    normalize_url,
    parse_port_range,
    resolve_host,
    safe_fetch,
    service_name,
    validate_domain,
    validate_host,
)
from isf.plugins import Plugin, ToolContext

console = Console()

# ANSI/ESC sequences in untrusted command/banner output must never
# reach the terminal raw (they could recolour or overwrite output).
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"
    r"|\x1b[()][0-9A-B]"
    r"|\x1b[@-Z\\-_]"
    r"|[\x00-\x08\x0b-\x1f\x7f-\x9f]"
)

# ---------------------------------------------------------------------------
# Security header grading (pure function — no network access)
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Security header grading (pure function — no network access)
# ---------------------------------------------------------------------------
#
# SCORING MODEL (documented weights, total 100 points):
#
#   Core headers — always applicable, 70 points:
#       HSTS                     25 points
#       Content-Security-Policy  30 points
#       X-Frame-Options          15 points
#   Hardening headers — 30 points:
#       X-Content-Type-Options   10 points
#       Referrer-Policy          10 points
#       Permissions-Policy       10 points
#   HSTS preload is a separate informational finding worth 0 points.
#
#   Grades: A >= 90, B >= 80, C >= 70, D >= 60, F < 60.
#
#   Missing OPTIONAL (hardening) headers alone can never produce Grade F:
#   a site with all three core headers good still scores 70 (Grade C).
#   A missing header is a CONFIGURATION finding, never proof of a
#   vulnerability — the output says so explicitly.
#
#   Per-header statuses: "good" (present and valid), "weak" (present but
#   weak), "missing", "invalid" (present but unrecognised / malformed),
#   "n/a" (not applicable to this response — e.g. HSTS on plain HTTP, or
#   X-Frame-Options when CSP frame-ancestors already controls framing).
#   Every deduction carries a "deduction" string explaining it.

HEADER_WEIGHTS: dict[str, int] = {
    "strict-transport-security": 25,
    "content-security-policy": 30,
    "x-frame-options": 15,
    "x-content-type-options": 10,
    "referrer-policy": 10,
    "permissions-policy": 10,
}

HEADER_LABELS: dict[str, str] = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}

HEADER_FIXES: dict[str, str] = {
    "strict-transport-security": (
        "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains"
    ),
    "content-security-policy": (
        "Add: Content-Security-Policy: default-src 'self'; script-src 'self'; "
        "object-src 'none'; frame-ancestors 'self' "
        "(adjust the sources to what the site actually loads)"
    ),
    "x-frame-options": (
        "Add: X-Frame-Options: DENY "
        "(or SAMEORIGIN to allow same-origin framing)"
    ),
    "x-content-type-options": "Add: X-Content-Type-Options: nosniff",
    "referrer-policy": (
        "Add: Referrer-Policy: strict-origin-when-cross-origin "
        "(or no-referrer)"
    ),
    "permissions-policy": (
        "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()"
    ),
}

PRELOAD_FIX = (
    "Optional: add '; preload' to Strict-Transport-Security and submit the "
    "domain at hstspreload.org — only after max-age >= 31536000 and "
    "includeSubDomains are already in place"
)

GRADE_BANDS: list[tuple[int, str]] = [(90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F")]

SCORING_MODEL_TEXT = (
    "Scoring: 100 points total — HSTS 25, CSP 30, X-Frame-Options 15, "
    "X-Content-Type-Options 10, Referrer-Policy 10, Permissions-Policy 10. "
    "Grades: A >= 90, B >= 80, C >= 70, D >= 60, F < 60. "
    "HSTS preload is a separate informational finding worth 0 points. "
    "Missing optional headers alone cannot produce Grade F: a site with "
    "HSTS, CSP and X-Frame-Options all good still scores 70 (Grade C). "
    "Not-applicable headers are excluded and the score is scaled to "
    "100, so a perfect applicable set scores 100."
)

COVERAGE_NOTES_TEXT = (
    "Configuration findings from the final response, each with the exact "
    "header value to set. Score and grade follow the documented model "
    "above; redirect chain and final URL are recorded in this report."
)


#: CWE-ready mapping for the header checks with a well-known CWE.
_HEADER_CWE = {
    "HSTS": "CWE-319",
    "CSP": "CWE-79",
    "X-Frame-Options": "CWE-1021",
}


def _finding(
    header: str, status: str, detail: str, fix: str,
    points: int, max_points: int, deduction: str = "",
) -> dict[str, object]:
    """One header finding, in the unified finding schema.

    ``deduction`` explains any lost points. A missing/weak/invalid
    header is a *configuration* finding with high confidence (the
    header value was directly observed) and low/medium severity —
    never a confirmed vulnerability.
    """
    if status in ("missing", "weak", "invalid"):
        severity = "medium" if header in ("HSTS", "CSP") else "low"
        finding_status = "configuration"
    else:
        severity = "info"
        finding_status = "informational"
    finding = make_finding(
        "{} header {}".format(header, status),
        severity=severity, confidence=95, evidence=detail,
        remediation=fix, cwe=_HEADER_CWE.get(header),
        status=finding_status,
    )
    finding.update({
        "header": header,
        "status": status,
        "detail": detail,
        "fix": fix,
        "points": points,
        "max_points": max_points,
        "deduction": deduction,
    })
    # ``status`` above is the header status (good/missing/...); the
    # schema status travels as ``finding_status`` so neither is lost.
    finding["finding_status"] = finding_status
    return finding


def _hsts_directives(value: str) -> set[str]:
    """Lower-cased directive names from an HSTS value (``max-age=...`` excluded)."""
    parts = set()
    for part in value.split(";"):
        part = part.strip().lower()
        if not part or "=" in part:
            continue
        parts.add(part)
    return parts


def _grade_hsts(
    value: Optional[str], max_points: int, is_https: bool,
) -> tuple[dict[str, object], bool]:
    """Grade HSTS. Returns ``(finding, has_preload)``.

    Scoring (of 25): max-age >= 1 year + includeSubDomains = 25 (good);
    max-age >= 1 year without includeSubDomains = 20 (-5); max-age 6-12
    months + includeSubDomains = 20 (-5); max-age 6-12 months without
    includeSubDomains = 15 (-10); any shorter positive max-age = 10 (-15);
    max-age=0 or no max-age directive = 0 (invalid). Preload is NOT
    scored here — it is a separate finding (see ``_preload_finding``).
    """
    label = "HSTS"
    fix = str(HEADER_FIXES["strict-transport-security"])
    if not is_https:
        return _finding(
            label, "n/a",
            "HSTS only applies to HTTPS; this response is plain HTTP",
            "Serve the site over HTTPS so HSTS can be applied",
            0, max_points, "0 points — HSTS is not scored on plain HTTP",
        ), False
    if value is None or not value.strip():
        return _finding(
            label, "missing", "Header not present", fix, 0, max_points,
            "-{}: header not present".format(max_points),
        ), False
    directives = _hsts_directives(value)
    has_preload = "preload" in directives
    has_subdomains = "includesubdomains" in directives
    match = re.search(r"max-age\s*=\s*(\d+)", value)
    if match is None:
        return _finding(
            label, "invalid",
            "No max-age directive found in: {}".format(value.strip()[:60]),
            fix, 0, max_points,
            "-{}: no max-age directive".format(max_points),
        ), has_preload
    max_age = int(match.group(1))
    if max_age == 0:
        return _finding(
            label, "invalid", "max-age=0 disables HSTS", fix, 0, max_points,
            "-{}: max-age=0 disables HSTS".format(max_points),
        ), has_preload
    if max_age >= 31536000 and has_subdomains:
        return _finding(
            label, "good",
            "max-age={} (>= 1 year) + includeSubDomains".format(max_age),
            "", max_points, max_points, "",
        ), has_preload
    if max_age >= 31536000:
        return _finding(
            label, "weak",
            "max-age={} but includeSubDomains is missing".format(max_age),
            fix, max_points - 5, max_points, "-5: includeSubDomains missing",
        ), has_preload
    if max_age >= 15768000 and has_subdomains:
        return _finding(
            label, "weak",
            "max-age={} is less than 1 year".format(max_age),
            fix, max_points - 5, max_points, "-5: max-age under 1 year",
        ), has_preload
    if max_age >= 15768000:
        return _finding(
            label, "weak",
            "max-age={} is less than 1 year and includeSubDomains is missing".format(max_age),
            fix, max_points - 10, max_points,
            "-10: max-age under 1 year and includeSubDomains missing",
        ), has_preload
    detail = "max-age={} is short (under 6 months)".format(max_age)
    if not has_subdomains:
        detail += "; includeSubDomains missing"
    return _finding(
        label, "weak", detail, fix, 10, max_points,
        "-15: max-age is short (under 6 months)",
    ), has_preload


def _preload_finding(
    hsts_present: bool, has_preload: bool, is_https: bool,
) -> dict[str, object]:
    """HSTS preload as its own finding — worth 0 points, always.

    Preload requires the domain to be submitted to the preload list, so
    its absence is never a deduction; it is reported so the user knows
    whether the site is preload-ready.
    """
    if not is_https:
        return _finding(
            "HSTS Preload", "n/a", "Preload only applies to HTTPS", "",
            0, 0, "0 points — not scored on plain HTTP",
        )
    if not hsts_present:
        return _finding(
            "HSTS Preload", "n/a",
            "No HSTS header, so preload cannot be set", "",
            0, 0, "0 points — preload is informational only",
        )
    if has_preload:
        return _finding(
            "HSTS Preload", "good",
            "preload directive set — the domain can be submitted to the "
            "HSTS preload list",
            "", 0, 0, "",
        )
    return _finding(
        "HSTS Preload", "optional",
        "preload directive not set (optional; the domain is not in the "
        "preload list)",
        PRELOAD_FIX, 0, 0, "0 points — preload is informational only",
    )


def _parse_csp_directives(value: str) -> dict[str, list[str]]:
    """Split a CSP value into ``{directive: [sources]}`` (lower-cased names)."""
    directives: dict[str, list[str]] = {}
    for part in value.split(";"):
        tokens = part.strip().split()
        if tokens and tokens[0].lower() not in directives:
            # Browsers honour the first occurrence of a directive.
            directives[tokens[0].lower()] = tokens[1:]
    return directives


def _grade_csp(value: Optional[str], max_points: int) -> dict[str, object]:
    """Grade CSP. Not every CSP is equally secure — the worst flaw wins.

    Scoring (of 30): restrictive policy with no unsafe sources = 30
    (good); 'unsafe-inline' (without a nonce/hash) = 20 (-10); wildcard
    or scheme sources ('*', 'https:', 'http:', 'data:') in script-src /
    default-src = 15 (-15); 'unsafe-eval', or no default-src/script-src
    at all = 10 (-20). Multiple flaws take the lowest tier.
    """
    label = "CSP"
    fix = str(HEADER_FIXES["content-security-policy"])
    if value is None or not value.strip():
        return _finding(
            label, "missing", "Header not present", fix, 0, max_points,
            "-{}: header not present".format(max_points),
        )
    directives = _parse_csp_directives(value)
    script_sources = directives.get("script-src") or directives.get("default-src") or []
    issues: list[str] = []
    tier = max_points
    if "default-src" not in directives and "script-src" not in directives:
        tier = min(tier, 10)
        issues.append("no default-src or script-src — the policy restricts almost nothing")
    if "'unsafe-eval'" in script_sources:
        tier = min(tier, 10)
        issues.append("allows 'unsafe-eval'")
    if any(s in script_sources for s in ("*", "https:", "http:", "data:")):
        tier = min(tier, 15)
        issues.append("allows wildcard or scheme sources ('*', 'https:', 'http:' or 'data:')")
    # Nonce/hash sources are quoted in a real policy
    # ('nonce-abc123'); with one present, browsers ignore
    # 'unsafe-inline', so the policy is not weak for it.
    has_nonce_or_hash = any(
        s.strip("'").startswith(
            ("nonce-", "sha256-", "sha384-", "sha512-"))
        for s in script_sources
    )
    if "'unsafe-inline'" in script_sources and not has_nonce_or_hash:
        tier = min(tier, 20)
        issues.append("allows 'unsafe-inline'")
    if tier == max_points:
        return _finding(
            label, "good", value.strip()[:80], "", max_points, max_points, "",
        )
    detail = "; ".join(issues) + " — " + value.strip()[:60]
    return _finding(
        label, "weak", detail, fix, tier, max_points,
        "-{}: {}".format(max_points - tier, "; ".join(issues)),
    )


def _grade_xfo(
    value: Optional[str], max_points: int, csp_has_frame_ancestors: bool,
) -> dict[str, object]:
    """Grade X-Frame-Options. Not applicable when CSP frame-ancestors
    already controls framing — the site is not penalised twice."""
    label = "X-Frame-Options"
    fix = str(HEADER_FIXES["x-frame-options"])
    if value is None or not value.strip():
        if csp_has_frame_ancestors:
            return _finding(
                label, "n/a",
                "Not applicable — CSP frame-ancestors already controls framing",
                "", 0, max_points,
                "0 points — covered by CSP frame-ancestors",
            )
        return _finding(
            label, "missing", "Header not present", fix, 0, max_points,
            "-{}: header not present".format(max_points),
        )
    upper = value.strip().upper()
    if upper in ("DENY", "SAMEORIGIN"):
        return _finding(
            label, "good", value.strip(), "", max_points, max_points, "",
        )
    if upper.startswith("ALLOW-FROM"):
        return _finding(
            label, "weak",
            "ALLOW-FROM is deprecated and ignored by modern browsers",
            fix, 5, max_points,
            "-{}: ALLOW-FROM is deprecated".format(max_points - 5),
        )
    return _finding(
        label, "invalid",
        "Unrecognized value: {}".format(value.strip()[:60]),
        fix, 0, max_points,
        "-{}: unrecognized value".format(max_points),
    )


def _grade_xcto(value: Optional[str], max_points: int) -> dict[str, object]:
    """Grade X-Content-Type-Options: only 'nosniff' is valid."""
    label = "X-Content-Type-Options"
    fix = str(HEADER_FIXES["x-content-type-options"])
    if value is None or not value.strip():
        return _finding(
            label, "missing", "Header not present", fix, 0, max_points,
            "-{}: header not present".format(max_points),
        )
    if value.strip().lower() == "nosniff":
        return _finding(
            label, "good", "nosniff", "", max_points, max_points, "",
        )
    return _finding(
        label, "invalid",
        "Unexpected value: {}".format(value.strip()[:60]),
        fix, 0, max_points,
        "-{}: only 'nosniff' is valid".format(max_points),
    )


_REFERRER_STRONG = {
    "no-referrer", "same-origin", "strict-origin",
    "strict-origin-when-cross-origin",
}
_REFERRER_WEAK = {
    "no-referrer-when-downgrade", "origin", "origin-when-cross-origin",
}


def _grade_referrer_policy(value: Optional[str], max_points: int) -> dict[str, object]:
    """Grade Referrer-Policy: strict policies are good, leaky ones weak,
    'unsafe-url' (full URL as referrer everywhere) is invalid."""
    label = "Referrer-Policy"
    fix = str(HEADER_FIXES["referrer-policy"])
    if value is None or not value.strip():
        return _finding(
            label, "missing", "Header not present", fix, 0, max_points,
            "-{}: header not present".format(max_points),
        )
    lowered = value.strip().lower()
    if lowered in _REFERRER_STRONG:
        return _finding(
            label, "good", value.strip()[:80], "", max_points, max_points, "",
        )
    if lowered in _REFERRER_WEAK:
        return _finding(
            label, "weak",
            "Policy '{}' sends more referrer data than the strict policies".format(value.strip()),
            fix, max_points // 2, max_points,
            "-{}: policy sends more referrer data than the strict policies".format(max_points - max_points // 2),
        )
    if lowered == "unsafe-url":
        return _finding(
            label, "invalid",
            "unsafe-url sends the full URL as the referrer to every site",
            fix, 0, max_points,
            "-{}: unsafe-url leaks the full URL".format(max_points),
        )
    return _finding(
        label, "invalid",
        "Unrecognized Referrer-Policy value: {}".format(value.strip()[:60]),
        fix, 0, max_points,
        "-{}: unrecognized value".format(max_points),
    )


def _grade_permissions_policy(
    value: Optional[str], max_points: int, feature_policy: Optional[str],
) -> dict[str, object]:
    """Grade Permissions-Policy. A policy that allows a feature for all
    origins ('=*') is weak; a present-but-deprecated Feature-Policy
    header is weak too (half points); anything unrecognised is invalid."""
    label = "Permissions-Policy"
    fix = str(HEADER_FIXES["permissions-policy"])
    if value is None or not value.strip():
        if feature_policy is not None and feature_policy.strip():
            return _finding(
                label, "weak",
                "Deprecated Feature-Policy header is set — use Permissions-Policy",
                fix, max_points // 2, max_points,
                "-{}: deprecated Feature-Policy instead of Permissions-Policy".format(max_points - max_points // 2),
            )
        return _finding(
            label, "missing", "Header not present", fix, 0, max_points,
            "-{}: header not present".format(max_points),
        )
    stripped = value.strip()
    if "=*" in stripped:
        return _finding(
            label, "weak",
            "Allows a feature for all origins ('=*'): {}".format(stripped[:60]),
            fix, max_points // 2, max_points,
            "-{}: wildcard allow ('=*')".format(max_points - max_points // 2),
        )
    if "=" not in stripped:
        return _finding(
            label, "invalid",
            "Unrecognized Permissions-Policy value: {}".format(stripped[:60]),
            fix, 0, max_points,
            "-{}: unrecognized value".format(max_points),
        )
    return _finding(
        label, "good", stripped[:80], "", max_points, max_points, "",
    )


def grade_headers(
    headers: dict[str, str], is_https: bool = True,
) -> tuple[int, str, list[dict[str, object]]]:
    """Grade a set of HTTP response headers (0-100, A-F).

    Header names are matched case-insensitively. ``is_https`` marks
    whether the final response was served over HTTPS — on plain HTTP,
    HSTS (and preload) are reported as not applicable instead of
    missing, because browsers ignore HSTS on HTTP.

    Returns ``(score, grade, findings)`` where each finding is a dict
    with ``header``, ``status`` (good / weak / missing / invalid /
    n/a), ``detail``, ``fix`` (exact header value to set), ``points``,
    ``max_points`` and ``deduction`` (why points were lost). The
    findings list has one entry per header plus a separate HSTS Preload
    finding (0 points, informational only). See the SCORING MODEL
    comment above for the weights and grade bands.
    """
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    findings: list[dict[str, object]] = []
    score = 0

    hsts_value = lowered.get("strict-transport-security")
    hsts_finding, has_preload = _grade_hsts(
        hsts_value, HEADER_WEIGHTS["strict-transport-security"], is_https,
    )
    findings.append(hsts_finding)
    score += int(hsts_finding["points"])
    findings.append(_preload_finding(
        hsts_value is not None and bool(hsts_value.strip()),
        has_preload, is_https,
    ))

    csp_value = lowered.get("content-security-policy")
    csp_finding = _grade_csp(csp_value, HEADER_WEIGHTS["content-security-policy"])
    findings.append(csp_finding)
    score += int(csp_finding["points"])
    csp_directives = (
        _parse_csp_directives(csp_value)
        if csp_value is not None and csp_value.strip() else {}
    )

    xfo_finding = _grade_xfo(
        lowered.get("x-frame-options"), HEADER_WEIGHTS["x-frame-options"],
        "frame-ancestors" in csp_directives,
    )
    findings.append(xfo_finding)
    score += int(xfo_finding["points"])

    xcto_finding = _grade_xcto(
        lowered.get("x-content-type-options"),
        HEADER_WEIGHTS["x-content-type-options"],
    )
    findings.append(xcto_finding)
    score += int(xcto_finding["points"])

    rp_finding = _grade_referrer_policy(
        lowered.get("referrer-policy"), HEADER_WEIGHTS["referrer-policy"],
    )
    findings.append(rp_finding)
    score += int(rp_finding["points"])

    pp_finding = _grade_permissions_policy(
        lowered.get("permissions-policy"),
        HEADER_WEIGHTS["permissions-policy"],
        lowered.get("feature-policy"),
    )
    findings.append(pp_finding)
    score += int(pp_finding["points"])

    # Not-applicable headers (HSTS on plain HTTP, X-Frame-Options
    # covered by CSP frame-ancestors) are excluded from the
    # denominator and the earned points are scaled to 100, so a
    # site that is perfect on every applicable header scores 100
    # instead of losing the full weight of a header that cannot
    # apply to it.
    applicable_max = sum(
        int(f["max_points"]) for f in findings
        if f["status"] != "n/a" and int(f["max_points"]) > 0)
    if applicable_max and applicable_max != 100:
        score = int(round(score * 100.0 / applicable_max))
    score = max(0, min(100, score))
    grade = next(g for threshold, g in GRADE_BANDS if score >= threshold)
    return score, grade, findings


# ---------------------------------------------------------------------------
# SPF / DMARC parsing (pure functions)
# ---------------------------------------------------------------------------

def parse_spf_record(txt_records: list[str]) -> dict[str, str]:
    """Extract SPF info from TXT records. Returns a dict of findings."""
    spf = next((r for r in txt_records if r.strip().lower().startswith("v=spf1")), None)
    if spf is None:
        return {"spf": "missing", "detail": "No v=spf1 TXT record found"}
    mechanisms = [m for m in spf.split()[1:] if not m.startswith("v=spf1")]
    ending = next((m for m in mechanisms if m in ("-all", "~all", "+all", "?all")), "none")
    # DNS-lookup mechanisms: each include:/a:/mx:/ptr:/exists: (and a
    # redirect=) can trigger a DNS lookup. RFC 7208 allows at most 10.
    lookup_terms = (
        "include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:", "redirect=",
    )
    def _bare(mechanism: str) -> str:
        # Strip the qualifier (+, -, ~, ?) so +include:/-mx/~a
        # count exactly like their unqualified forms.
        return mechanism[1:] if mechanism[:1] in "+-~?" else mechanism

    lookups = sum(
        1 for m in mechanisms
        if _bare(m) == "a" or _bare(m) == "mx"
        or _bare(m).startswith(("a/", "mx/"))
        or any(_bare(m).startswith(prefix) for prefix in lookup_terms)
    )
    verdict = {
        "-all": "strict (fail)",
        "~all": "softfail - consider -all only after verifying "
                "every legitimate sender is listed and passing",
        "+all": "DANGEROUS - allows anyone to send as this domain; "
                "replace with -all only after verifying every "
                "legitimate sender is listed and passing",
        "?all": "neutral - consider ~all/-all only after verifying "
                "every legitimate sender is listed and passing",
        "none": "no all-mechanism (loose)",
    }[ending]
    if lookups > 10:
        verdict = "INVALID - {} DNS lookups exceed the RFC 7208 limit of 10".format(lookups)
    return {
        "spf": "present",
        "detail": spf[:120],
        "mechanisms": str(len(mechanisms)),
        "lookups": str(lookups),
        "ending": ending,
        "verdict": verdict,
    }


def parse_dmarc_record(txt_records: list[str]) -> dict[str, str]:
    """Extract DMARC info from a _dmarc TXT record list."""
    record = next(
        (r for r in txt_records if r.strip().lower().startswith("v=dmarc1")), None
    )
    if record is None:
        return {"dmarc": "missing", "detail": "No _dmarc TXT record found"}
    # Anchor each tag at a tag boundary so sp= (subdomain policy)
    # is never mistaken for p=, and similar for pct=/rua=.
    policy = re.search(r"(?:^|;)\s*p=([a-z]+)", record, re.IGNORECASE)
    subdomain_policy = re.search(
        r"(?:^|;)\s*sp=([a-z]+)", record, re.IGNORECASE)
    pct = re.search(r"(?:^|;)\s*pct=(\d+)", record, re.IGNORECASE)
    rua = re.search(r"(?:^|;)\s*rua=([^;]+)", record, re.IGNORECASE)
    policy_value = policy.group(1).lower() if policy else "not set"
    advice = ""
    if policy_value == "none":
        advice = ("monitoring only - move to p=quarantine or "
                  "p=reject only after aggregate reports confirm "
                  "every legitimate sender passes alignment")
    return {
        "dmarc": "present",
        "detail": record[:120],
        "policy": policy_value,
        "subdomain_policy": (subdomain_policy.group(1).lower()
                             if subdomain_policy else "not set"),
        "pct": pct.group(1) if pct else "100",
        "rua": rua.group(1).strip() if rua else "not set",
        "advice": advice,
    }


# ---------------------------------------------------------------------------
# 01 - IP Pinger
# ---------------------------------------------------------------------------

def run_ip_ping(ctx: ToolContext) -> Optional[ToolResult]:
    """[01] Ping a host and show round-trip replies."""
    raw = ctx.target or ctx.ask("\n[?] Enter IP or domain to ping: ", key="target")
    try:
        host = validate_host(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(host):
        return None
    try:
        # Scope is enforced before the ping subprocess (and before
        # the TCP fallback), exactly like the fetch-layer tools.
        enforce_scope_host(host)
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    count_flag = "-n" if platform.system().lower() == "windows" else "-c"
    ctx.console.print("[cyan][*] Pinging {} ...[/cyan]".format(escape_markup(host)))
    try:
        result = subprocess.run(
            ["ping", count_flag, "4", host],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20,
        )
        output = result.stdout or result.stderr
        # Untrusted command output: render as plain text, never as Rich
        # markup, so "[bold red]..." in a reply cannot forge output.
        from rich.text import Text

        ctx.console.print(Text(_ANSI_RE.sub("", output)))
        success = result.returncode == 0
    except subprocess.TimeoutExpired:
        ctx.console.print("[red][!] Ping timed out.[/red]")
        return ToolResult("ip-ping", "IP Pinger", host,
                          [{"label": "Host", "value": host},
                           {"label": "Result", "value": "timeout"}],
                          "Ping timed out.")
    except FileNotFoundError:
        ctx.console.print("[red][!] 'ping' command not found on this system.[/red]")
        return None
    except OSError as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(escape_markup(exc)))
        return None
    if success:
        return ToolResult("ip-ping", "IP Pinger", host,
                          [{"label": "Host", "value": host},
                           {"label": "Result", "value": "reachable (ICMP)"}],
                          "Host {} answered ICMP ping.".format(host))
    ctx.console.print("[yellow][!] ICMP ping failed - trying TCP reachability...[/yellow]")
    target_ip = resolve_host(host)
    if not target_ip:
        return ToolResult("ip-ping", "IP Pinger", host,
                          [{"label": "Host", "value": host},
                           {"label": "Result", "value": "unreachable"}],
                          "Could not resolve host.")
    reachable_port = None
    for port in (80, 443):
        try:
            family = socket.AF_INET6 if ":" in target_ip else socket.AF_INET
            with socket.socket(family, socket.SOCK_STREAM) as sock:
                sock.settimeout(3.0)
                if sock.connect_ex((target_ip, port)) == 0:
                    reachable_port = port
            if reachable_port:
                break
        except OSError:
            pass
    if reachable_port:
        msg = "Host {} ({}) is reachable on TCP port {}.".format(host, target_ip, reachable_port)
        ctx.console.print("[green][+] {}[/green]".format(escape_markup(msg)))
    else:
        msg = "Host may be down or blocking ICMP and TCP 80/443."
        ctx.console.print("[yellow][!] {}[/yellow]".format(escape_markup(msg)))
    return ToolResult("ip-ping", "IP Pinger", host,
                      [{"label": "Host", "value": host},
                       {"label": "IP", "value": target_ip},
                       {"label": "TCP port", "value": str(reachable_port or "-")},
                       {"label": "Result", "value": "reachable" if reachable_port else "unreachable"}],
                      msg)


# ---------------------------------------------------------------------------
# 02 - Port Scanner
# ---------------------------------------------------------------------------

# connect_ex errno -> port state. Only a refusal proves "closed" and
# only a timeout proves "filtered"; anything else is reported honestly
# as "unreachable" (host/network unreachable) or "unknown" (any other
# connect error — the state cannot be determined, so it is not guessed).
_CLOSED_ERRNOS = frozenset({errno.ECONNREFUSED})
_FILTERED_ERRNOS = frozenset({errno.ETIMEDOUT})
_UNREACHABLE_ERRNOS = frozenset({errno.EHOSTUNREACH, errno.ENETUNREACH})


def _port_state_from_errno(code: int) -> str:
    """Map a connect_ex return code to a port state."""
    if code == 0:
        return "open"
    if code in _CLOSED_ERRNOS:
        return "closed"
    if code in _FILTERED_ERRNOS:
        return "filtered"
    if code in _UNREACHABLE_ERRNOS:
        return "unreachable"
    return "unknown"


def summarise_ports(ports: list[int]) -> str:
    """Short human-readable summary of a parsed port list.

    Short lists are shown in full; a long contiguous range is shown
    as "first-last (N ports)"; anything else shows the first few
    ports plus how many more there are. Only summarises — never
    invents ports.
    """
    if not ports:
        return "none"
    if len(ports) <= 10:
        return ", ".join(str(port) for port in ports)
    if ports == list(range(ports[0], ports[-1] + 1)):
        return "{}-{} ({} ports)".format(ports[0], ports[-1], len(ports))
    shown = ", ".join(str(port) for port in ports[:5])
    return "{}, ... ({} more, {} ports total)".format(
        shown, len(ports) - 5, len(ports))


# Banner grabbing limits. Response bodies are never downloaded:
# reads are capped at 4 KB and banner text at 120 chars.
BANNER_MAX_BYTES = 4096
BANNER_MAX_LEN = 120
CONNECT_TIMEOUT = 2.0
READ_TIMEOUT = 2.0

# Port -> protocol for banner grabbing. Anything else uses a passive read.
BANNER_PROTOCOLS = {
    21: "FTP", 22: "SSH", 25: "SMTP", 80: "HTTP",
    110: "POP3", 143: "IMAP", 443: "HTTPS",
}
# First line a server greeting must start with.
GREETING_PREFIXES = {"FTP": "220", "SMTP": "220", "POP3": "+OK", "IMAP": "* OK"}


def _protocol_for_port(port: int) -> str:
    """Protocol used for banner grabbing on this port ("Unknown" if none)."""
    return BANNER_PROTOCOLS.get(port, "Unknown")


def _clean_banner(text: str) -> str:
    """Make untrusted banner text safe to display: one line, capped,
    with ANSI/ESC sequences stripped."""
    return " ".join(_ANSI_RE.sub("", text or "").split())[:BANNER_MAX_LEN]


def _recv_until(sock, marker: bytes, limit: int, timeout: float) -> tuple[bytes, str]:
    """Read until marker, limit, close or timeout.

    Returns (data, reason) where reason is "complete", "closed",
    "timeout" or "limit". A timeout never raises here — the caller
    decides the banner status from the reason and the data.
    """
    sock.settimeout(timeout)
    data = b""
    while len(data) < limit:
        try:
            chunk = sock.recv(min(1024, limit - len(data)))
        except socket.timeout:
            return data, "timeout"
        except OSError:
            return data, "closed"
        if not chunk:
            return data, "closed"
        data += chunk
        if marker in data:
            return data, "complete"
    return data, "limit"


def parse_http_banner(data: bytes) -> tuple[str, str, str]:
    """Parse an HTTP response head into (server, status, status_line).

    Returns ("", "", "") when the bytes are not an HTTP response.
    ``server`` is the Server header value ("" when absent) and
    ``status`` is e.g. "200 OK". Nothing is downloaded: only the
    response head is parsed.
    """
    try:
        text = data.decode("utf-8", errors="ignore")
    except Exception:
        return "", "", ""
    head = text.split("\r\n\r\n", 1)[0]
    lines = [line for line in head.replace("\r", "\n").split("\n") if line.strip()]
    if not lines:
        return "", "", ""
    match = re.match(r"HTTP/\d\.\d\s+(\d{3})\s*(.*)", lines[0].strip())
    if not match:
        return "", "", ""
    status = "{} {}".format(match.group(1), match.group(2).strip()).strip()
    server = ""
    for line in lines[1:]:
        if line.lower().startswith("server:"):
            server = line.split(":", 1)[1].strip()
            break
    return server, status, lines[0].strip()


def _grab_http_banner(sock, host: str, read_timeout: float):
    """HEAD a web server; a limited GET only when HEAD gives nothing.

    Returns (banner, banner_status, response_status, tls_info).
    An empty banner is never treated as proof of insecurity — it is
    just reported as "No Banner Returned" / "Connection Closed".
    """
    host_header = "[{}]".format(host) if ":" in host else host
    request = ("HEAD / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n"
               .format(host_header))
    try:
        sock.sendall(request.encode("ascii", errors="ignore"))
    except OSError:
        return "", "Connection Closed", "-", {}
    data, reason = _recv_until(sock, b"\r\n\r\n", BANNER_MAX_BYTES, read_timeout)
    if not data:
        # HEAD gave nothing: one limited GET on the same connection,
        # then stop. A closed socket fails here and is reported.
        try:
            sock.sendall(("GET / HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n"
                          .format(host_header)).encode("ascii", errors="ignore"))
        except OSError:
            return "", "Connection Closed", "-", {}
        data, reason = _recv_until(sock, b"\r\n\r\n", BANNER_MAX_BYTES, read_timeout)
    if not data:
        return "", ("Timeout" if reason == "timeout" else "Connection Closed"), "-", {}
    server, status, status_line = parse_http_banner(data)
    if not status:
        return "", "Protocol Mismatch", "-", {}
    return _clean_banner(server or status_line), "Banner Retrieved", status, {}


def _grab_line_banner(sock, read_timeout: float, expected_prefix=None):
    """Read one greeting/identification line. Returns (banner, status)."""
    data, reason = _recv_until(sock, b"\n", BANNER_MAX_BYTES, read_timeout)
    if not data:
        return "", "Timeout" if reason == "timeout" else "Connection Closed"
    line = _clean_banner(data.decode("utf-8", errors="ignore").split("\n")[0])
    if not line:
        return "", "No Banner Returned"
    if expected_prefix and not line.startswith(expected_prefix):
        return "", "Protocol Mismatch"
    return line, "Banner Retrieved"


def _grab_generic_banner(sock, read_timeout: float):
    """Passive read for ports with no known protocol. Returns (banner, status)."""
    try:
        sock.settimeout(read_timeout)
        data = sock.recv(1024)
    except socket.timeout:
        return "", "Timeout"
    except OSError:
        return "", "Connection Closed"
    if not data:
        return "", "Connection Closed"
    banner = _clean_banner(data.decode("utf-8", errors="ignore"))
    if not banner:
        return "", "No Banner Returned"
    return banner, "Banner Retrieved"


def _cert_info(secure_sock) -> dict:
    """Extract TLS version + certificate details from a TLS socket."""
    info: dict[str, str] = {}
    try:
        info["version"] = secure_sock.version() or ""
    except Exception:
        pass
    try:
        cert = secure_sock.getpeercert() or {}
    except Exception:
        return info

    def _first(d, key):
        for item in d.get(key, ()):  # ((('commonName', 'x'),), ...)
            for pair in item:
                if pair[0] == "commonName":
                    return pair[1]
        return ""

    info["common_name"] = _first(cert, "subject")
    info["issuer"] = ", ".join(
        "{}={}".format(k, v) for item in cert.get("issuer", ()) for k, v in item)
    info["expiry"] = str(cert.get("notAfter", ""))
    info["subject"] = ", ".join(
        "{}={}".format(k, v) for item in cert.get("subject", ()) for k, v in item)
    return {k: v for k, v in info.items() if v}


def _grab_https_banner(host: str, sock, cafile, read_timeout: float):
    """TLS handshake (verification ON) + HEAD over TLS.

    Returns (banner, banner_status, response_status, tls_info).
    Verification is never disabled: a bad certificate is rejected
    and reported as a protocol mismatch, with the reason in tls_info.
    """
    try:
        context = ssl.create_default_context(cafile=cafile)
    except OSError as exc:
        return "", "Protocol Mismatch", "-", {
            "error": "Could not load CA file: {}".format(exc)}
    try:
        secure = context.wrap_socket(sock, server_hostname=host)
    except ssl.SSLCertVerificationError as exc:
        return "", "Protocol Mismatch", "-", {
            "error": "TLS certificate verification failed: {}".format(exc)}
    except ssl.SSLError as exc:
        return "", "Protocol Mismatch", "-", {
            "error": "TLS handshake failed: {}".format(exc)}
    except socket.timeout:
        return "", "Timeout", "-", {}
    except OSError as exc:
        return "", "Connection Closed", "-", {"error": str(exc)}
    try:
        tls_info = _cert_info(secure)
        banner, status, response_status, _ = _grab_http_banner(
            secure, host, read_timeout)
        if banner:
            parts = [banner]
            version = tls_info.get("version", "")
            if version:
                parts.append(version if version.startswith("TLS") else "TLS {}".format(version))
            if tls_info.get("common_name"):
                parts.append("CN={}".format(tls_info["common_name"]))
            banner = _clean_banner(" | ".join(parts))
        return banner, status, response_status, tls_info
    finally:
        try:
            secure.close()
        except Exception:
            pass


def _grab_banner(protocol: str, host: str, sock, cafile, read_timeout: float):
    """Dispatch to the protocol-aware grabber.

    Returns (banner, banner_status, response_status, tls_info).
    Sends nothing intrusive: HTTP(S) sends only HEAD (GET only when
    HEAD gives nothing), greetings are read-only, and nothing
    received from a remote service is ever executed.
    """
    if protocol == "HTTP":
        return _grab_http_banner(sock, host, read_timeout)
    if protocol == "HTTPS":
        return _grab_https_banner(host, sock, cafile, read_timeout)
    if protocol == "SSH":
        banner, status = _grab_line_banner(sock, read_timeout, "SSH-")
        return banner, status, "-", {}
    if protocol in GREETING_PREFIXES:
        banner, status = _grab_line_banner(
            sock, read_timeout, GREETING_PREFIXES[protocol])
        return banner, status, "-", {}
    banner, status = _grab_generic_banner(sock, read_timeout)
    return banner, status, "-", {}


def _check_port(args) -> dict:
    """Connect to one port and optionally grab a protocol-aware banner.

    args: (host, port, grab_banner[, cafile, connect_timeout,
    read_timeout, protocol]). ``protocol`` is a test seam only — when
    omitted it is derived from the port number. Returns a dict:
    port, state, protocol, banner, banner_status, response_status,
    tls. A banner is only grabbed for open ports. The scan never
    crashes when grabbing fails — every failure becomes a
    banner_status, never an exception.
    """
    host = args[0]
    port = args[1]
    grab_banner = args[2] if len(args) > 2 else False
    cafile = args[3] if len(args) > 3 else None
    connect_timeout = args[4] if len(args) > 4 else CONNECT_TIMEOUT
    read_timeout = args[5] if len(args) > 5 else READ_TIMEOUT
    protocol = args[6] if len(args) > 6 else None
    protocol = protocol or _protocol_for_port(port)
    result: dict = {"port": port, "state": "unknown", "protocol": protocol,
                    "banner": "", "banner_status": "-", "response_status": "-",
                    "tls": {}}
    family = socket.AF_INET6 if ":" in str(host) else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(connect_timeout)
            state = _port_state_from_errno(sock.connect_ex((host, port)))
            result["state"] = state
            if state != "open" or not grab_banner:
                return result
            try:
                banner, banner_status, response_status, tls_info = _grab_banner(
                    protocol, host, sock, cafile, read_timeout)
            except Exception as exc:  # a grabber must never kill the scan
                banner, banner_status = "", "No Banner Returned"
                response_status, tls_info = "-", {
                    "error": "Banner grab failed: {}: {}".format(
                        type(exc).__name__, exc)}
            result.update({"banner": banner, "banner_status": banner_status,
                           "response_status": response_status, "tls": tls_info})
            return result
    except OSError:
        result["state"] = "unknown"
        return result


def run_port_scan(ctx: ToolContext) -> Optional[ToolResult]:
    """[02] Scan ports on a host, with ranges, presets and banner grab."""
    raw = ctx.target or ctx.ask("\n[?] Enter IP or domain to scan: ", key="target")
    try:
        host = validate_host(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(host):
        return None
    target_ip = resolve_host(host)
    if not target_ip:
        ctx.console.print("[red][!] Could not resolve host.[/red]")
        return None
    if ctx.options.get("top1000"):
        ports = list(TOP_1000_PORTS)
        spec_label = "top-1000 preset"
    elif ctx.options.get("top100"):
        ports = list(TOP_100_PORTS)
        spec_label = "top-100 preset"
    else:
        spec = ctx.options.get("ports") or ctx.ask(
            "[?] Ports: single port 443 | range 1-1000 | multiple 22,80,443 "
            "| preset top100/top1000.\n"
            "    NOTE: '1000' means only port 1000; '1-1000' means ports "
            "1 to 1000.\n"
            "[?] Enter ports [top100]: ",
            key="ports", default="top100",
        )
        if spec.strip().lower() == "top1000":
            ports, spec_label = list(TOP_1000_PORTS), "top-1000 preset"
        elif spec.strip().lower() == "top100":
            ports, spec_label = list(TOP_100_PORTS), "top-100 preset"
        else:
            try:
                ports = parse_port_range(spec)
            except ValueError as exc:
                ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
                return None
            spec_label = spec
    grab_banner = bool(ctx.options.get("banner"))
    if ctx.interactive and not ctx.options.get("banner"):
        answer = ctx.ask("[?] Grab service banners? (y/n) [n]: ")
        grab_banner = answer.strip().lower() in ("y", "yes")

    def _opt_timeout(key: str, default: float) -> float:
        try:
            value = float(ctx.options.get(key) or default)
            return value if value > 0 else default
        except (TypeError, ValueError):
            return default

    connect_timeout = _opt_timeout("connect_timeout", CONNECT_TIMEOUT)
    read_timeout = _opt_timeout("read_timeout", READ_TIMEOUT)
    cafile = ctx.options.get("cafile") or None
    if cafile and not os.path.isfile(cafile):
        ctx.console.print("[red][!] CA file not found: {}[/red]".format(escape_markup(cafile)))
        return None
    ctx.console.print(
        "[cyan][*] Scanning {} port(s): {} on {} ({}) [{}] ...[/cyan]".format(
            len(ports), summarise_ports(ports), escape_markup(host),
            escape_markup(target_ip), escape_markup(spec_label))
    )
    open_rows: list[dict[str, object]] = []
    counts = {"open": 0, "closed": 0, "filtered": 0, "unreachable": 0, "unknown": 0}
    tls_info: dict[str, dict] = {}
    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
        BarColumn(), TextColumn("{task.completed}/{task.total}"),
        console=ctx.console, transient=True,
    ) as progress:
        task = progress.add_task("Scanning ports...", total=len(ports))
        with ThreadPoolExecutor(max_workers=min(ctx.threads, 50)) as pool:
            for checked in pool.map(
                _check_port,
                [(target_ip, p, grab_banner, cafile, connect_timeout, read_timeout)
                 for p in ports],
            ):
                counts[checked["state"]] += 1
                if checked["tls"]:
                    tls_info[str(checked["port"])] = checked["tls"]
                if checked["state"] == "open":
                    open_rows.append({
                        "port": checked["port"],
                        "service": service_name(checked["port"]),
                        "state": "open",
                        "protocol": checked["protocol"],
                        "banner": checked["banner"],
                        "banner_status": checked["banner_status"],
                        "response_status": checked["response_status"],
                    })
                progress.advance(task)
    summary = (
        "Scan complete: {} open, {} closed, {} filtered, {} unreachable, "
        "{} unknown ({} port(s) checked on {}).".format(
            counts["open"], counts["closed"], counts["filtered"],
            counts["unreachable"], counts["unknown"], len(ports), host)
    )
    ctx.console.print("\n[bold]{}[/bold]".format(escape_markup(summary)))
    extra: dict[str, object] = {"ports_checked": len(ports),
                                "open": counts["open"], "closed": counts["closed"],
                                "filtered": counts["filtered"],
                                "unreachable": counts["unreachable"],
                                "unknown": counts["unknown"],
                                "preset": spec_label}
    if tls_info:
        extra["tls"] = tls_info
    return ToolResult("port-scan", "Port Scanner", host, open_rows, summary, extra)


# ---------------------------------------------------------------------------
# 03 - DNS Lookup
# ---------------------------------------------------------------------------

_DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "CAA")

# Public fallback resolvers, used ONLY when the system resolver cannot
# be initialised — the normal state on Termux / NetHunter rootless,
# where /etc/resolv.conf is absent. No root access is needed.
FALLBACK_NAMESERVERS = ("8.8.8.8", "1.1.1.1")


def make_resolver(timeout: int = 10):
    """Build a dnspython resolver, with a public fallback on Termux.

    Returns ``(resolver, used_fallback)``. The system resolver is
    always preferred when it can be configured; the public fallback
    (Google 8.8.8.8, Cloudflare 1.1.1.1) is used only when
    ``dns.resolver.Resolver()`` fails or finds no nameservers.
    """
    if dns is None:
        raise RuntimeError("dnspython is not installed.")
    try:
        resolver = dns.resolver.Resolver()
        if not resolver.nameservers:
            raise dns.exception.DNSException("No nameservers configured.")
        used_fallback = False
    except (dns.exception.DNSException, OSError):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(FALLBACK_NAMESERVERS)
        used_fallback = True
    # Per-nameserver attempt timeout stays well below the total
    # lifetime, so a stalled first resolver cannot starve the
    # fallback nameservers inside the same budget.
    resolver.lifetime = timeout
    resolver.timeout = min(2.0, max(0.5, float(timeout) / 3.0))
    return resolver, used_fallback


def run_dns_lookup(ctx: ToolContext) -> Optional[ToolResult]:
    """[03] DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA/CAA/PTR) + SPF/DMARC check."""
    if dns is None:
        ctx.console.print(
            "[red][!] dnspython is not installed. Install it with:[/red]\n"
            "pip install dnspython   (inside your virtual environment)"
        )
        return None
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    try:
        domain = validate_domain(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(domain):
        return None
    try:
        resolver, used_fallback = make_resolver(timeout=ctx.timeout)
    except RuntimeError:
        ctx.console.print("[red][!] dnspython is not installed.[/red]")
        return None
    rows: list[dict[str, str]] = []
    if used_fallback:
        ctx.console.print(
            "[yellow][!] System resolver unavailable (Termux/NetHunter?) - "
            "using public resolvers {}.[/yellow]".format(", ".join(FALLBACK_NAMESERVERS))
        )
        rows.append({
            "label": "Resolver",
            "value": "public fallback ({}) - system resolver unavailable".format(
                ", ".join(FALLBACK_NAMESERVERS)
            ),
        })
    txt_records: list[str] = []
    queries = []
    statuses = {}
    records = {}
    for rtype in _DNS_TYPES:
        try:
            # Phase 6: DNS-layer scope, checked before each query.
            enforce_scope_host(domain)
        except SSRFBlockedError as exc:
            ctx.console.print("[red][!] {}[/red]".format(
                escape_markup(describe_fetch_error(exc))))
            return None
        result = query_dns(domain, rtype, timeout=ctx.timeout,
                           resolver=resolver)
        queries.append(result)
        statuses[rtype] = result.status
        records[rtype] = result.values
        if result.values:
            for value in result.values:
                rows.append({"label": rtype, "value": value})
                if rtype == "TXT":
                    txt_records.append(value)
        elif result.status == "NXDOMAIN":
            rows.append({"label": rtype,
                         "value": "NXDOMAIN - domain does not exist"})
            break
        elif result.status == "NO_DATA":
            rows.append({"label": rtype, "value": "NO_DATA"})
        else:
            rows.append({"label": rtype,
                         "value": "not checked ({})".format(result.status)})
    # PTR for the addresses the domain itself resolved to.
    for ip in (records.get("A", []) + records.get("AAAA", []))[:3]:
        ptr_name = reverse_name(ip)
        if not ptr_name:
            continue
        try:
            enforce_scope_host(ptr_name)
        except SSRFBlockedError:
            rows.append({"label": "PTR {}".format(ip),
                         "value": "not checked (outside declared scope)"})
            continue
        result = query_dns(ptr_name, "PTR", timeout=ctx.timeout,
                           resolver=resolver)
        queries.append(result)
        if result.values:
            for value in result.values:
                rows.append({"label": "PTR {}".format(ip), "value": value})
        elif result.status == "NO_DATA":
            rows.append({"label": "PTR {}".format(ip), "value": "NO_DATA"})
        elif result.status == "NXDOMAIN":
            rows.append({"label": "PTR {}".format(ip),
                         "value": "NXDOMAIN - no reverse record"})
        else:
            rows.append({"label": "PTR {}".format(ip),
                         "value": "not checked ({})".format(result.status)})
    txt_checked = statuses.get("TXT") in ("SUCCESS", "NO_DATA", "NXDOMAIN")
    spf = parse_spf_record(txt_records)
    if txt_checked:
        rows.append({"label": "SPF",
                     "value": "{} - {}".format(spf["spf"], spf["detail"])})
        if spf.get("verdict"):
            rows.append({"label": "SPF policy", "value": spf["verdict"]})
        if spf.get("lookups"):
            rows.append({"label": "SPF lookups",
                         "value": "{}/10 DNS lookups".format(spf["lookups"])})
    else:
        rows.append({"label": "SPF", "value": "not checked ({})".format(
            statuses.get("TXT", "UNKNOWN"))})
    dmarc_scope_blocked = False
    dmarc_result = None
    try:
        # _dmarc.<domain> is a different name: it needs its own
        # scope coverage (e.g. '*.example.com'), checked pre-query.
        enforce_scope_host("_dmarc." + domain)
    except SSRFBlockedError:
        dmarc_scope_blocked = True
    if not dmarc_scope_blocked:
        dmarc_result = query_dns("_dmarc." + domain, "TXT",
                                 timeout=ctx.timeout, resolver=resolver)
        queries.append(dmarc_result)
    dmarc_checked = dmarc_result is not None and dmarc_result.answered
    dmarc = parse_dmarc_record(
        dmarc_result.values if dmarc_result is not None else [])
    if dmarc_scope_blocked:
        rows.append({"label": "DMARC", "value": "not checked - "
                     "_dmarc.{} is outside the declared scope".format(domain)})
    elif dmarc_checked:
        rows.append({"label": "DMARC",
                     "value": "{} - {}".format(dmarc["dmarc"],
                                               dmarc["detail"])})
        if dmarc.get("policy"):
            rows.append({"label": "DMARC policy",
                         "value": "p={}".format(dmarc["policy"])})
        if dmarc.get("advice"):
            rows.append({"label": "DMARC advice",
                         "value": dmarc["advice"]})
    else:
        rows.append({"label": "DMARC", "value": "not checked ({})".format(
            dmarc_result.status if dmarc_result else "UNKNOWN")})
    # DNSSEC presence: DS (parent) + DNSKEY (zone) via the engine.
    # Presence only; a failed query is "not checked", never absent.
    dnssec = {"ds": [], "dnskey": [], "status": "UNKNOWN"}
    if "NXDOMAIN" in statuses.values():
        dnssec["status"] = "NXDOMAIN"
        rows.append({"label": "DNSSEC",
                     "value": "NXDOMAIN - domain does not exist"})
    else:
        dnssec_failed = []
        for rtype in ("DS", "DNSKEY"):
            try:
                enforce_scope_host(domain)
            except SSRFBlockedError:
                dnssec_failed.append("SCOPE_BLOCKED")
                continue
            result = query_dns(domain, rtype, timeout=ctx.timeout,
                               resolver=resolver)
            queries.append(result)
            statuses[rtype] = result.status
            dnssec[rtype.lower()] = result.values[:10]
            if not result.answered:
                dnssec_failed.append(result.status)
        if dnssec["ds"] or dnssec["dnskey"]:
            dnssec["status"] = "SUCCESS"
            rows.append({"label": "DNSSEC",
                         "value": "present ({} DS, {} DNSKEY record(s))"
                                  .format(len(dnssec["ds"]),
                                          len(dnssec["dnskey"]))})
        elif dnssec_failed:
            dnssec["status"] = dnssec_failed[0]
            rows.append({"label": "DNSSEC",
                         "value": "not checked ({})".format(
                             dnssec_failed[0])})
        else:
            dnssec["status"] = "NO_DATA"
            rows.append({"label": "DNSSEC",
                         "value": "no DS/DNSKEY records found"})
    overall = dns_overall_status(queries)
    record_count = sum(len(v) for v in records.values())
    summary = "DNS lookup for {}: {} record(s) found, status {}.".format(
        domain, record_count, overall)
    return ToolResult(
        "dns-lookup", "DNS Lookup", domain, rows, summary,
        {"status": overall, "statuses": statuses, "records": records,
         "spf": spf if txt_checked else {"spf": "not checked"},
         "dmarc": dmarc if dmarc_checked else {"dmarc": "not checked"},
         "dnssec": dnssec,
         "queries": [q.to_dict() for q in queries]})

# ---------------------------------------------------------------------------
# 04 - Security Header Analyzer
# ---------------------------------------------------------------------------

def run_header_analyzer(ctx: ToolContext) -> Optional[ToolResult]:
    """[04] Analyse security headers, score 0-100 and grade A-F."""
    raw = ctx.target or ctx.ask(
        "\n[?] Enter website URL (e.g. https://example.com): ", key="target"
    )
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    if not ctx.require_authorization(url):
        return None
    ctx.console.print("[cyan][*] Fetching headers from {} ...[/cyan]".format(escape_markup(url)))
    session = get_session(timeout=ctx.timeout)
    try:
        response = safe_fetch(
            session, url, timeout=ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(describe_fetch_error(exc))))
        return ToolResult(
            "header-analyzer", "Security Header Analyzer", url,
            [{"label": "URL", "value": url},
             {"label": "Result", "value": "BLOCKED - {}".format(exc)}],
            "Fetch blocked by SSRF protection: {}.".format(exc),
        )
    except requests.exceptions.ConnectionError:
        ctx.console.print("[red][!] Connection failed. Site may be down.[/red]")
        return None
    except requests.exceptions.Timeout:
        ctx.console.print("[red][!] Request timed out.[/red]")
        return None
    except requests.RequestException as exc:
        ctx.console.print("[red][!] Request failed: {}[/red]".format(escape_markup(exc)))
        return None
    finally:
        try:
            session.close()
        except Exception:
            pass
    headers = dict(response.headers)
    final_url = response.url or url
    status_code = response.status_code
    # Redirect chain recorded by safe_fetch (each hop: {"url", "status"});
    # the last hop is the final response.
    chain = list(getattr(response, "isf_redirect_chain", []) or [])
    is_https = final_url.lower().startswith("https://")
    score, grade, findings = grade_headers(headers, is_https=is_https)
    if len(chain) <= 1:
        redirect_text = "No redirects — direct response"
    else:
        redirect_text = " -> ".join(
            "{} {}".format(hop.get("status", "?"), hop.get("url", "?"))
            for hop in chain
        )
    rows: list[dict[str, str]] = [
        {"label": "Final URL", "value": final_url},
        {"label": "HTTP Status", "value": "{} {}".format(status_code, response.reason or "")},
        {"label": "Redirect chain", "value": redirect_text},
        {"label": "Score", "value": "{}/100".format(score)},
        {"label": "Grade", "value": grade},
        {"label": "Scoring model", "value": SCORING_MODEL_TEXT},
    ]
    header_findings = [f for f in findings if f["header"] != "HSTS Preload"]
    for finding in findings:
        if finding["status"] == "good":
            value = "GOOD - {} ({}/{} points)".format(
                finding["detail"], finding["points"], finding["max_points"])
        elif finding["status"] == "n/a":
            value = "NOT APPLICABLE - {} ({} points; {})".format(
                finding["detail"], finding["points"], finding["deduction"])
        else:
            value = "{} - {} ({}/{} points; {})".format(
                finding["status"].upper(), finding["detail"],
                finding["points"], finding["max_points"], finding["deduction"])
        rows.append({"label": finding["header"], "value": value})
        if finding["status"] in ("missing", "weak", "invalid") and finding["fix"]:
            rows.append({"label": "Fix: " + finding["header"], "value": finding["fix"]})
    rows.append({"label": "Coverage notes", "value": COVERAGE_NOTES_TEXT})
    good_count = sum(1 for f in header_findings if f["status"] == "good")
    summary = (
        "Security headers: {}/100, Grade {}. {}/{} header checks good. "
        "Final URL: {} (HTTP {}).".format(
            score, grade, good_count, len(header_findings), final_url, status_code)
    )
    return ToolResult(
        "header-analyzer", "Security Header Analyzer", url, rows, summary,
        {"score": score, "grade": grade, "final_url": final_url,
         "status_code": status_code, "redirect_chain": chain,
         "is_https": is_https, "findings": findings},
        findings=[f for f in findings
                  if f["status"] in ("missing", "weak", "invalid")],
    )


# ---------------------------------------------------------------------------
# 39 - DNS Resolution Time
# ---------------------------------------------------------------------------

DNS_TIMING_SAMPLES = 3


def _measure_via_getaddrinfo(domain: str, samples: int, label: str,
                             timeout: float = 10) -> dict:
    """Time the system stub resolver (socket.getaddrinfo), bounded.

    Each sample runs in a worker thread with a real deadline, so a
    stalled stub resolver reports TIMEOUT instead of hanging.
    Scope is enforced before every sample.
    """
    times: list[Optional[float]] = []
    statuses: list[str] = []
    error = ""
    for _ in range(samples):
        enforce_scope_host(domain)
        start = time.monotonic()

        def _lookup():
            return socket.getaddrinfo(
                domain, None, proto=socket.IPPROTO_TCP)

        pool = ThreadPoolExecutor(max_workers=1)
        try:
            future = pool.submit(_lookup)
            try:
                future.result(timeout=max(0.1, float(timeout)))
            except Exception as exc:
                times.append(None)
                if isinstance(exc, OSError):
                    statuses.append("NETWORK_ERROR")
                    error = "{}: {}".format(type(exc).__name__, exc)
                else:
                    statuses.append("TIMEOUT")
                    error = "TIMEOUT: system resolver did not answer"
            else:
                times.append(round((time.monotonic() - start) * 1000.0, 2))
                statuses.append("SUCCESS")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
    ok = [ms for ms in times if ms is not None]
    return {"times": times,
            "average_ms": round(sum(ok) / len(ok), 2) if ok else None,
            "resolver": label, "error": error,
            "statuses": statuses,
            "status": "SUCCESS" if ok else
                      (statuses[0] if statuses else "UNKNOWN")}


def measure_dns_time(domain: str, samples: int = DNS_TIMING_SAMPLES,
                     timeout: int = 10) -> dict:
    """Measure real DNS resolution time for a domain.

    Runs ``samples`` real A-record queries through the shared DNS
    engine (system nameservers first, public fallback resolvers
    next, per-attempt timeouts, TCP 53 fallback) and times each
    one. Returns per-query times in ms (None for a failed query),
    the average over successful queries, the resolver used, the
    classified status of every sample and any error. No fake
    numbers: a failed query is reported as failed with its status
    (TIMEOUT is "not checked", never a missing record), never as
    0 ms. When direct DNS is inconclusive in this environment
    (UDP/53 blocked), the system stub resolver is timed instead
    and labelled as such; an answered NXDOMAIN/NO_DATA is a real
    answer and is not masked by the stub fallback.
    """
    if dns is None:
        return _measure_via_getaddrinfo(
            domain, samples,
            "system getaddrinfo (dnspython not installed)",
            timeout=timeout)
    try:
        resolver, used_fallback = make_resolver(timeout=timeout)
    except RuntimeError as exc:
        return {"times": [], "average_ms": None,
                "resolver": "dnspython (unavailable: {})".format(exc),
                "error": str(exc), "statuses": [], "status": "UNKNOWN"}
    names = ", ".join(str(n) for n in resolver.nameservers) or "?"
    resolver_label = "{} ({})".format(
        names, "fallback resolver" if used_fallback else "system resolver")
    times: list[Optional[float]] = []
    statuses: list[str] = []
    error = ""
    for _ in range(samples):
        enforce_scope_host(domain)
        start = time.monotonic()
        result = query_dns(domain, "A", timeout=timeout,
                           resolver=resolver)
        statuses.append(result.status)
        if result.status == "SUCCESS" and result.values:
            times.append(round((time.monotonic() - start) * 1000.0, 2))
        else:
            times.append(None)
            error = "{}: {}".format(result.status,
                                    result.error or "no A record")
    ok = [ms for ms in times if ms is not None]
    if not ok and statuses and all(
            st not in ("SUCCESS", "NO_DATA", "NXDOMAIN")
            for st in statuses):
        # Direct DNS inconclusive (blocked/throttled): time the
        # system stub resolver instead and say so.
        stub = _measure_via_getaddrinfo(
            domain, samples,
            "system getaddrinfo (direct DNS blocked in this environment)",
            timeout=timeout)
        stub["direct_statuses"] = statuses
        return stub
    average = round(sum(ok) / len(ok), 2) if ok else None
    return {"times": times, "average_ms": average,
            "resolver": resolver_label, "error": error,
            "statuses": statuses,
            "status": "SUCCESS" if ok else
                      (statuses[0] if statuses else "UNKNOWN")}


def run_dns_timing(ctx: ToolContext) -> Optional[ToolResult]:
    """[39] Measure real DNS resolution time for a domain."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    try:
        domain = validate_domain(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(domain):
        return None
    ctx.console.print(
        "[cyan][*] Timing DNS resolution for {} ({} queries) ...[/cyan]".format(
            escape_markup(domain), DNS_TIMING_SAMPLES))
    try:
        result = measure_dns_time(domain, samples=DNS_TIMING_SAMPLES,
                                  timeout=ctx.timeout)
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    rows = [
        {"label": "Domain", "value": domain},
        {"label": "Resolver", "value": result["resolver"]},
        {"label": "Status", "value": result.get("status", "UNKNOWN")},
    ]
    statuses = result.get("statuses") or []
    for index, ms in enumerate(result["times"], 1):
        status = statuses[index - 1] if index - 1 < len(statuses) else ""
        rows.append({"label": "Query {} time".format(index),
                     "value": "{:.2f} ms".format(ms) if ms is not None
                     else "failed ({})".format(status or "UNKNOWN")})
    if result["average_ms"] is None:
        status = result.get("status", "UNKNOWN")
        not_checked = status not in ("SUCCESS", "NO_DATA", "NXDOMAIN")
        rows.append({"label": "Result",
                     "value": ("not checked ({}): {}".format(
                         status, result["error"] or "no answer")
                         if not_checked else
                         "All queries failed: {}".format(
                             result["error"] or "resolution failed"))})
        summary = "DNS resolution for {} failed: {}.".format(
            domain,
            "not checked ({})".format(status) if not_checked
            else result["error"] or "no answer")
    else:
        ok = [ms for ms in result["times"] if ms is not None]
        rows.append({"label": "Average",
                     "value": "{:.2f} ms ({} of {} queries answered)".format(
                         result["average_ms"], len(ok), len(result["times"]))})
        rows.append({"label": "Fastest", "value": "{:.2f} ms".format(min(ok))})
        rows.append({"label": "Slowest", "value": "{:.2f} ms".format(max(ok))})
        summary = "DNS resolution for {} averaged {:.2f} ms via {}.".format(
            domain, result["average_ms"], result["resolver"])
    return ToolResult("dns-timing", "DNS Resolution Time", domain, rows, summary,
                      {"average_ms": result["average_ms"],
                       "resolver": result["resolver"],
                       "status": result.get("status", "UNKNOWN"),
                       "statuses": result.get("statuses", []),
                       "samples": result["times"]})


# ---------------------------------------------------------------------------
# 40 - IPv4 / IPv6 Detection
# ---------------------------------------------------------------------------

def classify_ip_versions(ipv4: list[str], ipv6: list[str]) -> str:
    """Classify a host by the address families it resolves to."""
    if ipv4 and ipv6:
        return "dual-stack"
    if ipv4:
        return "IPv4-only"
    if ipv6:
        return "IPv6-only"
    return "none"


def check_family_reachable(addresses: list[str], timeout: float = 3.0) -> bool:
    """Try a TCP connect to the first address (port 443, then 80)."""
    for ip in addresses[:1]:
        for port in (443, 80):
            try:
                with socket.create_connection((ip, port), timeout=timeout):
                    return True
            except OSError:
                continue
    return False


def run_ip_version(ctx: ToolContext) -> Optional[ToolResult]:
    """[40] Show whether a host resolves to IPv4, IPv6 or both.

    A/AAAA run through the shared DNS engine after the scope check.
    A timeout/error for a family is "not checked" for that family,
    never "none": a host is only reported unresolvable when both
    queries were answered with no addresses.
    """
    raw = ctx.target or ctx.ask("\n[?] Enter host or domain: ", key="target")
    try:
        host = validate_host(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(host):
        return None
    try:
        enforce_scope_host(host)
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    import ipaddress

    statuses = {}
    try:
        literal = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        literal = None
    if literal is not None:
        ipv4 = [str(literal)] if literal.version == 4 else []
        ipv6 = [str(literal)] if literal.version == 6 else []
        statuses = {"A": "SUCCESS" if ipv4 else "NO_DATA",
                    "AAAA": "SUCCESS" if ipv6 else "NO_DATA"}
    else:
        a_result = query_dns(host, "A", timeout=ctx.timeout)
        aaaa_result = query_dns(host, "AAAA", timeout=ctx.timeout)
        ipv4 = sorted(set(a_result.values))
        ipv6 = sorted(set(aaaa_result.values))
        statuses = {"A": a_result.status, "AAAA": aaaa_result.status}
    answered = ("SUCCESS", "NO_DATA", "NXDOMAIN")
    failed = {rtype: st for rtype, st in statuses.items()
              if st not in answered}
    stack = classify_ip_versions(ipv4, ipv6)
    if stack == "none":
        if failed:
            status = next(iter(failed.values()))
            return ToolResult(
                "ip-version", "IPv4 / IPv6 Detection", host,
                [{"label": "Host", "value": host},
                 {"label": "Result",
                  "value": "not checked ({})".format(status)}],
                "Could not check {}: not checked ({}).".format(
                    host, status),
                {"stack": "not checked", "ipv4": [], "ipv6": [],
                 "status": status, "statuses": statuses})
        return ToolResult(
            "ip-version", "IPv4 / IPv6 Detection", host,
            [{"label": "Host", "value": host},
             {"label": "Result", "value": "Could not resolve host."}],
            "Could not resolve {}.".format(host),
            {"stack": "none", "ipv4": [], "ipv6": [],
             "status": statuses.get("A", "NO_DATA"),
             "statuses": statuses})
    v4_reachable = check_family_reachable(ipv4) if ipv4 else None
    v6_reachable = check_family_reachable(ipv6) if ipv6 else None

    def _reach(value: Optional[bool]) -> str:
        return "Yes" if value is True else ("No" if value is False else "n/a")

    def _family(addresses, rtype):
        if addresses:
            return ", ".join(addresses)
        if rtype in failed:
            return "not checked ({})".format(failed[rtype])
        return "none"

    rows = [
        {"label": "Host", "value": host},
        {"label": "IPv4 addresses", "value": _family(ipv4, "A")},
        {"label": "IPv6 addresses", "value": _family(ipv6, "AAAA")},
        {"label": "Stack", "value": stack},
        {"label": "IPv4 reachable", "value": _reach(v4_reachable)},
        {"label": "IPv6 reachable", "value": _reach(v6_reachable)},
    ]
    summary = ("{} is {}: {} IPv4 address(es), {} IPv6 address(es). "
               "IPv4 reachable: {}; IPv6 reachable: {}.".format(
                   host, stack, len(ipv4), len(ipv6),
                   _reach(v4_reachable), _reach(v6_reachable)))
    if failed:
        summary += " Not checked: {}.".format(
            ", ".join("{} ({})".format(rtype, st)
                      for rtype, st in sorted(failed.items())))
    return ToolResult("ip-version", "IPv4 / IPv6 Detection", host, rows, summary,
                      {"stack": stack, "ipv4": ipv4, "ipv6": ipv6,
                       "status": "PARTIAL" if failed else "SUCCESS",
                       "statuses": statuses,
                       "ipv4_reachable": v4_reachable,
                       "ipv6_reachable": v6_reachable})


# ---------------------------------------------------------------------------
# 41 - Network Quality Classification
# ---------------------------------------------------------------------------

NET_QUALITY_SAMPLES = 4

# Grade bands, stated in the output so the grade is never unexplained:
# Excellent: average latency < 30 ms and 0% packet loss.
# Good:      average latency < 80 ms and packet loss < 1%.
# Fair:      average latency < 150 ms and packet loss < 5%.
# Poor:      anything worse, or no reply at all.
NET_QUALITY_BANDS_TEXT = (
    "Excellent: avg < 30 ms and 0% loss; "
    "Good: avg < 80 ms and loss < 1%; "
    "Fair: avg < 150 ms and loss < 5%; "
    "Poor: anything worse or no reply."
)


def classify_network_quality(avg_ms: Optional[float], loss_pct: float) -> str:
    """Classify measured latency + loss. No reply (avg None) is Poor."""
    if avg_ms is None:
        return "Poor"
    if avg_ms < 30.0 and loss_pct == 0.0:
        return "Excellent"
    if avg_ms < 80.0 and loss_pct < 1.0:
        return "Good"
    if avg_ms < 150.0 and loss_pct < 5.0:
        return "Fair"
    return "Poor"


def parse_ping_output(output: str, sent: Optional[int] = None) -> dict:
    """Parse ping output (Linux or Windows) into measurements.

    Returns {"times_ms": [...], "transmitted": int|None,
    "received": int|None, "loss_pct": float|None}. Times come from
    "time=12.3 ms" replies; loss from "N% packet loss" (Linux) or
    "Lost = N (N% loss)" (Windows). When no loss line is present the
    loss is derived from replies counted against ``sent`` — never
    invented: with no loss line and no ``sent`` count it stays None.
    """
    times = [float(m) for m in re.findall(
        r"time[=<]\s*([0-9]+(?:\.[0-9]+)?)\s*ms", output or "")]
    loss: Optional[float] = None
    match = re.search(r"(\d+(?:\.\d+)?)\s*%\s*packet loss", output or "")
    if match:
        loss = float(match.group(1))
    else:
        match = re.search(r"Lost\s*=\s*\d+\s*\((\d+(?:\.\d+)?)%\s*loss\)",
                          output or "")
        if match:
            loss = float(match.group(1))
    transmitted: Optional[int] = None
    received: Optional[int] = None
    match = re.search(r"(\d+)\s+packets transmitted,\s*(\d+)\s+received",
                      output or "")
    if match:
        transmitted, received = int(match.group(1)), int(match.group(2))
    else:
        match = re.search(r"Sent\s*=\s*(\d+),\s*Received\s*=\s*(\d+)",
                          output or "")
        if match:
            transmitted, received = int(match.group(1)), int(match.group(2))
    if loss is None and sent:
        loss = round((sent - len(times)) / sent * 100.0, 1)
    return {"times_ms": times, "transmitted": transmitted,
            "received": received, "loss_pct": loss}


def measure_tcp_latency(ip: str, port: int = 443, samples: int = 4,
                        timeout: float = 3.0) -> dict:
    """Time TCP connects to one IP:port, ``samples`` times.

    Returns {"times_ms": [...], "loss_pct": float} — a failed connect
    counts as a lost sample, never as 0 ms.
    """
    times: list[float] = []
    for _ in range(samples):
        start = time.monotonic()
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                times.append(round((time.monotonic() - start) * 1000.0, 2))
        except OSError:
            pass
    loss = round((samples - len(times)) / samples * 100.0, 1) if samples else 100.0
    return {"times_ms": times, "loss_pct": loss}


def run_net_quality(ctx: ToolContext) -> Optional[ToolResult]:
    """[41] Measure latency + loss and classify network quality."""
    raw = ctx.target or ctx.ask("\n[?] Enter IP or domain to test: ", key="target")
    try:
        host = validate_host(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(host):
        return None
    try:
        enforce_scope_host(host, count=False)
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    samples = NET_QUALITY_SAMPLES
    count_flag = "-n" if platform.system().lower() == "windows" else "-c"
    method = "ICMP ping"
    times: list[float] = []
    loss = 100.0
    try:
        proc = subprocess.run(
            ["ping", count_flag, str(samples), host],
            capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=20,
        )
        parsed = parse_ping_output(proc.stdout or proc.stderr, sent=samples)
        times, loss = parsed["times_ms"], parsed["loss_pct"]
        if loss is None:
            loss = 100.0 if not times else 0.0
    except FileNotFoundError:
        ctx.console.print(
            "[yellow][!] 'ping' command not found - using TCP connect timing instead.[/yellow]")
    except (subprocess.TimeoutExpired, OSError) as exc:
        ctx.console.print(
            "[yellow][!] Ping failed ({}) - using TCP connect timing instead.[/yellow]".format(escape_markup(exc)))
    if not times:
        # No ICMP replies (or no ping binary): try TCP connect timing.
        target_ip = resolve_host(host)
        if target_ip:
            for port in (443, 80):
                measured = measure_tcp_latency(target_ip, port=port, samples=samples)
                if measured["times_ms"]:
                    times, loss = measured["times_ms"], measured["loss_pct"]
                    method = "TCP connect to {}:{}".format(target_ip, port)
                    break
    average = round(sum(times) / len(times), 2) if times else None
    grade = classify_network_quality(average, loss)
    rows = [
        {"label": "Host", "value": host},
        {"label": "Method", "value": method},
        {"label": "Samples", "value": str(samples)},
        {"label": "Latency samples",
         "value": ", ".join("{:.2f} ms".format(ms) for ms in times) if times else "no reply"},
        {"label": "Average latency",
         "value": "{:.2f} ms".format(average) if average is not None else "no reply"},
        {"label": "Min / Max",
         "value": "{:.2f} / {:.2f} ms".format(min(times), max(times)) if times else "no reply"},
        {"label": "Packet loss", "value": "{:.1f}%".format(loss)},
        {"label": "Grade", "value": grade},
        {"label": "Grade bands", "value": NET_QUALITY_BANDS_TEXT},
    ]
    summary = "Network quality for {}: {} - avg {} ms, {:.1f}% loss ({} samples via {}).".format(
        host, grade, "{:.2f}".format(average) if average is not None else "no reply",
        loss, samples, method)
    return ToolResult("net-quality", "Network Quality Classification", host, rows, summary,
                      {"grade": grade, "average_ms": average, "loss_pct": loss,
                       "method": method, "samples": times})


PLUGINS = [
    Plugin("ip-ping", "IP Pinger", "Network Scanner",
           "Ping a host and check if it is up (ICMP + TCP fallback).",
           run_ip_ping, ["-t/--target"], requires_authorization=True),
    Plugin("port-scan", "Port Scanner", "Network Scanner",
           "Scan ports: custom ranges, top-100/top-1000, protocol-aware banner grabbing.",
           run_port_scan, ["-t/--target", "--ports", "--top100", "--top1000", "--banner",
                           "--cafile", "--connect-timeout", "--read-timeout"], requires_authorization=True),
    Plugin("dns-lookup", "DNS Lookup", "Network Scanner",
           "A/AAAA/MX/NS/TXT/CNAME/SOA/CAA/PTR records plus SPF and DMARC check.",
           run_dns_lookup, ["-t/--target"], requires_authorization=True),
    Plugin("header-analyzer", "Security Header Analyzer", "Network Scanner",
           "Grade a site's security headers (HSTS, CSP, XFO...) A-F.",
           run_header_analyzer, ["-t/--target"], requires_authorization=True),
    Plugin("dns-timing", "DNS Resolution Time", "Network Scanner",
           "Measure real DNS resolution time in ms (per-query + average).",
           run_dns_timing, ["-t/--target"], requires_authorization=True),
    Plugin("ip-version", "IPv4 / IPv6 Detection", "Network Scanner",
           "Show IPv4/IPv6 addresses, dual-stack status and reachability.",
           run_ip_version, ["-t/--target"], requires_authorization=True),
    Plugin("net-quality", "Network Quality Classification", "Network Scanner",
           "Measure latency + loss and classify Excellent/Good/Fair/Poor.",
           run_net_quality, ["-t/--target"], requires_authorization=True),
]
