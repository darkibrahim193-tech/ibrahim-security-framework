"""ISF ethical power tools: vulnerability scanner, Google dorking,
Image EXIF analyzer, Instagram & username OSINT, SQLi / XSS checker
and password strength & hash audit.

All six are defensive / authorized-testing tools only. Nothing here
attacks anyone, steals data or fakes a result:

* The vulnerability scanner reuses the standalone Vulnerability
  Scanner v3.0.6 logic: version-aware technology detection plus a
  real NVD CVE lookup. A listed CVE is a candidate, never proof.
* Google dorking only builds search queries and links; it never
  scrapes Google.
* The EXIF analyzer reads a local image file with the standard
  library only (no upload, no Pillow needed) and warns about GPS.
* Username OSINT checks public profile pages only, no login and no
  private data; a blocked platform is reported as blocked.
* The SQLi / XSS checker sends non-destructive probes to a target
  the user owns or is authorized to test and reports candidates
  with evidence; it never exploits, exfiltrates or deletes.
* The password audit runs fully offline and never prints a real
  password in full.

Pure helpers (``detect_technologies``, ``parse_nvd``,
``calculate_score``, ``build_dorks``, ``parse_exif_bytes``,
``dms_to_decimal``, ``estimate_strength``, ``audit_hash``,
``detect_sqli_errors`` and ``reflection_found``) are unit-testable
without network access.
"""

from __future__ import annotations

import getpass
import hashlib
import math
import re
import struct
import time
from pathlib import Path
from typing import Optional
from urllib.parse import parse_qsl, quote_plus, urlencode, urlparse

import requests

from isf.core.report import ToolResult, make_finding
from isf.core.utils import (
    escape_markup,
    SSRFBlockedError,
    describe_fetch_error,
    get_session,
    normalize_domain,
    normalize_url,
    safe_fetch,
    safe_post,
    validate_domain,
)
from isf.plugins import Plugin, ToolContext
from isf.plugins.advanced_web import (
    analyze_api,
    analyze_csrf,
    analyze_xss_advanced,
    check_idor,
    check_ssti,
    merge_advanced_results,
    merge_header_specs,
    validate_http_url,
)

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
# NVD public rate limit without a key: 5 requests per 30 seconds.
NVD_DELAY = 8.0
NVD_RESULTS_PER_PAGE = 10
NVD_TIMEOUT = 30

# ---------------------------------------------------------------------------
# 33. Website Vulnerability Scanner (ported from v3.0.6)
# ---------------------------------------------------------------------------

VERSION_RE = r"(\d+\.\d+(?:\.\d+)?)"

LIB_PATTERNS = [
    ("jQuery", [r"jquery[/-]" + VERSION_RE, r"jQuery v" + VERSION_RE]),
    ("Bootstrap", [r"bootstrap[/@-]" + VERSION_RE, r"Bootstrap v" + VERSION_RE]),
    ("React", [r"react[/@-]" + VERSION_RE, r"React v" + VERSION_RE]),
    ("AngularJS", [r"angular[/@-]" + VERSION_RE, r"AngularJS v" + VERSION_RE]),
    ("Vue.js", [r"vue[/@-]" + VERSION_RE, r"Vue\.js v?" + VERSION_RE]),
    ("Lodash", [r"lodash[/@-]" + VERSION_RE, r"Lodash v?" + VERSION_RE]),
    ("Moment.js", [r"moment[/@-]" + VERSION_RE, r"Moment\.js " + VERSION_RE]),
]

SERVER_PATTERNS = [
    (r"Apache/" + VERSION_RE, "Apache"),
    (r"nginx/" + VERSION_RE, "nginx"),
    (r"Microsoft-IIS/" + VERSION_RE, "Microsoft IIS"),
    (r"LiteSpeed", "LiteSpeed"),
]

POWERED_BY_PATTERNS = [
    (r"PHP/" + VERSION_RE, "PHP"),
    (r"ASP\.NET", "ASP.NET"),
    (r"Express", "Express"),
    (r"Next\.js", "Next.js"),
]

# Latest known versions (checked 2026-12). A detected library older
# than this is flagged "outdated" — a hint, not a CVE.
KNOWN_LATEST = {
    "jQuery": "3.7.1",
    "Bootstrap": "5.3.3",
    "React": "18.3.1",
    "AngularJS": "1.8.3",
    "Vue.js": "3.4.0",
    "Lodash": "4.17.21",
    "Moment.js": "2.30.1",
}


def _version_tuple(version):
    """'1.12.4' -> (1, 12, 4) so versions compare correctly."""
    try:
        return tuple(int(p) for p in (version or "0").split("."))
    except ValueError:
        return (0,)


def _add_tech(found, name, version, evidence):
    """Add a technology, keeping the versioned entry when duplicated."""
    for item in found:
        if item["name"] == name:
            if version and not item["version"]:
                item["version"] = version
                item["evidence"] = evidence
            return
    found.append({"name": name, "version": version or "", "evidence": evidence})


def detect_technologies(headers, html):
    """Detect server, CMS and JS libraries from headers + HTML.

    Returns a list of {"name", "version", "evidence"} dicts.
    """
    found = []
    headers = headers or {}
    html = html or ""
    server = headers.get("Server", "") or headers.get("server", "")
    for pattern, name in SERVER_PATTERNS:
        match = re.search(pattern, server, re.IGNORECASE)
        if match:
            version = match.group(1) if match.lastindex else ""
            _add_tech(found, name, version, "Server header: {}".format(server))
            break
    powered = headers.get("X-Powered-By", "") or headers.get("x-powered-by", "")
    for pattern, name in POWERED_BY_PATTERNS:
        match = re.search(pattern, powered, re.IGNORECASE)
        if match:
            version = match.group(1) if match.lastindex else ""
            _add_tech(found, name, version, "X-Powered-By header: {}".format(powered))
            break
    gen = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)["\']',
        html, re.IGNORECASE,
    )
    if not gen:
        gen = re.search(
            r'<meta[^>]+content=["\']([^"\']+)["\'][^>]+name=["\']generator["\']',
            html, re.IGNORECASE,
        )
    if gen:
        content = gen.group(1).strip()
        cms_match = re.match(
            r"(WordPress|Drupal|Joomla!?)\s*" + VERSION_RE + r"?",
            content, re.IGNORECASE,
        )
        if cms_match:
            name = cms_match.group(1).rstrip("!")
            if name.lower() == "joomla":
                name = "Joomla"
            version = cms_match.group(2) if cms_match.lastindex and cms_match.lastindex >= 2 else ""
            _add_tech(found, name, version, "meta generator: {}".format(content))
    lowered = html.lower()
    if "wp-content" in lowered or "wp-includes" in lowered:
        _add_tech(found, "WordPress", "", "wp-content / wp-includes in HTML")
    if "sites/default/files" in lowered:
        _add_tech(found, "Drupal", "", "sites/default/files in HTML")
    if "media/jui/" in lowered or "joomla" in lowered:
        _add_tech(found, "Joomla", "", "Joomla fingerprint in HTML")
    for name, patterns in LIB_PATTERNS:
        for pattern in patterns:
            match = re.search(pattern, html, re.IGNORECASE)
            if match:
                version = match.group(1) if match.lastindex else ""
                _add_tech(found, name, version, "script / code: {}".format(match.group(0)[:80]))
                break
    return found


def is_outdated(tech):
    """True when a detected version is older than the known latest."""
    latest = KNOWN_LATEST.get(tech["name"])
    version = tech.get("version")
    if not latest or not version:
        return False
    return _version_tuple(version) < _version_tuple(latest)


def parse_nvd(data):
    """Parse one NVD API v2 response into a list of CVE dicts.

    Each dict: {"id", "score", "severity", "description"}.
    CVSS v3.1 is preferred; v3.0 is the fallback; a CVE with no
    CVSS metrics at all gets score None and severity "UNKNOWN".
    """
    cves = []
    for vuln in (data or {}).get("vulnerabilities", []) or []:
        cve = vuln.get("cve", {}) or {}
        cve_id = cve.get("id", "")
        if not cve_id:
            continue
        description = ""
        for item in cve.get("descriptions", []) or []:
            if item.get("lang") == "en":
                description = item.get("value", "")
                break
        score = None
        severity = "UNKNOWN"
        metrics = cve.get("metrics", {}) or {}
        for key in ("cvssMetricV31", "cvssMetricV30"):
            entries = metrics.get(key) or []
            if entries:
                cvss = (entries[0] or {}).get("cvssData", {}) or {}
                score = cvss.get("baseScore")
                severity = cvss.get("baseSeverity", "UNKNOWN") or "UNKNOWN"
                # A non-finite / out-of-range score (NaN, Inf) is
                # not a real CVSS score: never report it as
                # CRITICAL and never emit invalid JSON for it.
                try:
                    numeric = float(score)
                except (TypeError, ValueError):
                    numeric = None
                if numeric is None or not math.isfinite(numeric) \
                        or not 0.0 <= numeric <= 10.0:
                    score = None
                    severity = "UNKNOWN"
                else:
                    score = numeric
                break
        cves.append({
            "id": cve_id,
            "score": score,
            "severity": str(severity).upper(),
            "description": description,
        })
    return cves


def query_nvd(session, name, version, timeout=NVD_TIMEOUT):
    """Query the NVD API v2 for one technology + version.

    Returns (cves, status) where status is "ok", "no-results" or
    "unavailable" (network error / HTTP error / bad response).
    Never raises for NVD problems — the caller reports them honestly.
    """
    keyword = "{} {}".format(name, version).strip()
    params = {"keywordSearch": keyword, "resultsPerPage": NVD_RESULTS_PER_PAGE}
    try:
        # Fixed NVD endpoint, fetched through the SSRF guard
        # (validated DNS, pinned connection, capped body).
        response = safe_fetch(session, NVD_API, params=params, timeout=timeout)
    except (requests.RequestException, SSRFBlockedError):
        return [], "unavailable"
    if response.status_code != 200:
        return [], "unavailable"
    try:
        data = response.json()
    except ValueError:
        return [], "unavailable"
    cves = parse_nvd(data)
    if not cves:
        return [], "no-results"
    return cves, "ok"


HEADER_CHECKS = [
    ("Content-Security-Policy", "CSP - stops XSS / injected content", 4),
    ("Strict-Transport-Security", "HSTS - forces HTTPS", 4),
    ("X-Frame-Options", "X-Frame-Options - stops clickjacking", 4),
    ("X-Content-Type-Options", "X-Content-Type-Options - stops MIME sniffing", 2),
    ("Referrer-Policy", "Referrer-Policy - limits referrer leaks", 2),
]


def check_headers(headers):
    """Check the important security headers (pure function)."""
    lowered = {str(k).lower(): v for k, v in (headers or {}).items()}
    findings = []
    for header, note, points in HEADER_CHECKS:
        value = lowered.get(header.lower(), "")
        findings.append({
            "header": header,
            "note": note,
            "present": bool(value),
            "value": str(value)[:120],
            "points": points,
        })
    return findings


SEVERITY_POINTS = {"CRITICAL": 40, "HIGH": 25, "MEDIUM": 12, "LOW": 5, "UNKNOWN": 5}


def grade_for(score):
    """Score 0-100 -> grade A+ to F."""
    if score >= 90:
        return "A+"
    if score >= 80:
        return "A"
    if score >= 70:
        return "B"
    if score >= 60:
        return "C"
    if score >= 50:
        return "D"
    return "F"


def verdict_for(score):
    """Score 0-100 -> verdict."""
    if score >= 90:
        return "SAFE"
    if score >= 70:
        return "LOW RISK"
    if score >= 50:
        return "AT RISK"
    return "CRITICAL"


def calculate_score(cves, outdated_count, missing_headers):
    """Score 0-100 from CVEs, outdated libraries and missing headers.

    Returns (score, grade, verdict, deductions).
    """
    score = 100
    deductions = []
    severity_counts = {}
    for cve in cves:
        severity_counts[cve["severity"]] = severity_counts.get(cve["severity"], 0) + 1
    for severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"):
        count = severity_counts.get(severity, 0)
        if count:
            lost = SEVERITY_POINTS[severity] * count
            score -= lost
            deductions.append(
                "{} {} CVE{} (-{})".format(count, severity, "s" if count > 1 else "", lost)
            )
    if outdated_count:
        lost = min(8 * outdated_count, 16)
        score -= lost
        deductions.append(
            "{} outdated librar{} (-{})".format(
                outdated_count, "ies" if outdated_count > 1 else "y", lost)
        )
    header_lost = min(sum(item["points"] for item in missing_headers), 16)
    if header_lost:
        score -= header_lost
        deductions.append(
            "{} missing security header{} (-{})".format(
                len(missing_headers), "s" if len(missing_headers) > 1 else "", header_lost)
        )
    score = max(0, min(100, score))
    return score, grade_for(score), verdict_for(score), deductions


def _advanced_get(session, url, timeout, allow_private, headers):
    """GET transport for the Phase 2 engine, via this module's safe_fetch.

    Looked up here so tests monkeypatching
    ``isf.plugins.ethical_tools.safe_fetch`` control advanced checks
    exactly like the existing tools.
    """
    return safe_fetch(session, url, timeout=timeout,
                      allow_private=allow_private, headers=headers)


def _advanced_min_delay(ctx: ToolContext) -> float:
    try:
        return max(0.0, float(ctx.options.get("min_delay", 0.3)))
    except (TypeError, ValueError):
        return 0.3


def _profile_families(ctx: ToolContext, families) -> set:
    """Advanced families to run, honouring a Phase 5 scan profile.

    No profile, or an explicit --advanced-web flag, runs every
    family (Phase 2 behaviour). A profile without the explicit flag
    runs only the families it lists (advanced-web means all).
    """
    checks = ctx.options.get("profile_checks")
    if not checks or ctx.options.get("advanced_explicit"):
        return set(families)
    selected = set()
    for family in families:
        if family in checks or "advanced-web" in checks:
            selected.add(family)
    return selected


def _profile_request_cap(ctx: ToolContext, default: int) -> int:
    profile = ctx.options.get("profile") or {}
    cap = profile.get("max_requests")
    try:
        return max(1, min(default, int(cap))) if cap else default
    except (TypeError, ValueError):
        return default


def _validate_idor_options(ctx: ToolContext, url: str):
    """Validate CLI IDOR options before the authorization prompt.

    Returns ``(idor_urls, headers_a, headers_b, error)``. Account
    header values are validated for shape only and never printed.
    """
    idor_urls = ctx.options.get("idor_url") or []
    if isinstance(idor_urls, str):
        idor_urls = [idor_urls]
    account_a = ctx.options.get("account_a") or []
    account_b = ctx.options.get("account_b") or []
    if not idor_urls and not account_a and not account_b:
        return [], {}, {}, ""
    if not idor_urls:
        return [], {}, {}, ("--account-a/--account-b need at least one "
                            "--idor-url (an object URL owned by account A).")
    if not account_a or not account_b:
        return [], {}, {}, ("IDOR/BOLA needs two authorized test "
                            "accounts: supply both --account-a and "
                            "--account-b headers.")
    try:
        headers_a = merge_header_specs(account_a)
        headers_b = merge_header_specs(account_b)
        validated = [validate_http_url(str(u).strip()) for u in idor_urls]
    except ValueError as exc:
        return [], {}, {}, str(exc)
    if headers_a == headers_b:
        return [], {}, {}, ("Account A and account B headers are "
                            "identical; two different test accounts "
                            "are required.")
    target_host = (urlparse(url).hostname or "").lower()
    for object_url in validated:
        if (urlparse(object_url).hostname or "").lower() != target_host:
            return [], {}, {}, ("Object URL {} is not on the target "
                                "host; cross-host IDOR checks are "
                                "refused.".format(object_url))
    return validated, headers_a, headers_b, ""


def scan_vuln(url, session=None, nvd_delay=NVD_DELAY, allow_private=False):
    """Scan one URL for known vulnerabilities. Returns a result dict.

    Never raises for scan problems — failures are recorded in the
    result instead. The NVD lookup is keyword-based and rate-limited
    (8s pause between calls); pass ``nvd_delay=0`` in tests only.
    ``allow_private`` lets an authorized local/private target be
    scanned (CLI ``--allow-private``); public targets never need it.
    NVD queries use a no-retry session: without an API key NVD allows
    5 requests per 30s per IP, and on a shared IP it rate-limits
    (HTTP 429) — retrying would stall the scan for minutes, so a
    rate-limited NVD is reported as "unavailable" instead.
    """
    target = normalize_url(url)
    result = {
        "target": target or "",
        "status": "ok",
        "error": "",
        "http_status": None,
        "final_url": "",
        "technologies": [],
        "cves": [],
        "cve_status": {},
        "headers": [],
        "score": 0,
        "grade": "F",
        "verdict": "CRITICAL",
        "deductions": [],
        "outdated_count": 0,
        "unverified": [],
        "verification": "complete",
    }
    if not target:
        result["status"] = "error"
        result["error"] = "No URL given."
        return result
    own_session = session is None
    if own_session:
        session = get_session()
    try:
        response = safe_fetch(session, target, timeout=10, allow_private=allow_private)
    except SSRFBlockedError as exc:
        result["status"] = "blocked"
        result["error"] = describe_fetch_error(exc)
        return result
    except requests.RequestException as exc:
        result["status"] = "error"
        result["error"] = "Could not fetch the site: {}".format(exc)
        return result
    finally:
        if own_session:
            try:
                session.close()
            except Exception:
                pass
    result["http_status"] = response.status_code
    result["final_url"] = getattr(response, "url", target) or target
    headers = dict(response.headers or {})
    try:
        html = response.text or ""
    except Exception:
        html = ""
    technologies = detect_technologies(headers, html)
    result["technologies"] = technologies
    result["headers"] = check_headers(headers)
    all_cves = []
    cve_status = {}
    unverified = []
    first = True
    nvd_session = get_session(retries=0)
    try:
        for tech in technologies:
            if not tech.get("version"):
                # No version means no NVD check and no currency
                # check happened for this technology.
                unverified.append(
                    "{} (version unknown)".format(tech["name"]))
                cve_status["{} (version unknown)".format(
                    tech["name"])] = "not checked"
                continue
            if not first and nvd_delay:
                time.sleep(nvd_delay)
            first = False
            cves, status = query_nvd(nvd_session, tech["name"], tech["version"])
            cve_status["{} {}".format(tech["name"], tech["version"])] = status
            if status == "unavailable":
                unverified.append("{} {} (NVD unavailable)".format(
                    tech["name"], tech["version"]))
            for cve in cves:
                cve["technology"] = "{} {}".format(tech["name"], tech["version"])
                all_cves.append(cve)
    finally:
        try:
            nvd_session.close()
        except Exception:
            pass
    result["cves"] = all_cves
    result["cve_status"] = cve_status
    outdated = sum(1 for tech in technologies if is_outdated(tech))
    missing = [h for h in result["headers"] if not h["present"]]
    score, grade, verdict, deductions = calculate_score(all_cves, outdated, missing)
    if unverified:
        # An incomplete check can never present as 100 / SAFE:
        # cap the score below the SAFE band and say why.
        if score > 89:
            score = 89
            grade = grade_for(score)
            verdict = verdict_for(score)
        deductions = deductions + [
            "Incomplete verification: {} could not be checked, "
            "so the score is capped below SAFE".format(
                ", ".join(unverified))]
    result["unverified"] = unverified
    result["verification"] = "incomplete" if unverified else "complete"
    result["score"] = score
    result["grade"] = grade
    result["verdict"] = verdict
    result["deductions"] = deductions
    result["outdated_count"] = outdated
    return result


def run_vuln_scan(ctx: ToolContext) -> Optional[ToolResult]:
    """[33] Scan a website for known vulnerabilities (NVD CVE lookup)."""
    raw = ctx.target or ctx.ask("\n[?] Enter website URL (only sites you own or may test): ", key="target")
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    # Phase 2 options are validated before the authorization prompt,
    # so the scope shown to the user is already checked.
    advanced = bool(ctx.options.get("advanced_web", False))
    idor_urls, headers_a, headers_b, idor_error = _validate_idor_options(ctx, url)
    if idor_error:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(idor_error)))
        return None
    if not ctx.require_authorization(url):
        return None
    if ctx.interactive and not advanced and not idor_urls:
        choice = ctx.ask(
            "[?] Advanced web checks - API security + CSRF analysis? (y/n, default n): ",
            key="advanced_web", default="n")
        advanced = str(choice).strip().lower() in ("y", "yes")
        if advanced:
            raw_objects = ctx.ask(
                "[?] IDOR/BOLA object URLs owned by account A "
                "(comma-separated, blank to skip): ", key="idor_url")
            if raw_objects.strip():
                ctx.options["idor_url"] = [
                    u.strip() for u in raw_objects.split(",") if u.strip()]
                try:
                    # Account headers are secrets: read them without echo.
                    spec_a = getpass.getpass(
                        "[?] Account A header (e.g. Cookie: session=...): ")
                    spec_b = getpass.getpass(
                        "[?] Account B header (e.g. Cookie: session=...): ")
                except (EOFError, KeyboardInterrupt):
                    spec_a = spec_b = ""
                ctx.options["account_a"] = [spec_a] if spec_a.strip() else []
                ctx.options["account_b"] = [spec_b] if spec_b.strip() else []
                idor_urls, headers_a, headers_b, idor_error = \
                    _validate_idor_options(ctx, url)
                if idor_error:
                    ctx.console.print(
                        "[yellow][!] IDOR/BOLA skipped: {}[/yellow]".format(
                            escape_markup(idor_error)))
                    idor_urls = []
    allow_private = bool(ctx.options.get("allow_private", False))
    result = scan_vuln(url, allow_private=allow_private)
    if result["status"] != "ok":
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(result["error"])))
        return ToolResult(
            "vuln-scan", "Website Vulnerability Scanner", url,
            [{"label": "URL", "value": url},
             {"label": "Result", "value": result["error"]}],
            "Scan failed: {}.".format(result["error"]),
        )
    rows = [
        {"label": "URL", "value": result["final_url"]},
        {"label": "HTTP status", "value": str(result["http_status"])},
        {"label": "Score", "value": "{}/100".format(result["score"])},
        {"label": "Grade", "value": result["grade"]},
        {"label": "Verdict", "value": result["verdict"]},
    ]
    for tech in result["technologies"]:
        if not tech.get("version"):
            currency = "version unknown - not checked"
        elif tech["name"] not in KNOWN_LATEST:
            currency = "currency not checked"
        elif is_outdated(tech):
            currency = "OUTDATED"
        else:
            currency = "current"
        rows.append({"label": "Technology",
                     "value": "{} {} ({})".format(
                         tech["name"], tech["version"] or "version unknown",
                         currency,
                     )})
    if not result["technologies"]:
        rows.append({"label": "Technology", "value": "None detected."})
    for cve in result["cves"]:
        rows.append({"label": "CVE candidate",
                     "value": "POTENTIAL CANDIDATE {} [{} CVSS {}] - {} ({})".format(
                         cve["id"], cve["severity"],
                         cve["score"] if cve["score"] is not None else "-",
                         cve.get("technology", ""), (cve["description"] or "")[:100],
                     )})
    if not result["cves"]:
        if result.get("unverified"):
            rows.append({"label": "CVE candidate",
                         "value": "Not checked for: {} - no CVE "
                                  "conclusion can be drawn for "
                                  "these.".format(
                                      ", ".join(result["unverified"]))})
        else:
            rows.append({"label": "CVE candidate",
                         "value": "No CVE candidates found for the detected versions."})
    for item in result["headers"]:
        rows.append({"label": "Header: " + item["header"],
                     "value": item["value"] if item["present"] else "MISSING - " + item["note"]})
    for line in result["deductions"]:
        rows.append({"label": "Deduction", "value": line})
    rows.append({"label": "Note",
                 "value": "CVE candidates matched by NVD keyword search "
                          "against the detected technology and version. "
                          "A keyword match is a POTENTIAL CANDIDATE, not "
                          "proof the installed version is affected - "
                          "verify against the vendor advisory."})
    unavailable = [k for k, v in result["cve_status"].items() if v == "unavailable"]
    if unavailable:
        rows.append({"label": "NVD", "value": "Lookup failed for: {} - no CVEs were invented.".format(", ".join(unavailable))})
    # Phase 2: advanced web checks inside this existing tool.
    advanced_results = []
    if advanced:
        families = _profile_families(ctx, ("api", "csrf"))
        if "api" in families:
            advanced_results.append(analyze_api(
                url, timeout=ctx.timeout, allow_private=allow_private,
                get_fn=_advanced_get, min_delay=_advanced_min_delay(ctx),
                max_requests=_profile_request_cap(ctx, 40)))
        if "csrf" in families:
            advanced_results.append(analyze_csrf(
                url, timeout=ctx.timeout, allow_private=allow_private,
                get_fn=_advanced_get, min_delay=_advanced_min_delay(ctx),
                max_requests=_profile_request_cap(ctx, 5)))
    if idor_urls:
        advanced_results.append(check_idor(
            idor_urls, headers_a, headers_b, base_url=url,
            timeout=ctx.timeout, allow_private=allow_private,
            get_fn=_advanced_get, min_delay=_advanced_min_delay(ctx),
            max_requests=_profile_request_cap(ctx, 30)))
    merged = merge_advanced_results(advanced_results)
    rows.extend(merged["rows"])
    extra = {"score": result["score"], "grade": result["grade"],
             "cves": len(result["cves"]),
             "unverified": result.get("unverified", []),
             "verification": result.get("verification", "complete")}
    summary = "Score {}/100 Grade {} Verdict {}. {} CVE candidate(s) found.".format(
        result["score"], result["grade"], result["verdict"], len(result["cves"]))
    if result.get("unverified"):
        summary += (" Verification incomplete: {} not checked."
                    .format(", ".join(result["unverified"])))
    if advanced_results:
        extra["advanced_web"] = merged["extra"]
        extra["advanced_requests"] = merged["requests_made"]
        summary += " Advanced web checks: {} candidate/configuration finding(s).".format(
            len(merged["findings"]))
    return ToolResult(
        "vuln-scan", "Website Vulnerability Scanner", url, rows,
        summary,
        extra,
        findings=merged["findings"] + [make_finding(
            "CVE candidate {} for {}".format(cve["id"], cve.get("technology", "")),
            severity=str(cve["severity"]).lower()
            if str(cve["severity"]).lower() in ("critical", "high", "medium", "low")
            else "info",
            confidence=40,
            evidence="NVD keyword match for the detected technology and "
                     "version (CVSS {}). {}".format(
                         cve["score"] if cve["score"] is not None else "-",
                         (cve["description"] or "")[:160]),
            remediation="Verify applicability in the vendor advisory and "
                        "update the component if the version is affected.",
            cwe=None, status="potential_candidate",
            cve_id=cve["id"], cvss_score=cve.get("score"),
        ) for cve in result["cves"]],
    )

# ---------------------------------------------------------------------------
# 34. Google Dorking Query Builder (pure query builder, no scraping)
# ---------------------------------------------------------------------------

DORK_TEMPLATES = [
    ("Exposed documents on the site",
     "site:{domain} filetype:pdf"),
    ("Office documents on the site",
     "site:{domain} filetype:doc OR filetype:docx OR filetype:odt"),
    ("Spreadsheets on the site",
     "site:{domain} filetype:xls OR filetype:xlsx OR filetype:csv"),
    ("Admin / login pages",
     "site:{domain} inurl:admin OR inurl:login"),
    ("Directory listings",
     "site:{domain} intitle:\"index of\""),
    ("Backup / archive files",
     "site:{domain} filetype:zip OR filetype:bak OR ext:tar.gz "
     "OR filetype:sql"),
    ("Log files",
     "site:{domain} filetype:log"),
    ("Configuration files",
     "site:{domain} ext:env OR filetype:ini OR filetype:cfg "
     "OR ext:conf"),
    ("Keyword on the site",
     "site:{domain} \"{keyword}\""),
    ("Keyword in page titles",
     "site:{domain} intitle:\"{keyword}\""),
    ("Keyword in URLs",
     "site:{domain} inurl:{keyword_url}"),
]


def _clean_dork_keyword(keyword: str) -> str:
    """Normalise a custom dork keyword (pure).

    Quotes/newlines are removed, whitespace is collapsed, and
    search-operator tokens (``site:``, ``filetype:`` ...) typed
    into the keyword cannot smuggle extra operators into the
    generated query — the keyword stays a plain search phrase.
    """
    text = re.sub(r"[\"\r\n]+", " ", str(keyword or ""))
    tokens = []
    for token in text.split():
        if re.match(r"^(site|filetype|ext|inurl|intitle|intext|"
                    r"cache|link|related):", token, re.IGNORECASE):
            continue
        tokens.append(token)
    return " ".join(tokens)[:100].strip()


def _valid_search_url(url: str, query: str) -> bool:
    """True when ``url`` is exactly the Google search URL for ``query``."""
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    if parsed.scheme != "https" or parsed.hostname != "www.google.com":
        return False
    if parsed.path != "/search":
        return False
    values = parse_qsl(parsed.query)
    return values == [("q", query)]


def build_dorks(domain: str, keyword: str = "") -> list[dict[str, str]]:
    """Build Google dork queries for a domain (pure function).

    Returns a list of ``{"purpose", "query", "url", "evidence",
    "verified"}`` dicts, de-duplicated by query. The keyword
    dorks are only included when a keyword is given. Nothing is
    fetched here — a generated query is a search to run, never
    evidence that a file or page exists; ``verified`` stays False
    and ``evidence`` records exactly that.
    """
    domain = normalize_domain(domain)
    keyword = _clean_dork_keyword(keyword)
    # inurl: takes one token; a multi-word phrase becomes its
    # first token there and stays a quoted phrase elsewhere.
    keyword_url = keyword.split()[0] if keyword else ""
    dorks = []
    seen = set()
    for purpose, template in DORK_TEMPLATES:
        if "{keyword}" in template or "{keyword_url}" in template:
            if not keyword:
                continue
        query = template.format(domain=domain, keyword=keyword,
                                keyword_url=keyword_url)
        key = query.lower()
        if key in seen:
            continue
        seen.add(key)
        url = "https://www.google.com/search?q=" + quote_plus(query)
        if not _valid_search_url(url, query):
            continue
        dorks.append({
            "purpose": purpose,
            "query": query,
            "url": url,
            "evidence": "generated query - not run, not verified; "
                        "a query alone never proves a file exists",
            "verified": False,
        })
    return dorks


def run_dorking(ctx: ToolContext) -> Optional[ToolResult]:
    """[13] Build Google dork queries for a domain (no scraping)."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    try:
        domain = validate_domain(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    keyword = ctx.options.get("keyword") or ctx.options.get("text") or ""
    if ctx.interactive and not keyword:
        keyword = ctx.ask("[?] Keyword (optional, Enter to skip): ", key="keyword")
    keyword = (keyword or "").strip()
    if '"' in keyword or "\n" in keyword:
        ctx.console.print("[red][!] Keyword may not contain quotes or newlines.[/red]")
        return None
    keyword = _clean_dork_keyword(keyword)
    dorks = build_dorks(domain, keyword)
    rows = [{"label": "Domain", "value": domain}]
    if keyword:
        rows.append({"label": "Keyword", "value": keyword})
    for dork in dorks:
        rows.append({"label": dork["purpose"], "value": dork["query"]})
        rows.append({"label": "Search link", "value": dork["url"]})
    rows.append({"label": "Evidence",
                 "value": "Generated queries only - none of these "
                          "searches was run, and a generated query "
                          "never proves a sensitive file exists. "
                          "Open a search link and check the actual "
                          "results yourself."})
    rows.append({"label": "Note",
                 "value": "Only use these dorks on domains you own or are "
                          "authorized to test. Google may show a captcha for "
                          "automated-looking searches."})
    return ToolResult(
        "dorking", "Google Dorking Query Builder", domain, rows,
        "Built {} Google dork queries for {} (generated only, "
        "not verified). Open the search links to run them.".format(
            len(dorks), domain),
        {"dorks": len(dorks),
         "queries": [{"purpose": d["purpose"], "query": d["query"],
                      "url": d["url"], "evidence": d["evidence"],
                      "verified": d["verified"]} for d in dorks]},
    )


# ---------------------------------------------------------------------------
# 35. Image EXIF Analyzer (stdlib only — no Pillow, no upload)
# ---------------------------------------------------------------------------

EXIF_TAGS = {
    0x0100: "Image Width",
    0x0101: "Image Length",
    0x010F: "Camera Make",
    0x0110: "Camera Model",
    0x0112: "Orientation",
    0x011A: "X Resolution",
    0x011B: "Y Resolution",
    0x0128: "Resolution Unit",
    0x0131: "Software",
    0x0132: "Date & Time",
    0x013B: "Artist",
    0x010E: "Image Description",
    0x829A: "Exposure Time",
    0x829D: "F-Number",
    0x8822: "Exposure Program",
    0x8827: "ISO Speed",
    0x9209: "Flash",
    0x9003: "Date & Time Original",
    0x9004: "Date & Time Digitized",
    0xA434: "Lens Model",
    0xA430: "Camera Owner",
    0xA431: "Body Serial Number",
    0xA432: "Lens Serial Number",
    0x927C: "MakerNote",
    0x9286: "User Comment",
}

GPS_TAGS = {
    0: "GPS Version",
    1: "GPS Latitude Ref",
    2: "GPS Latitude",
    3: "GPS Longitude Ref",
    4: "GPS Longitude",
    5: "GPS Altitude Ref",
    6: "GPS Altitude",
    7: "GPS Timestamp",
    29: "GPS Date Stamp",
}

_TYPE_SIZE = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 7: 1, 9: 4, 10: 8}
_TYPE_FMT = {3: "H", 4: "I", 9: "i"}


def _to_float(value):
    """Convert an EXIF rational / int / float to float, or None."""
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, (tuple, list)) and len(value) == 2:
        num, den = value
        try:
            return float(num) / float(den) if float(den) else None
        except (TypeError, ValueError, ZeroDivisionError):
            return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def dms_to_decimal(dms, ref):
    """Convert GPS DMS rationals to decimal degrees, or None.

    ``dms`` is a list of three rationals (degrees, minutes, seconds)
    and ``ref`` is "N"/"S"/"E"/"W".
    """
    if not dms or len(dms) != 3:
        return None
    parts = [_to_float(v) for v in dms]
    if any(p is None for p in parts):
        return None
    decimal = parts[0] + parts[1] / 60.0 + parts[2] / 3600.0
    if str(ref).strip().upper() in ("S", "W"):
        decimal = -decimal
    return round(decimal, 6)


def _read_tiff_value(data, endian, fmt, count, raw):
    """Decode one TIFF field value from its raw bytes (pure helper)."""
    if fmt == 2:  # ASCII
        return raw[:count].split(b"\x00")[0].decode("utf-8", errors="ignore").strip()
    if fmt == 5 or fmt == 10:  # RATIONAL / SRATIONAL
        rationals = []
        for i in range(count):
            chunk = raw[i * 8:(i + 1) * 8]
            if len(chunk) < 8:
                break
            num, den = struct.unpack(endian + ("II" if fmt == 5 else "ii"), chunk)
            rationals.append((num, den))
        return rationals[0] if count == 1 else rationals
    if fmt in _TYPE_FMT:
        values = list(struct.unpack(endian + _TYPE_FMT[fmt] * count, raw[:count * _TYPE_SIZE[fmt]]))
        return values[0] if count == 1 else values
    if fmt in (1, 7):  # BYTE / UNDEFINED
        return list(raw[:count])
    return None


def parse_tiff(data, base=0):
    """Parse a TIFF header + IFD0 into {tag_id: value} (pure function).

    ``data`` is the TIFF bytes starting at the byte-order marker;
    ``base`` is the offset of the TIFF header inside the enclosing
    file (used to resolve value offsets). Returns ({}, {}) on bad input.
    """
    if len(data) < 8:
        return {}, {}
    if data[:2] == b"II":
        endian = "<"
    elif data[:2] == b"MM":
        endian = ">"
    else:
        return {}, {}
    try:
        magic = struct.unpack(endian + "H", data[2:4])[0]
        if magic != 42:
            return {}, {}
        ifd_offset = struct.unpack(endian + "I", data[4:8])[0]
    except struct.error:
        return {}, {}
    return _parse_ifd(data, endian, ifd_offset, base)


def _parse_ifd(data, endian, offset, base, _depth=0, _visited=None):
    """Parse one TIFF IFD at ``offset`` (offset is relative to the
    TIFF header start). Returns ({tag: value}, {gps_tag: value}).

    Crafted files can point the GPS / Exif sub-IFD offset back at
    an IFD already being parsed; visited offsets and a depth cap
    make that a clean stop instead of a RecursionError.
    """
    tags: dict[int, object] = {}
    gps: dict[int, object] = {}
    visited = set(_visited or ())
    if offset in visited or _depth > 4:
        return tags, gps
    visited.add(offset)
    if offset < 0 or offset + 2 > len(data):
        return tags, gps
    try:
        count = struct.unpack(endian + "H", data[offset:offset + 2])[0]
    except struct.error:
        return tags, gps
    for i in range(count):
        entry = offset + 2 + i * 12
        if entry + 12 > len(data):
            break
        try:
            tag_id, fmt, n = struct.unpack(endian + "HHI", data[entry:entry + 8])
        except struct.error:
            continue
        if fmt not in _TYPE_SIZE or n <= 0 or n > 10000:
            continue
        size = _TYPE_SIZE[fmt] * n
        if size <= 4:
            raw = data[entry + 8:entry + 8 + size]
        else:
            try:
                value_offset = struct.unpack(endian + "I", data[entry + 8:entry + 12])[0]
            except struct.error:
                continue
            if value_offset < 0 or value_offset + size > len(data):
                continue
            raw = data[value_offset:value_offset + size]
        value = _read_tiff_value(data, endian, fmt, n, raw)
        if value is None:
            continue
        tags[tag_id] = value
    gps_offset = tags.get(0x8825)
    if isinstance(gps_offset, int):
        gps_tags, _ = _parse_ifd(
            data, endian, gps_offset, base, _depth + 1, visited)
        gps = gps_tags
    # Exif sub-IFD (0x8769) holds DateTimeOriginal, exposure, ISO
    # and friends; Interop sub-IFD (0xA005) may nest inside it.
    # Merge sub-IFD tags without overwriting IFD0 values.
    for pointer in (0x8769, 0xA005):
        sub_offset = tags.get(pointer)
        if isinstance(sub_offset, int):
            sub_tags, sub_gps = _parse_ifd(
                data, endian, sub_offset, base, _depth + 1, visited)
            for tag_id, value in sub_tags.items():
                tags.setdefault(tag_id, value)
            if sub_gps and not gps:
                gps = sub_gps
    return tags, gps


def parse_exif_bytes(data):
    """Extract EXIF / GPS metadata from image bytes (pure function).

    Supports JPEG (APP1 Exif) and PNG (eXIf chunk + tEXt/iTXt
    chunks). Returns {"format", "exif": {}, "gps": {},
    "latitude", "longitude", "text_chunks": {}} — never raises for
    a malformed file; a file with no metadata returns empty dicts.
    """
    result = {"format": "unknown", "exif": {}, "gps": {},
              "latitude": None, "longitude": None, "text_chunks": {}}
    if not data or len(data) < 4:
        return result
    if data[:2] == b"\xff\xd8":
        result["format"] = "JPEG"
        pos = 2
        while pos + 4 <= len(data):
            if data[pos] != 0xFF:
                break
            marker = data[pos + 1]
            if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
                pos += 2
                continue
            seg_len = struct.unpack(">H", data[pos + 2:pos + 4])[0]
            if seg_len < 2 or pos + 2 + seg_len > len(data):
                break
            segment = data[pos + 4:pos + 2 + seg_len]
            if marker == 0xE1 and segment[:6] == b"Exif\x00\x00":
                tags, gps = parse_tiff(segment[6:])
                result["exif"] = {
                    EXIF_TAGS.get(t, "Tag {}".format(t)): v
                    for t, v in tags.items()
                    if t not in (0x8825, 0x8769, 0xA005)
                }
                result["gps"] = {
                    GPS_TAGS.get(t, "GPS Tag {}".format(t)): v
                    for t, v in gps.items()
                }
                break
            pos += 2 + seg_len
    elif data[:8] == b"\x89PNG\r\n\x1a\n":
        result["format"] = "PNG"
        pos = 8
        while pos + 8 <= len(data):
            try:
                length = struct.unpack(">I", data[pos:pos + 4])[0]
                chunk_type = data[pos + 4:pos + 8]
            except struct.error:
                break
            if length > 50_000_000 or pos + 12 + length > len(data):
                break
            chunk = data[pos + 8:pos + 8 + length]
            if chunk_type == b"eXIf":
                tags, gps = parse_tiff(chunk)
                result["exif"] = {
                    EXIF_TAGS.get(t, "Tag {}".format(t)): v
                    for t, v in tags.items()
                    if t not in (0x8825, 0x8769, 0xA005)
                }
                result["gps"] = {
                    GPS_TAGS.get(t, "GPS Tag {}".format(t)): v
                    for t, v in gps.items()
                }
            elif chunk_type in (b"tEXt", b"iTXt"):
                try:
                    key, _, value = chunk.partition(b"\x00")
                    text = value.decode("utf-8", errors="ignore").strip()
                    if key and text:
                        result["text_chunks"][key.decode("utf-8", errors="ignore")] = text[:200]
                except Exception:
                    pass
            pos += 12 + length
            if chunk_type == b"IEND":
                break
    lat = dms_to_decimal(result["gps"].get("GPS Latitude"), result["gps"].get("GPS Latitude Ref"))
    lon = dms_to_decimal(result["gps"].get("GPS Longitude"), result["gps"].get("GPS Longitude Ref"))
    result["latitude"] = lat
    result["longitude"] = lon
    return result


def analyze_exif(path):
    """Analyse one local image file. Returns a metadata dict.

    Raises FileNotFoundError for a missing file and ValueError for
    an oversized file (>20 MB) or an unreadable file. The file is
    only read, never uploaded anywhere.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("File not found: {}".format(path))
    if file_path.stat().st_size > 20_000_000:
        raise ValueError("File is over 20 MB - too large to analyse.")
    data = file_path.read_bytes()
    result = parse_exif_bytes(data)
    if result["format"] == "unknown":
        raise ValueError(
            "Not a JPEG or PNG image file: {}".format(path))
    result["path"] = str(file_path)
    result["size"] = len(data)
    exif = result["exif"]
    risk = 0
    findings = []
    if result["latitude"] is not None:
        risk += 40
        findings.append("GPS coordinates present - anyone with this photo can find where it was taken.")
    if exif.get("Date & Time Original") or exif.get("Date & Time"):
        risk += 20
        findings.append("Date and time present - reveals when the photo was taken.")
    if exif.get("Camera Make") or exif.get("Camera Model"):
        risk += 15
        findings.append("Camera make/model present - reveals the device used.")
    if exif.get("Software") or exif.get("Artist") or exif.get("Camera Owner"):
        risk += 15
        findings.append("Software / author info present.")
    if exif.get("Body Serial Number") or exif.get("Lens Serial Number"):
        risk += 10
        findings.append("Device serial number present - this can identify the camera owner.")
    result["risk"] = min(100, risk)
    result["findings"] = findings
    return result


def run_exif(ctx: ToolContext) -> Optional[ToolResult]:
    """[35] Analyse EXIF/GPS metadata of a local image file."""
    raw = ctx.options.get("file") or ctx.ask("[?] Enter image file path: ", key="file")
    if not raw:
        ctx.console.print("[red][!] No file given.[/red]")
        return None
    try:
        result = analyze_exif(raw)
    except (FileNotFoundError, ValueError, OSError) as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    rows = [
        {"label": "File", "value": result["path"]},
        {"label": "Format", "value": result["format"]},
        {"label": "Size", "value": "{} bytes".format(result["size"])},
        {"label": "Privacy risk", "value": "{}/100".format(result["risk"])},
    ]
    if result["exif"]:
        for key, value in sorted(result["exif"].items()):
            if key == "MakerNote":
                rows.append({"label": key, "value": "(present - raw maker data not shown)"})
            else:
                rows.append({"label": key, "value": str(value)[:200]})
    else:
        rows.append({"label": "EXIF", "value": "No EXIF metadata found in this file."})
    if result["latitude"] is not None:
        rows.append({"label": "GPS latitude", "value": str(result["latitude"])})
        rows.append({"label": "GPS longitude", "value": str(result["longitude"])})
        rows.append({"label": "Map link",
                     "value": "https://www.google.com/maps?q={},{}".format(
                         result["latitude"], result["longitude"])})
        rows.append({"label": "WARNING",
                     "value": "GPS data is sensitive - do not share this photo publicly."})
    for chunk_key, chunk_value in sorted(result["text_chunks"].items()):
        rows.append({"label": "PNG text: " + chunk_key, "value": chunk_value})
    for finding in result["findings"]:
        rows.append({"label": "Finding", "value": finding})
    return ToolResult(
        "exif-analyze", "Image EXIF Analyzer", result["path"], rows,
        "Privacy risk {}/100. {} EXIF field(s) found{}.".format(
            result["risk"], len(result["exif"]),
            " - GPS location present" if result["latitude"] is not None else ""),
        {"risk": result["risk"], "gps": result["latitude"] is not None},
    )

# ---------------------------------------------------------------------------
# 36. Instagram & Username OSINT (public profiles only, no login)
# ---------------------------------------------------------------------------

USERNAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,39}$")

# (platform, profile URL template, check kind)
# "api" = JSON API (GitHub), "page" = plain profile page.
USERNAME_PLATFORMS = [
    ("GitHub", "https://api.github.com/users/{u}", "api"),
    ("GitLab", "https://gitlab.com/{u}", "page"),
    ("X (Twitter)", "https://x.com/{u}", "page"),
    ("Instagram", "https://www.instagram.com/{u}/", "page"),
    ("Reddit", "https://www.reddit.com/user/{u}/", "page"),
    ("YouTube", "https://www.youtube.com/@{u}", "page"),
    ("TikTok", "https://www.tiktok.com/@{u}", "page"),
]


def check_username_platform(session, platform, url, kind, timeout=10):
    """Check one platform for a username (pure network check).

    Returns (result, detail) where result is one of "found",
    "not found", "blocked" or "unknown". A 403/429/401 means the
    platform blocked the check — it is reported as blocked, never
    guessed as found or not found.
    """
    try:
        # Fixed platform hosts, fetched through the SSRF guard. Page
        # checks do not follow redirects (a redirect to a login page
        # is itself the signal); API checks follow validated hops.
        response = safe_fetch(
            session, url, timeout=timeout,
            follow_redirects=(kind == "api"))
    except (requests.RequestException, SSRFBlockedError) as exc:
        return "unknown", "Request failed: {}".format(exc)
    status = response.status_code
    if status == 200:
        return "found", "Public profile returned HTTP 200."
    if status in (301, 302, 303, 307, 308):
        location = ""
        try:
            location = response.headers.get("Location", "") or ""
        except Exception:
            location = ""
        if location and "/login" not in location and "/signup" not in location:
            return "found", "Redirected to {} (public profile).".format(location[:120])
        return "blocked", "Redirected to a login page - platform blocks the check."
    if status == 404:
        return "not found", "HTTP 404 - no such public profile."
    if status in (401, 403, 429):
        return "blocked", "HTTP {} - platform blocked or rate-limited the check.".format(status)
    return "unknown", "HTTP {} - could not determine.".format(status)


def run_username_osint(ctx: ToolContext) -> Optional[ToolResult]:
    """[36] Check a username on public profiles (no login)."""
    username = ctx.target or ctx.ask("\n[?] Enter username to search: ", key="target")
    username = (username or "").strip()
    if not username:
        ctx.console.print("[red][!] No username entered.[/red]")
        return None
    if not USERNAME_RE.match(username):
        ctx.console.print(
            "[red][!] Invalid username. Use letters, digits, dot, underscore or hyphen (max 39 chars).[/red]"
        )
        return None
    if not ctx.require_authorization(username):
        return None
    ctx.console.print("[cyan][*] Checking '{}' on public profiles ...[/cyan]".format(escape_markup(username)))
    # No retries: a platform that hangs or rate-limits (HTTP 429) must
    # fail fast and be reported as blocked, not retried for minutes.
    # Same fail-fast principle as the NVD lookup in scan_vuln.
    session = get_session(timeout=ctx.timeout, retries=0)
    rows = [{"label": "Username", "value": username}]
    found = 0
    blocked = 0
    for platform, template, kind in USERNAME_PLATFORMS:
        url = template.format(u=username)
        result, detail = check_username_platform(
            session, platform, url, kind, timeout=ctx.timeout
        )
        if result == "found":
            found += 1
        if result == "blocked":
            blocked += 1
        rows.append({"label": platform, "value": "{} - {} ({})".format(result, detail, url)})
    rows.append({"label": "Note",
                 "value": "Public profiles only. No login was used and no "
                          "private data was requested. A 'blocked' result "
                          "means the platform refused the check, not that "
                          "the username does or does not exist."})
    return ToolResult(
        "username-osint", "Instagram & Username OSINT", username, rows,
        "Username '{}' found on {} platform(s), blocked on {}.".format(username, found, blocked),
        {"found": found, "blocked": blocked},
    )


# ---------------------------------------------------------------------------
# 24. SQLi / XSS Checker (non-destructive probes, authorized targets only)
#
# The assessment engine lives in isf/plugins/sqli_engine.py
# (discovery, boolean differential, timing, coverage, scope). This
# module keeps the original public names as thin wrappers so existing
# imports and tests keep working: detect_sqli_errors,
# reflection_found, probe_sqli_xss, run_sqli_xss, SQLI_PROBES,
# XSS_TOKEN, XSS_PAYLOAD and MAX_TEST_PARAMS.
# ---------------------------------------------------------------------------

from isf.plugins.sqli_engine import (  # noqa: E402
    DEFAULT_MAX_REQUESTS,
    DEFAULT_MIN_DELAY,
    MAX_TEST_PARAMS,
    SQLI_ERROR_PATTERNS,
    SQLI_PROBES,
    XSS_PAYLOAD,
    XSS_TOKEN,
    assess_url,
    detect_sqli_errors,
    form_skip_reason,
    reflection_context,
    reflection_found,
)

__all__ = [
    "detect_sqli_errors", "reflection_found", "reflection_context",
    "form_skip_reason",
    "probe_sqli_xss",
    "run_sqli_xss", "SQLI_ERROR_PATTERNS", "SQLI_PROBES",
    "XSS_TOKEN", "XSS_PAYLOAD", "MAX_TEST_PARAMS",
]


def _test_url(base_url, param, value):
    """Return a copy of ``base_url`` with ``param`` set to ``value``.

    Kept for backward compatibility; the engine replaces every
    occurrence of ``param`` instead of collapsing duplicates.
    """
    parsed = urlparse(base_url)
    query = dict(parse_qsl(parsed.query, keep_blank_values=True))
    query[param] = value
    return parsed._replace(query=urlencode(query)).geturl()


def _fetch_body(session, url, timeout, allow_private):
    """Fetch one URL via safe_fetch and return (status, body) or None.

    Kept for backward compatibility. Any fetch failure (blocked,
    unreachable, timeout, transport error) returns None so the
    caller can count it as a failed probe instead of crashing.
    """
    try:
        response = safe_fetch(session, url, timeout=timeout, allow_private=allow_private)
        return response.status_code, response.text or ""
    except Exception:
        return None


def _ethical_get(session, url, timeout, allow_private):
    """GET transport for the engine, using this module's ``safe_fetch``.

    ``safe_fetch`` is looked up on this module (not imported into the
    engine) so tests that monkeypatch
    ``isf.plugins.ethical_tools.safe_fetch`` still control every GET.
    Exceptions propagate so the engine can classify them (timeout /
    blocked / connection) instead of losing the reason.
    """
    return safe_fetch(session, url, timeout=timeout, allow_private=allow_private)


def _ethical_post(session, url, data, json_body, timeout, allow_private):
    """POST transport for the engine, using this module's ``safe_post``.

    Same SSRF validation and connection pinning as the GET path;
    only ever called for an opted-in, non-state-changing form.
    """
    return safe_post(session, url, data=data, json_body=json_body,
                     timeout=timeout, allow_private=allow_private)


def _int_option(value, default, low, high):
    """Parse an integer option, clamped to [low, high]."""
    try:
        return max(low, min(high, int(value)))
    except (TypeError, ValueError):
        return default


def probe_sqli_xss(url, session=None, mode="both", timeout=10, allow_private=False,
                   max_params=MAX_TEST_PARAMS, max_requests=DEFAULT_MAX_REQUESTS,
                   min_delay=0.0, probe_post_forms=False):
    """Probe a URL for SQLi / XSS candidates. Returns a findings dict.

    Thin wrapper over :func:`isf.plugins.sqli_engine.assess_url`.
    ``mode`` is "sqli", "xss" or "both". Only non-destructive probes
    are sent: a quote that can trigger a DB error message, a
    boolean true/false condition pair, and a unique token inside a
    <script> tag to test reflection. Nothing is exploited,
    exfiltrated or deleted. Findings are candidates with evidence,
    confidence and severity, never proof of exploitability — this
    scanner can only report POTENTIAL CANDIDATE findings, never a
    confirmed vulnerability. Probing is GET / query-parameter only
    by default; discovered POST forms and JSON inputs are submitted
    only with ``probe_post_forms=True``, and state-changing or
    hidden-field-heavy forms are skipped and reported even then.

    Coverage reporting (all keys are always present):

    * ``params`` — the parameters actually tested (at most
      ``max_params``); ``params_from_url`` — every parameter
      found in the URL; ``params_skipped`` — URL parameters beyond
      the cap that were NOT tested.
    * ``param_source`` — "url" when the URL had query parameters,
      "default" when the URL had none and the default parameter
      "q" was invented for the test.
    * ``discovered_inputs`` — every input found (URL query, HTML
      form, JSON), each with its source; ``skipped_inputs`` —
      inputs found but not tested, each with a reason.
    * ``injection_points`` — one ``{"parameter", "test", "probes"}``
      entry per (parameter, test) actually attempted.
    * ``probes_attempted`` / ``probes_completed`` / ``probes_failed``
      and ``failed_probes`` (``{"parameter", "test", "probe"}``);
      ``failed_checks`` adds the reason for every failed check
      (timeout / blocked / connection / http_403 / http_404 /
      http_500 / redirect / request_limit).
    * ``coverage`` — discovered / assessed / skipped / failed
      counts, ``verified`` (inputs with a completed 2xx probe and
      no failed check) and ``coverage_percent`` (verified ÷ all
      known inputs, including inputs skipped at discovery);
      ``coverage_complete`` is True only when nothing was skipped
      or failed.
    * ``complete`` — True only when the baseline fetch succeeded
      and no check failed (transport, HTTP error, redirect or
      request limit). A probe that got HTTP 403/404/500 is a
      failed probe, not a completed one.
    * ``verdict`` — "no_candidates" (clean completed scan),
      "potential_candidate" (at least one finding, scan complete),
      "inconclusive" (responses received but the assessment could
      not decide, e.g. an empty body or an ambiguous boolean
      result),
      or "scan_incomplete" (baseline unreachable or HTTP 4xx/5xx,
      any probe fetch or HTTP error failed, or the request limit
      was hit — even when candidates were also found).
    """
    return assess_url(
        url, session=session, mode=mode, timeout=timeout,
        allow_private=allow_private, max_params=max_params,
        max_requests=max_requests, min_delay=min_delay,
        get_fn=_ethical_get, post_fn=_ethical_post,
        probe_post_forms=bool(probe_post_forms),
    )


def run_sqli_xss(ctx: ToolContext) -> Optional[ToolResult]:
    """[24] Test for SQLi / XSS candidates (authorized targets only)."""
    raw = ctx.target or ctx.ask("\n[?] Enter target URL (only sites you own or may test): ", key="target")
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    if not ctx.require_authorization(url):
        return None
    mode = ctx.options.get("mode") or "both"
    _checks = ctx.options.get("profile_checks") or []
    if not ctx.options.get("mode") and _checks and \
            not ctx.options.get("advanced_explicit"):
        if "sqli" in _checks and "xss" not in _checks:
            mode = "sqli"
        elif "xss" in _checks and "sqli" not in _checks:
            mode = "xss"
    if ctx.interactive:
        choice = ctx.ask("[?] Test (1=SQLi, 2=XSS, 3=both, default 3): ", key="mode", default="3")
        mode = {"1": "sqli", "2": "xss", "3": "both"}.get(str(choice).strip(), "both")
    else:
        # B4: the CLI digits 1/2/3 mean the same as in the menu.
        mode = {"1": "sqli", "2": "xss", "3": "both"}.get(
            str(mode).strip().lower(), str(mode).strip().lower() or "both")
    if mode not in ("sqli", "xss", "both"):
        ctx.console.print(
            "[red][!] Invalid --mode {!r}: use sqli, xss or both.[/red]".format(
                escape_markup(mode)))
        return None
    probe_post_forms = bool(ctx.options.get("probe_post_forms", False))
    if ctx.interactive and not probe_post_forms:
        choice = ctx.ask(
            "[?] Also probe POST forms (search/filter forms only; "
            "login, payment, delete and similar forms are always "
            "skipped)? (y/n, default n): ",
            key="probe_post_forms", default="n")
        probe_post_forms = str(choice).strip().lower() in ("y", "yes")
    advanced = bool(ctx.options.get("advanced_web", False))
    if ctx.interactive and not advanced:
        choice = ctx.ask(
            "[?] Advanced web checks - SSTI + advanced XSS analysis? (y/n, default n): ",
            key="advanced_web", default="n")
        advanced = str(choice).strip().lower() in ("y", "yes")
    max_params = _int_option(ctx.options.get("max_params"), MAX_TEST_PARAMS, 1, 20)
    max_requests = _int_option(ctx.options.get("max_requests"), DEFAULT_MAX_REQUESTS, 1, 200)
    try:
        min_delay = float(ctx.options.get("min_delay", DEFAULT_MIN_DELAY))
    except (TypeError, ValueError):
        min_delay = DEFAULT_MIN_DELAY
    min_delay = max(0.0, min_delay)
    result = probe_sqli_xss(
        url, mode=mode, timeout=ctx.timeout,
        allow_private=bool(ctx.options.get("allow_private", False)),
        max_params=max_params, max_requests=max_requests, min_delay=min_delay,
        probe_post_forms=probe_post_forms,
    )
    verdict_label = {
        "no_candidates": "no candidates detected",
        "potential_candidate": "potential candidate(s) — manual verification required",
        "inconclusive": "inconclusive — manual verification required",
        "scan_incomplete": "scan incomplete",
    }[result["verdict"]]
    extra = {
        "candidates": len(result["findings"]), "verdict": result["verdict"],
        "probes_attempted": result["probes_attempted"],
        "probes_failed": result["probes_failed"],
        "complete": result["complete"],
        "assessment": result,
    }
    if result["error"]:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(result["error"])))
        return ToolResult(
            "sqli-xss", "SQLi / XSS Checker", url,
            [{"label": "URL", "value": url},
             {"label": "Authorization", "value": "Confirmed — authorized target only."},
             {"label": "Result", "value": result["error"]},
             {"label": "Verdict", "value": "Scan incomplete — the baseline request failed, so no parameters were probed."},
             {"label": "Coverage", "value": "0 inputs assessed (baseline failed)."},
             {"label": "Coverage notes", "value": "; ".join(result["coverage_notes"]) or "Full coverage recorded."}],
            "Check failed: {}.".format(result["error"]),
            extra,
        )
    verdict_text = {
        "no_candidates": "No candidates detected",
        "potential_candidate": "Potential candidate(s) — manual verification required",
        "inconclusive": "Inconclusive — {} ".format(
            "; ".join(result["inconclusive_reasons"]) or "the assessment could not decide"),
        "scan_incomplete": (
            "Scan incomplete — {} probe(s) failed, results partial".format(
                result["probes_failed"])
            if result["probes_failed"] else
            "Scan incomplete — no inputs were probed ({} skipped; "
            "see Skipped inputs)".format(len(result["skipped_inputs"]))),
    }[result["verdict"]]
    coverage = result["coverage"]
    rows = [
        {"label": "URL", "value": url},
        {"label": "Authorization", "value": "Confirmed — authorized target only."},
        {"label": "Mode", "value": result["mode"]},
        {"label": "Scope", "value": "Host {} (verified). Final URL: {}".format(
            result["scope"]["host"], result["scope"]["final_url"] or url)},
        {"label": "Parameters tested", "value": ", ".join(result["params"]) or "None"},
        {"label": "Discovered inputs", "value": "; ".join(
            "{} ({}, {})".format(item["name"], item["source"], item["method"])
            for item in result["discovered_inputs"]) or "None"},
        {"label": "Baseline HTTP status", "value": str(result["baseline_status"])},
    ]
    if result["param_source"] == "default":
        rows.append({"label": "Parameter source",
                     "value": "Default only — the URL had no query parameters, "
                              "so only the default parameter \"q\" was tested."})
    else:
        rows.append({"label": "Parameter source",
                     "value": "URL query string ({} parameter(s) found)".format(
                         len(result["params_from_url"]))})
    if result["forms_found"]:
        rows.append({"label": "Forms found", "value": str(result["forms_found"])})
    rows.append({"label": "POST form probing",
                 "value": ("Enabled (--probe-post-forms): search/filter "
                           "POST forms probed; state-changing and "
                           "hidden-field-heavy forms skipped"
                           if result.get("probe_post_forms") else
                           "Off (default): GET / query-parameter probing "
                           "only; POST forms were not submitted. "
                           "Use --probe-post-forms to opt in")})
    if result.get("skipped_forms"):
        rows.append({"label": "Skipped forms",
                     "value": "; ".join(
                         "{} {} (fields: {}): {}".format(
                             item["method"], item["endpoint"],
                             ", ".join(item["fields"]) or "none",
                             item["reason"])
                         for item in result["skipped_forms"])})
    if result["json_keys"]:
        rows.append({"label": "JSON inputs", "value": ", ".join(result["json_keys"])})
    if result["duplicate_params"]:
        rows.append({"label": "Duplicate parameters",
                     "value": ", ".join(result["duplicate_params"])})
    if result["params_skipped"]:
        rows.append({"label": "Parameters skipped",
                     "value": "{} (limit of {} parameters per scan)".format(
                         ", ".join(result["params_skipped"]), max_params)})
    if result["skipped_inputs"]:
        rows.append({"label": "Skipped inputs",
                     "value": "; ".join(
                         "{} ({}): {}".format(item["name"], item["source"], item["reason"])
                         for item in result["skipped_inputs"])})
    if result["injection_points"]:
        rows.append({"label": "Injection points tested",
                     "value": "; ".join(
                         "{} — {}: {} probe(s)".format(
                             point["parameter"], point["test"], point["probes"])
                         for point in result["injection_points"])})
    else:
        rows.append({"label": "Injection points tested", "value": "None attempted."})
    rows.append({"label": "Probes",
                 "value": "{} attempted, {} completed, {} failed".format(
                     result["probes_attempted"], result["probes_completed"],
                     result["probes_failed"])})
    rows.append({"label": "Coverage",
                 "value": "{} of {} input(s) assessed ({}%), {} skipped, {} failed check(s){}".format(
                     coverage["assessed"], coverage["discovered"],
                     coverage["coverage_percent"], coverage["skipped"],
                     coverage["failed"],
                     "" if coverage["coverage_complete"] else " — coverage is NOT complete")})
    if result["failed_probes"]:
        rows.append({"label": "Failed probes",
                     "value": "; ".join(
                         "{}/{} ({!r})".format(
                             failed["parameter"], failed["test"], failed["probe"])
                         for failed in result["failed_probes"])})
    if result["failed_checks"]:
        rows.append({"label": "Failed checks",
                     "value": "; ".join(
                         "{}/{}: {} ({})".format(
                             check["parameter"] or "baseline", check["test"],
                             check["reason"], check["detail"][:100])
                         for check in result["failed_checks"])})
    rows.append({"label": "Verdict", "value": verdict_text})
    if result["inconclusive_reasons"]:
        rows.append({"label": "Inconclusive", "value": "; ".join(result["inconclusive_reasons"])})
    if result["timing"]["anomalies"]:
        rows.append({"label": "Timing anomalies",
                     "value": "; ".join(
                         "{}/{} took {} ms (baseline {} ms) — timing alone is not evidence".format(
                             item["parameter"], item["test"],
                             item["elapsed_ms"], item["baseline_ms"])
                         for item in result["timing"]["anomalies"])})
    if len(result["params"]) == 1:
        rows.append({"label": "Coverage note",
                     "value": "Only 1 parameter was available for testing "
                              "({}). No other parameters were found on this "
                              "URL, so coverage is limited to that one "
                              "parameter.".format(result["params"][0])})
    # B8: findings are label/value rows, not a second table shape.
    # Mixed label/value + finding-dict rows used to render as empty
    # cells in TXT/HTML/terminal; as label/value rows the parameter,
    # method, confidence and evidence are visible in every format.
    # The structured findings stay in extra["assessment"]["findings"].
    if result["findings"]:
        for finding in result["findings"]:
            rows.append({
                "label": "Finding: {} / {}".format(
                    finding["parameter"], finding["test"]),
                "value": "{} — method {}, confidence {}, severity {}. "
                         "Evidence: {}".format(
                             finding["result"], finding.get("method", ""),
                             finding.get("confidence", 0),
                             finding.get("severity", "Medium"),
                             finding["evidence"]),
            })
    else:
        rows.append({"label": "Result", "value": "No SQLi/XSS candidates found on the tested parameters."})
    rows.append({"label": "Coverage notes",
                 "value": "; ".join(result["coverage_notes"]) or "Full coverage recorded."})
    rows.append({"label": "Note",
                 "value": "Findings listed as POTENTIAL CANDIDATE with "
                          "method, confidence, severity and evidence above. "
                          "Probes were non-destructive: no data was changed, "
                          "deleted or exfiltrated, and no delay-inducing "
                          "payload was sent. Severity is Medium at most."})
    # Phase 2: SSTI + advanced XSS inside this existing tool. The
    # advanced XSS family respects the chosen mode (skipped for a
    # SQLi-only run); SSTI is its own family and always runs when
    # advanced checks were requested.
    advanced_results = []
    if advanced:
        families = _profile_families(ctx, ("ssti", "xss"))
        if "ssti" in families:
            advanced_results.append(check_ssti(
                url, timeout=ctx.timeout,
                allow_private=bool(ctx.options.get("allow_private", False)),
                get_fn=_advanced_get, min_delay=min_delay,
                max_requests=_profile_request_cap(ctx, 40),
                max_params=max_params))
        if "xss" in families and mode in ("xss", "both"):
            advanced_results.append(analyze_xss_advanced(
                url, timeout=ctx.timeout,
                allow_private=bool(ctx.options.get("allow_private", False)),
                get_fn=_advanced_get, min_delay=min_delay,
                max_requests=_profile_request_cap(ctx, 30),
                max_params=max_params))
        elif mode not in ("xss", "both"):
            rows.append({"label": "Advanced XSS",
                         "value": "Skipped - mode is SQLi only."})
    merged = merge_advanced_results(advanced_results)
    rows.extend(merged["rows"])
    summary = "SQLi/XSS check: {} candidate(s) on {} parameter(s). Verdict: {}.".format(
        len(result["findings"]), len(result["params"]), verdict_label)
    if advanced_results:
        extra["advanced_web"] = merged["extra"]
        extra["advanced_requests"] = merged["requests_made"]
        summary += " Advanced web checks: {} candidate/configuration finding(s).".format(
            len(merged["findings"]))
    return ToolResult(
        "sqli-xss", "SQLi / XSS Checker", url, rows,
        summary,
        extra,
        findings=list(result["findings"]) + merged["findings"],
    )


# ---------------------------------------------------------------------------
# 38. Password Strength & Hash Audit (offline, local only)
# ---------------------------------------------------------------------------

COMMON_PASSWORDS = [
    "password", "123456", "123456789", "12345678", "12345", "1234567",
    "qwerty", "abc123", "111111", "123123", "1234", "password1",
    "admin", "letmein", "welcome", "monkey", "dragon", "football",
    "iloveyou", "sunshine", "master", "1234567890", "princess",
    "qwerty123", "solo", "passw0rd", "charlie", "aa123456",
    "donald", "michael", "jesus", "shadow", "superman", "mypass",
    "696969", "123321", "654321", "qazwsx", "baseball", "whatever",
]

WEAK_HASH_TYPES = {"MD5", "NTLM", "MD4", "SHA-1"}


def estimate_strength(password):
    """Estimate password strength (pure function).

    Returns {"length", "classes", "entropy", "score", "grade",
    "verdict", "issues"}. Entropy is log2(pool ^ length); the
    score also penalises common patterns (sequences, repeats,
    keyboard rows, dates, single character class).
    """
    password = password or ""
    length = len(password)
    classes = 0
    if re.search(r"[a-z]", password):
        classes += 1
    if re.search(r"[A-Z]", password):
        classes += 1
    if re.search(r"[0-9]", password):
        classes += 1
    if re.search(r"[^A-Za-z0-9]", password):
        classes += 1
    pool = 0
    if re.search(r"[a-z]", password):
        pool += 26
    if re.search(r"[A-Z]", password):
        pool += 26
    if re.search(r"[0-9]", password):
        pool += 10
    if re.search(r"[^A-Za-z0-9]", password):
        pool += 32
    entropy = round(length * math.log2(pool), 1) if pool and length else 0.0
    issues = []
    if length < 8:
        issues.append("Too short (under 8 characters).")
    if classes < 3:
        issues.append("Uses only {} character class(es) - mix lower, upper, digits and symbols.".format(classes))
    lowered = password.lower()
    if re.search(r"(012|123|234|345|456|567|678|789|890|abc|bcd|qwerty|asdf|zxcv)", lowered):
        issues.append("Contains a common sequence (123, abc, qwerty...).")
    if re.search(r"(.)\1{2,}", password):
        issues.append("Contains a repeated character run (aaa, 111...).")
    if lowered in COMMON_PASSWORDS or lowered in ("password", "admin", "letmein"):
        issues.append("This is one of the most common passwords.")
    if re.search(r"(19|20)\d\d", password) and length <= 10:
        issues.append("Looks like it contains a year - easy to guess.")
    score = min(100, int(entropy))
    if length >= 16:
        score = min(100, score + 10)
    score -= 20 * len([i for i in issues if "common" in i.lower() or "sequence" in i.lower()])
    score -= 15 * len([i for i in issues if "Too short" in i or "character class" in i])
    score = max(0, min(100, score))
    if score >= 80:
        grade, verdict = "A", "STRONG"
    elif score >= 60:
        grade, verdict = "B", "GOOD"
    elif score >= 40:
        grade, verdict = "C", "WEAK"
    elif score >= 20:
        grade, verdict = "D", "VERY WEAK"
    else:
        grade, verdict = "F", "VERY WEAK"
    return {
        "length": length, "classes": classes, "entropy": entropy,
        "score": score, "grade": grade, "verdict": verdict, "issues": issues,
    }


def _hash_with(algorithm, text):
    """Hash ``text`` with MD5 / SHA-1 / SHA-256, or None."""
    try:
        func = {"MD5": hashlib.md5, "SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256}[algorithm]
    except KeyError:
        return None
    return func(text.encode("utf-8")).hexdigest()


def audit_hash(hash_value):
    """Audit a hash the user supplies for their own hash (pure).

    Returns {"hash", "types", "weak", "common_match", "note"}.
    Only MD5 / SHA-1 / SHA-256 dictionary checks are done, against
    a small built-in common-password list, fully offline.
    """
    from isf.plugins.security import identify_hash

    value = (hash_value or "").strip().lower()
    types = identify_hash(value)
    weak = [t for t in types if t in WEAK_HASH_TYPES]
    common_match = None
    for algo in ("MD5", "SHA-1", "SHA-256"):
        if algo in types or (len(value) == {"MD5": 32, "SHA-1": 40, "SHA-256": 64}.get(algo)):
            for candidate in COMMON_PASSWORDS:
                if _hash_with(algo, candidate) == value:
                    common_match = candidate
                    break
        if common_match:
            break
    note = ""
    if weak:
        note = "{} is fast and unsalted - a stolen hash can be cracked quickly. Use bcrypt or Argon2 for passwords.".format(", ".join(weak))
    elif types:
        note = "Hash type looks modern, but any unsalted fast hash is still weak for passwords."
    else:
        note = "Hash type could not be identified - the dictionary check was skipped."
    return {
        "hash": value, "types": types, "weak": weak,
        "common_match": common_match, "note": note,
    }


def _masked(password):
    """Mask a password for display: no character is ever shown."""
    return "*" * len(password)


def run_pass_audit(ctx: ToolContext) -> Optional[ToolResult]:
    """[38] Audit password strength / a hash, fully offline."""
    password = ctx.options.get("text") or ""
    hash_value = ctx.options.get("hash") or ""
    if ctx.interactive and not password and not hash_value:
        choice = ctx.ask("[1] Audit a password  [2] Audit a hash\n[?] Choose (1/2): ", key="mode")
        if str(choice).strip() == "2":
            hash_value = ctx.ask("[?] Enter the hash to audit (your own hash): ", key="hash")
        else:
            # Hidden input: the password is never echoed to the
            # terminal (Phase 6 audit), like the IDOR account specs.
            try:
                password = getpass.getpass(
                    "[?] Enter the password to audit (hidden): ")
            except (EOFError, KeyboardInterrupt):
                password = ""
    password = (password or "").strip()
    hash_value = (hash_value or "").strip()
    if not password and not hash_value:
        ctx.console.print("[red][!] Nothing to audit. Give a password (--text) or a hash (--hash).[/red]")
        return None
    rows = []
    if password:
        strength = estimate_strength(password)
        rows.append({"label": "Password", "value": "{} ({} chars)".format(_masked(password), strength["length"])})
        rows.append({"label": "Character classes", "value": str(strength["classes"]) + " of 4"})
        rows.append({"label": "Entropy", "value": "{} bits".format(strength["entropy"])})
        rows.append({"label": "Score", "value": "{}/100".format(strength["score"])})
        rows.append({"label": "Grade", "value": strength["grade"]})
        rows.append({"label": "Verdict", "value": strength["verdict"]})
        for issue in strength["issues"]:
            rows.append({"label": "Issue", "value": issue})
        if not strength["issues"]:
            rows.append({"label": "Issue", "value": "None found - strong password."})
        summary = "Password strength {}/100 Grade {} ({}).".format(
            strength["score"], strength["grade"], strength["verdict"])
    else:
        audit = audit_hash(hash_value)
        rows.append({"label": "Hash", "value": audit["hash"][:16] + "..." if len(audit["hash"]) > 16 else audit["hash"]})
        rows.append({"label": "Possible types", "value": ", ".join(audit["types"]) if audit["types"] else "unknown"})
        rows.append({"label": "Weak hash", "value": ", ".join(audit["weak"]) if audit["weak"] else "No"})
        if audit["common_match"]:
            rows.append({"label": "Dictionary match", "value": "YES - this hash is a common password ({}). Change it now.".format(audit["common_match"])})
        else:
            rows.append({"label": "Dictionary match", "value": "No match in the built-in common-password list."})
        rows.append({"label": "Note", "value": audit["note"]})
        summary = "Hash audit: {}.".format(
            "common password found" if audit["common_match"] else "no common-password match")
    rows.append({"label": "Note",
                 "value": "Offline audit only - nothing left this machine. "
                          "Your password was never printed in full and is not stored."})
    return ToolResult("pass-audit", "Password Strength & Hash Audit", "", rows, summary)


PLUGINS = [
    Plugin("vuln-scan", "Website Vulnerability Scanner", "Web Utilities",
           "Tech detection + NVD CVE lookup; --advanced-web adds API/CSRF, "
           "--idor-url two-account IDOR/BOLA.",
           run_vuln_scan, ["-t/--target", "--allow-private", "--advanced-web",
                           "--idor-url", "--account-a", "--account-b"],
           requires_authorization=True),
    Plugin("dorking", "Google Dorking Query Builder", "OSINT",
           "Build Google dork queries and search links for a domain.",
           run_dorking, ["-t/--target", "--keyword"]),
    Plugin("exif-analyze", "Image EXIF Analyzer", "OSINT",
           "Read EXIF/GPS metadata from a local image (no upload).",
           run_exif, ["--file"]),
    Plugin("username-osint", "Instagram & Username OSINT", "OSINT",
           "Check a username on public profiles (no login).",
           run_username_osint, ["-t/--target"], requires_authorization=True),
    Plugin("sqli-xss", "SQLi / XSS Checker", "Web Utilities",
           "Non-destructive SQLi/XSS probes (GET by default; "
           "--probe-post-forms opts in to search/filter POST forms); "
           "--advanced-web adds SSTI + advanced XSS analysis.",
           run_sqli_xss, ["-t/--target", "--mode", "--max-params",
                           "--max-requests", "--allow-private",
                           "--advanced-web", "--probe-post-forms"],
           requires_authorization=True),
    Plugin("pass-audit", "Password Strength & Hash Audit", "Security Utilities",
           "Offline password strength and hash audit (your own hash).",
           run_pass_audit, ["--text", "--hash"]),
]
