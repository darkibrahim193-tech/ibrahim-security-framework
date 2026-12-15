"""ISF web plugins: URL scanner, Option 17 availability/admin discovery,
subdomain finder and SSL info.

Pure helpers: ``is_soft_404`` (soft-404 comparison for the admin
finder), ``is_wildcard_ip`` (wildcard-DNS check for the subdomain
finder), ``_dnsname_match`` / ``_match_hostname`` / ``_covers_apex`` /
``_cert_date_status`` (SSL certificate validation) are unit-testable
without network access.
"""

from __future__ import annotations

import base64
import difflib
import html
import hashlib
import ipaddress
import os
import re
import secrets
import socket
import ssl
import tempfile
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional
from urllib.parse import quote, urljoin, urlparse

import requests

try:
    import dns.resolver
    import dns.exception
except ImportError:  # dnspython is optional at runtime
    dns = None

from isf.core.admin_discovery import (
    STANDARD_ADMIN_PATHS,
    AdminDiscoveryOptions,
    build_candidate_paths,
    dedupe_admin_results,
    detect_cms,
    finalize_admin_result,
    is_canonical_host_variant,
    is_same_site_url,
    merge_cms,
    normalize_hostname,
    passive_discovery,
    summarize_admin_results,
)
from isf.core.dns_engine import query_dns as _query_dns
from isf.core.tls_trust import CABundleError, configure_session_tls
from isf.core.report import ToolResult, make_finding
from isf.core.website_availability import (
    AvailabilityOptions,
    analyze_website_availability,
    availability_rows,
    classify_network_error,
    normalize_availability_target,
)
from isf.core.utils import (
    escape_markup,
    MAX_REDIRECTS,
    DNSResolutionError,
    SSRFBlockedError,
    describe_fetch_error,
    enforce_scope_host,
    get_session,
    normalize_url,
    resolve_and_validate_host,
    safe_fetch,
    validate_domain,
    validate_host,
)
from isf.plugins import Plugin, ToolContext

#: Maximum words accepted from a custom subdomain wordlist.
MAX_WORDLIST_WORDS = 10_000

ADMIN_PATHS = list(STANDARD_ADMIN_PATHS)

SUBDOMAIN_WORDS = [
    "www", "mail", "ftp", "api", "blog", "dev", "test", "admin", "shop",
    "forum", "support", "webmail", "ns1", "ns2", "smtp", "pop", "imap",
    "vpn", "staging", "app", "cdn", "static", "images", "docs", "portal",
    "secure", "login", "m", "mobile", "beta", "demo", "internal", "db",
    "sql", "git", "jenkins", "cloud", "panel", "cp", "web", "server",
    "host", "mail2", "exchange", "remote", "intranet", "extranet",
]


def _fingerprint(body: bytes) -> str:
    """Short hash of a response body, for soft-404 comparison."""
    return hashlib.md5(body or b"").hexdigest()[:12]


def is_soft_404(
    baseline_status: int,
    baseline_length: int,
    baseline_fingerprint: str,
    status: int,
    length: int,
    fingerprint: str,
) -> bool:
    """Decide whether a probe response looks like the site's soft-404 page.

    A response is treated as a soft-404 when it has the same status code
    as the baseline, a body length within ~10% of the baseline length,
    and the same content fingerprint.
    """
    if status != baseline_status:
        return False
    if baseline_length == 0:
        return length == 0 and fingerprint == baseline_fingerprint
    length_diff = abs(length - baseline_length) / max(baseline_length, 1)
    return length_diff <= 0.10 and fingerprint == baseline_fingerprint


def is_wildcard_ip(ip: Optional[str], wildcard_ips: set[str]) -> bool:
    """Return True when an IP belongs to the wildcard-DNS answer set."""
    return bool(ip) and ip in wildcard_ips


def run_url_scan(ctx: ToolContext) -> Optional[ToolResult]:
    """[09] Check if a URL is up or down and show its status code."""
    raw = ctx.target or ctx.ask("\n[?] Enter URL to check: ", key="target")
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    if not ctx.require_authorization(url):
        return None
    ctx.console.print("[cyan][*] Checking {} ...[/cyan]".format(escape_markup(url)))
    session = get_session(timeout=ctx.timeout)
    try:
        response = safe_fetch(
            session, url, timeout=ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
    except SSRFBlockedError as exc:
        return ToolResult("url-scan", "URL Scanner", url,
                          [{"label": "URL", "value": url},
                           {"label": "Result", "value": "BLOCKED - {}".format(exc)}],
                          "BLOCKED - Fetch refused by SSRF protection: {}.".format(exc))
    except requests.exceptions.ConnectionError:
        return ToolResult("url-scan", "URL Scanner", url,
                          [{"label": "URL", "value": url},
                           {"label": "Result", "value": "DOWN - could not connect"}],
                          "DOWN - Could not connect to the site.")
    except requests.exceptions.Timeout:
        return ToolResult("url-scan", "URL Scanner", url,
                          [{"label": "URL", "value": url},
                           {"label": "Result", "value": "DOWN - connection timed out"}],
                          "DOWN - Connection timed out.")
    except requests.RequestException as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(escape_markup(exc)))
        return None
    status = response.status_code
    up = status < 400
    rows = [
        {"label": "URL", "value": url},
        {"label": "Result", "value": "UP" if up else "Responding with error"},
        {"label": "Status", "value": "{} {}".format(status, response.reason or "")},
        {"label": "Final URL", "value": response.url},
        {"label": "Response time", "value": "{:.0f} ms".format(response.elapsed.total_seconds() * 1000)},
        {"label": "Server", "value": response.headers.get("Server", "Not disclosed")},
    ]
    return ToolResult("url-scan", "URL Scanner", url, rows,
                      "UP - Status {}.".format(status) if up else "Responding with error - Status {}.".format(status))


#: HTTP statuses that redirect instead of answering the request.
REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})

#: Every classification an admin-panel probe can end with. A redirect is
#: never a confirmed panel, so "FOUND" is deliberately not one of them.
#: "CONFIRMED CANDIDATE" requires evidence (a login form in an admin
#: context, or a known panel fingerprint); a bare HTTP 200 that merely
#: differs from the baseline is "UNVERIFIED", never confirmed.
ADMIN_CLASSIFICATIONS = (
    "CONFIRMED CANDIDATE", "LOGIN PAGE", "ACCESS RESTRICTED",
    "UNVERIFIED", "REDIRECT", "CATCH-ALL", "SOFT-404", "NOT FOUND",
    "RATE LIMITED", "SERVER ERROR", "INCONCLUSIVE",
)

#: Findings a human should review; counted in ``extra["found"]``.
ADMIN_ACTIONABLE = frozenset({"CONFIRMED CANDIDATE", "LOGIN PAGE", "ACCESS RESTRICTED"})

#: How many random impossible paths are probed to build the baseline.
ADMIN_BASELINE_COUNT = 4

#: Similarity above this ratio against a baseline means soft-404.
ADMIN_SIMILARITY_THRESHOLD = 0.90

#: At or above this share of identical responses the site is catch-all.
ADMIN_CATCH_ALL_RATIO = 0.80

#: URL path segments that mark a login page.
_LOGIN_PATH_MARKERS = ("login", "signin", "sign-in", "sign_in", "logon", "auth", "authenticate")

#: Path/title words that mark an administrative (not generic) login.
_ADMIN_CONTEXT_MARKERS = (
    "admin", "administrator", "wp-admin", "cpanel", "dashboard",
    "backend", "manager", "management", "controlpanel", "control-panel",
    "phpmyadmin", "plesk", "webmin", "adminer", "console", "portal",
    "django administration", "filament",
)

#: Known panel fingerprints: (name, markers searched in title + body).
#: A marker must appear in the page itself — the probed path alone is
#: never evidence.
_PANEL_FINGERPRINTS = (
    ("WordPress login", ("wp-login.php", "wordpress", "wp-content/")),
    ("Joomla administrator", ("joomla", "com_users", "form-login")),
    ("Drupal login", ("drupal", "user-login-form", "/sites/default/")),
    ("Magento admin", ("magento", "customer/account/login", "form_key")),
    ("Laravel/Filament login", ("filament", "livewire", "laravel")),
    ("Django admin", ("django administration", "/static/admin/",
                      "csrfmiddlewaretoken")),
    ("cPanel", ("cpanel", "/cpsess")),
    ("Plesk", ("plesk", "login_up.php")),
    ("phpMyAdmin", ("phpmyadmin",)),
    ("Webmin", ("webmin",)),
    ("Adminer", ("adminer",)),
)

_PASSWORD_INPUT_RE = re.compile(
    r"<input[^>]*(?:\btype\s*=\s*[\"']?password\b|"
    r"\bautocomplete\s*=\s*[\"']?(?:current-password|new-password)\b)",
    re.IGNORECASE)
_FORM_RE = re.compile(r"<form\b[^>]*>", re.IGNORECASE)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_SCRIPT_STYLE_RE = re.compile(
    r"<(script|style|noscript)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_TAG_RE = re.compile(r"<[^>]+>")
_TOKEN_RE = re.compile(r"\b[0-9a-f]{8,}\b|\b\d+\b", re.IGNORECASE)


def _clean_base_url(raw: str) -> Optional[str]:
    """Reduce a target URL to scheme + host (+ port) only.

    Query strings, fragments, paths and any userinfo are dropped, so a
    pasted URL such as ``https://example.com/?srsltid=abc`` probes the
    site root instead of carrying tracking parameters into every path.
    """
    url = normalize_url(raw)
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None
    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):  # IPv6 literal
        host = "[{}]".format(host)
    netloc = host
    try:
        if parsed.port:
            netloc = "{}:{}".format(host, parsed.port)
    except ValueError:
        return None
    return "{}://{}".format(parsed.scheme, netloc)


def _extract_title(body: bytes) -> str:
    """Return the page <title> text, or "" when there is none."""
    text = (body or b"").decode("utf-8", errors="ignore")
    match = _TITLE_RE.search(text)
    if not match:
        return ""
    return " ".join(html.unescape(_TAG_RE.sub(" ", match.group(1))).split())


def _extract_text(body: bytes) -> str:
    """Return visible text: scripts, styles and tags removed."""
    text = (body or b"").decode("utf-8", errors="ignore")
    text = _SCRIPT_STYLE_RE.sub(" ", text)
    text = _TAG_RE.sub(" ", text)
    return " ".join(html.unescape(text).split())


def _normalize_text(text: str, path: str = "") -> str:
    """Normalize page text for similarity comparison.

    Lowercases, removes the reflected probe path, long hex tokens and
    numbers (request IDs, timestamps), and collapses whitespace, so a
    dynamic soft-404 page still matches its baseline.
    """
    normalized = (text or "").lower()
    if path:
        normalized = normalized.replace(path.lower(), " ")
    normalized = _TOKEN_RE.sub(" ", normalized)
    return " ".join(normalized.split())


def _make_baseline(path: str, status: int, body: bytes) -> dict:
    """Build one baseline record from a random-path response."""
    title = _extract_title(body)
    text = _normalize_text(_extract_text(body), path)
    return {
        "path": path,
        "status": status,
        "title": title,
        "text": text,
        "hash": _fingerprint(text.encode("utf-8")),
        "length": len(body or b""),
    }


def _baseline_match(status: int, title: str, text: str,
                    baselines: list[dict]) -> tuple[str, str, float]:
    """Compare a response with the baselines.

    Returns ``(kind, evidence, best_ratio)`` where kind is "ratio"
    (difflib similarity above the threshold), "title" (same non-empty
    title as a baseline) or "" (no match).
    """
    best_ratio = 0.0
    for baseline in baselines:
        base_text = baseline.get("text", "")
        if len(text) >= 10 and len(base_text) >= 10:
            ratio = difflib.SequenceMatcher(
                None, text[:20000], base_text[:20000]).ratio()
            best_ratio = max(best_ratio, ratio)
            if ratio > ADMIN_SIMILARITY_THRESHOLD:
                return ("ratio",
                        "content similarity {:.2f} with baseline {} "
                        "(HTTP {})".format(ratio, baseline["path"],
                                           baseline["status"]),
                        ratio)
    if title:
        for baseline in baselines:
            if baseline.get("title") and \
                    baseline["title"].lower() == title.lower():
                return ("title",
                        "same <title> as baseline {} ({!r})".format(
                            baseline["path"], title),
                        best_ratio)
    return "", "", best_ratio


def _is_login_segment(segment: str) -> bool:
    """Return True when one URL path segment looks like a login page."""
    seg = segment.lower()
    if seg in _LOGIN_PATH_MARKERS:
        return True
    if seg.startswith(("login-", "login_", "signin-", "signin_", "auth-")):
        return True
    return "login" in seg or "signin" in seg or "sign-in" in seg or "sign_in" in seg


def _has_password_form(body: bytes) -> bool:
    """True when the page contains a password input field."""
    text = (body or b"").decode("utf-8", errors="ignore")
    return bool(_PASSWORD_INPUT_RE.search(text))


def _looks_like_login_page(path: str, body: bytes) -> bool:
    """True when a response is a login form (password input present).

    The path alone never proves a login page, and the word "login" in
    plain text does not count — a password field is required.
    """
    return _has_password_form(body)


def _panel_fingerprint(title: str, body: bytes) -> str:
    """Return the known-panel name fingerprinted in the page, or ""."""
    haystack = "{} {}".format(
        title, (body or b"").decode("utf-8", errors="ignore")).lower()
    for name, markers in _PANEL_FINGERPRINTS:
        if any(marker in haystack for marker in markers):
            return name
    return ""


def _has_admin_context(path: str, title: str) -> bool:
    """True when the path or title marks an administrative page."""
    haystack = "{} {}".format(path or "", title or "").lower()
    return any(marker in haystack for marker in _ADMIN_CONTEXT_MARKERS)


def _is_js_shell(body: bytes, visible_text: str) -> bool:
    """True when the page is a JavaScript shell with no real content.

    A small body alone is not enough (a plain-text page can be small);
    the page must look like an HTML/JS app shell: script tags or a
    root/app mount point, with almost no visible text.
    """
    text = (body or b"").decode("utf-8", errors="ignore").lower()
    if len(visible_text.strip()) >= 50:
        return False
    has_script = "<script" in text
    has_mount = ('id="root"' in text or "id='root'" in text
                 or 'id="app"' in text or "id='app'" in text)
    return has_script or has_mount


def _normalize_host(netloc: str, scheme: str = "") -> str:
    """Normalize a netloc for same-host checks.

    Drops userinfo, lowercases, strips one leading ``www.`` label
    and a trailing root dot, and drops the scheme-default port.
    Non-default ports and IPv6 literals stay distinct.
    """
    host = str(netloc or "").strip().lower()
    if "@" in host:  # drop any userinfo
        host = host.rsplit("@", 1)[1]
    port = ""
    if host.startswith("["):  # IPv6 literal, optional :port after ]
        closing = host.find("]")
        if closing != -1:
            port = host[closing + 1:]
            host = host[:closing + 1]
            if port.startswith(":"):
                port = port[1:]
            else:
                port = ""
    elif host.count(":") == 1:
        host, port = host.rsplit(":", 1)
    host = normalize_hostname(host)
    scheme = str(scheme or "").lower()
    if port and not (
        (scheme == "http" and port == "80")
        or (scheme == "https" and port == "443")
        or (not scheme and port in ("80", "443"))
    ):
        return "{}:{}".format(host, port)
    return host


def _redirect_destination_details(
    base_url: str,
    location: Optional[str],
    current_url: Optional[str] = None,
) -> dict:
    """Classify a redirect destination without fetching it.

    Returns a metadata dict: ``kind`` is "missing" (no Location),
    "malformed" (unusable or non-HTTP destination), "external"
    (a different site than the authorized target - never
    followed), "homepage", "login" or "internal" (same site,
    safe to follow). A ``www.``/apex canonical variant and an
    http/https scheme change are same-site, flagged via
    ``canonical`` when only the ``www.`` label differs.
    """
    details = {
        "kind": "missing",
        "resolved": "",
        "external": False,
        "same_host": False,
        "canonical": False,
    }
    if location is None or not str(location).strip():
        return details
    raw = str(location).strip()
    if (
        any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw)
        or "\\" in raw
    ):
        details["kind"] = "malformed"
        return details
    try:
        resolved = urljoin(current_url or (base_url + "/"), raw)
        parsed = urlparse(resolved)
        port = parsed.port  # validates the port
    except ValueError:
        details["kind"] = "malformed"
        return details
    if (
        parsed.scheme.lower() not in ("http", "https")
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or (port is not None and not (0 < port <= 65535))
    ):
        details["kind"] = "malformed"
        return details
    details["resolved"] = resolved
    details["canonical"] = is_canonical_host_variant(resolved, base_url)
    if not is_same_site_url(resolved, base_url):
        details["kind"] = "external"
        details["external"] = True
        return details
    details["same_host"] = True
    path = (parsed.path or "/").lower()
    if path in ("", "/"):
        details["kind"] = "homepage"
        return details
    segments = [seg for seg in path.split("/") if seg]
    if any(_is_login_segment(seg) for seg in segments):
        details["kind"] = "login"
        return details
    details["kind"] = "internal"
    return details


def _redirect_destination_kind(base_url: str, location: Optional[str],
                               current_url: Optional[str] = None) -> tuple[str, str]:
    """Classify a redirect destination without fetching it.

    Relative locations resolve against ``current_url`` (the page
    that issued the redirect), not the site root. Returns
    ``(kind, resolved_url)``; see
    :func:`_redirect_destination_details` for the kinds.
    """
    details = _redirect_destination_details(
        base_url, location, current_url=current_url
    )
    return details["kind"], details["resolved"]

def _classify_final_response(
    status: int,
    length: int,
    fingerprint: str,
    body: bytes,
    final_path: str,
    baseline: tuple[int, int, str],
    headers: Optional[dict] = None,
    baselines: Optional[list[dict]] = None,
) -> tuple[str, str]:
    """Classify a non-redirect response. Returns ``(classification, evidence)``.

    Evidence rules: CONFIRMED CANDIDATE needs a known panel
    fingerprint, or a password form in an admin context. A generic
    password form is a LOGIN PAGE. A bare 200 that only differs from
    the baseline is UNVERIFIED. Content matching a baseline
    (similarity > 0.90, or the same title) is SOFT-404.
    """
    headers = headers or {}
    title = _extract_title(body)
    text = _normalize_text(_extract_text(body), final_path)
    if baselines:
        match_kind, match_evidence, _ratio = _baseline_match(
            status, title, text, baselines)
    else:
        baseline_status, baseline_length, baseline_fp = baseline
        legacy = is_soft_404(baseline_status, baseline_length, baseline_fp,
                             status, length, fingerprint)
        match_kind = "ratio" if legacy else ""
        match_evidence = "matches the baseline soft-404 page" if legacy else ""

    if status == 429:
        retry_after = headers.get("Retry-After") or headers.get("retry-after")
        evidence = "HTTP 429 - rate limited by the server"
        if retry_after:
            evidence += " (Retry-After: {})".format(retry_after)
        return "RATE LIMITED", evidence
    if 500 <= status <= 599:
        evidence = "HTTP {} - server error, result unreliable".format(
            status
        )
        retry_after = headers.get("Retry-After") or headers.get(
            "retry-after"
        )
        if retry_after:
            evidence += " (Retry-After: {})".format(retry_after)
        return "SERVER ERROR", evidence
    if status == 401:
        auth = headers.get("WWW-Authenticate") or headers.get("www-authenticate")
        if auth:
            return ("ACCESS RESTRICTED",
                    "HTTP 401 with WWW-Authenticate: {}".format(auth))
        return ("ACCESS RESTRICTED",
                "HTTP 401 without WWW-Authenticate - restriction unverified")
    if status == 403:
        evidence = "HTTP 403 - access refused (may be a WAF, not a panel)"
        if match_kind:
            evidence += "; also matches the baseline ({})".format(match_evidence)
        return "ACCESS RESTRICTED", evidence
    if status in (404, 410):
        return "NOT FOUND", "HTTP {}".format(status)
    if status in (405, 406, 409, 411, 413, 414, 415, 422):
        return (
            "INCONCLUSIVE",
            "HTTP {} - the server responded, but this status does not "
            "identify an admin interface".format(status),
        )
    if 300 <= status <= 399:
        return (
            "REDIRECT",
            "HTTP {} redirect response without a followed login "
            "destination".format(status),
        )
    if 200 <= status <= 299 and status != 200:
        return (
            "UNVERIFIED",
            "HTTP {} differs from the baseline but is not evidence of "
            "an admin login interface".format(status),
        )
    if status == 200:
        if match_kind == "ratio":
            return "SOFT-404", match_evidence
        if _is_js_shell(body, _extract_text(body)):
            return ("INCONCLUSIVE",
                    "JavaScript shell page - content is rendered client-side, "
                    "cannot verify from HTML")
        panel = _panel_fingerprint(title, body)
        if panel and _has_password_form(body):
            return ("CONFIRMED CANDIDATE",
                    "known panel fingerprint: {} with a password form".format(panel))
        if _has_password_form(body):
            if _has_admin_context(final_path, title):
                return ("CONFIRMED CANDIDATE",
                        "admin login form (password field) at {}".format(final_path))
            return "LOGIN PAGE", "login form (password field)"
        if panel:
            return ("UNVERIFIED",
                    "{} markers present but no login form - not confirmed".format(panel))
        if match_kind == "title":
            return "SOFT-404", match_evidence
        return ("UNVERIFIED",
                "HTTP 200 differs from the baseline but has no login form "
                "or panel fingerprint - not confirmed")
    return "INCONCLUSIVE", "HTTP {} - unexpected status".format(status)


def _option_value(ctx: ToolContext, *keys, default=None):
    for key in keys:
        if key in ctx.options and ctx.options.get(key) is not None:
            return ctx.options.get(key)
        if key in ctx.config and ctx.config.get(key) is not None:
            return ctx.config.get(key)
    return default


def _option_float(ctx: ToolContext, keys, default: float) -> float:
    value = _option_value(ctx, *keys, default=default)
    try:
        return float(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _option_int(ctx: ToolContext, keys, default: int) -> int:
    value = _option_value(ctx, *keys, default=default)
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        return default


def _option_bool(ctx: ToolContext, keys, default: bool) -> bool:
    value = _option_value(ctx, *keys, default=default)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "y", "on")
    return bool(value)


def _option17_mode(ctx: ToolContext) -> tuple[str, bool]:
    """Return ``(mode, explicit)`` for Option 17.

    Menu and CLI runs default to the combined analyzer.  A direct
    non-interactive call to the historical ``run_admin_finder`` API
    with no mode option keeps the old admin-only behaviour, preserving
    backward compatibility for existing callers and tests.
    """
    raw = _option_value(ctx, "option17_mode", "availability_mode")
    if raw is None:
        mode_value = _option_value(ctx, "mode")
        if str(mode_value or "").strip().lower() in (
            "both", "availability", "admin", "combined",
            "availability-only", "admin-only",
        ):
            raw = mode_value
    if raw is not None:
        normalized = str(raw).strip().lower().replace("_", "-")
        aliases = {
            "1": "both",
            "both": "both",
            "combined": "both",
            "availability+admin": "both",
            "2": "availability",
            "availability": "availability",
            "availability-only": "availability",
            "3": "admin",
            "admin": "admin",
            "admin-only": "admin",
            "admin-finder": "admin",
        }
        return aliases.get(normalized, "both"), True
    if ctx.interactive:
        answer = ctx.ask(
            "\n[?] Option 17 mode:\n"
            "    1 = Website Availability + Admin Panel Discovery (default)\n"
            "    2 = Website Availability only\n"
            "    3 = Admin Panel Discovery only\n"
            "[?] Choose 1/2/3: ",
            key="option17_mode",
            default="1",
        )
        return {"1": "both", "2": "availability", "3": "admin"}.get(
            str(answer).strip(), "both"
        ), True
    return "admin", False


def _availability_options(ctx: ToolContext) -> AvailabilityOptions:
    return AvailabilityOptions(
        dns_timeout=_option_float(
            ctx, ("dns_timeout",), min(5.0, float(ctx.timeout))
        ),
        tcp_timeout=_option_float(
            ctx, ("tcp_timeout", "connect_timeout"), min(5.0, float(ctx.timeout))
        ),
        tls_timeout=_option_float(
            ctx, ("tls_timeout",), min(5.0, float(ctx.timeout))
        ),
        http_timeout=_option_float(
            ctx, ("http_timeout", "read_timeout"), float(ctx.timeout)
        ),
        retries=_option_int(ctx, ("availability_retries",), 1),
        max_redirects=_option_int(
            ctx, ("availability_max_redirects", "max_redirects"), MAX_REDIRECTS
        ),
        allow_private=bool(ctx.options.get("allow_private", False)),
        check_alternate_scheme=_option_bool(
            ctx, ("check_alternate_scheme",), True
        ),
        ca_bundle=(
            str(
                _option_value(ctx, "cafile", "ca_bundle", default="") or ""
            ).strip()
            or None
        ),
    )


def _admin_discovery_options(
    ctx: ToolContext, explicit_mode: bool
) -> AdminDiscoveryOptions:
    raw_custom = _option_value(ctx, "admin_paths", "admin_path", default=())
    if isinstance(raw_custom, str):
        custom_paths = tuple(
            part.strip() for part in raw_custom.split(",") if part.strip()
        )
    elif isinstance(raw_custom, (list, tuple)):
        custom_paths = tuple(str(part) for part in raw_custom)
    else:
        custom_paths = ()
    default_delay = 0.05 if explicit_mode or ctx.interactive else 0.0
    return AdminDiscoveryOptions(
        profile=str(_option_value(ctx, "admin_profile", default="standard")),
        max_passive_requests=_option_int(
            ctx, ("admin_max_passive_requests",), 12
        ),
        max_active_paths=_option_int(ctx, ("admin_max_paths",), 40),
        max_total_requests=_option_int(
            ctx, ("admin_max_total_requests", "max_requests"), 60
        ),
        max_js_files=_option_int(ctx, ("admin_max_js_files",), 5),
        max_sitemaps=_option_int(ctx, ("admin_max_sitemaps",), 3),
        concurrency=_option_int(ctx, ("admin_threads",), 2),
        delay_seconds=_option_float(
            ctx, ("admin_delay", "delay"), default_delay
        ),
        base_path=str(_option_value(ctx, "admin_base_path", default="") or ""),
        custom_paths=custom_paths,
    ).normalized()


def _print_availability(ctx: ToolContext, report: dict) -> None:
    dns = report.get("dns") or {}
    tcp = report.get("tcp") or {}
    tls = report.get("tls") or {}
    http = report.get("http") or {}
    certificate = tls.get("certificate") or {}

    def marker(status: str) -> str:
        if status in ("success", "available"):
            return "[green][+] SUCCESS[/green]"
        if status in ("responding", "not_applicable", "not_tested"):
            return "[yellow][!] WARNING[/yellow]" if status == "responding" else "[cyan][*] INFO[/cyan]"
        return "[red][-] FAILED[/red]"

    ctx.console.print(
        "[cyan][*] Website Availability & Connectivity Analyzer[/cyan]"
    )
    ctx.console.print(
        "[cyan][*] INFO[/cyan] Target: {}".format(
            escape_markup(report.get("target_url") or "-")
        )
    )
    ctx.console.print(
        "{} DNS: {} | IPv4: {} | IPv6: {}".format(
            marker(str(dns.get("status"))),
            escape_markup(dns.get("status")),
            escape_markup(", ".join(dns.get("ipv4") or []) or "none"),
            escape_markup(", ".join(dns.get("ipv6") or []) or "none"),
        )
    )
    ctx.console.print(
        "{} TCP: {} | IPv4: {} | IPv6: {}".format(
            marker(str(tcp.get("status"))),
            escape_markup(tcp.get("status")),
            escape_markup(tcp.get("ipv4_status") or "not tested"),
            escape_markup(tcp.get("ipv6_status") or "not tested"),
        )
    )
    tls_detail = tls.get("version") or ""
    if certificate.get("expires_at"):
        tls_detail = "{} | certificate expires {}".format(
            tls_detail, certificate["expires_at"]
        ).strip(" |")
    ctx.console.print(
        "{} SSL/TLS: {}{}".format(
            marker(str(tls.get("status"))),
            escape_markup(tls.get("status")),
            " | " + escape_markup(tls_detail) if tls_detail else "",
        )
    )
    ctx.console.print(
        "{} HTTP: {} | {} ms | {}".format(
            marker(str(http.get("status"))),
            escape_markup(http.get("status_code") or "no response"),
            escape_markup(http.get("response_time_ms") or "-"),
            escape_markup(http.get("content_type") or "content type not disclosed"),
        )
    )
    ctx.console.print(
        "[cyan][*] INFO[/cyan] Final verdict: {}".format(
            escape_markup(report.get("verdict") or "INCONCLUSIVE")
        )
    )


def _availability_findings(report: dict) -> list[dict]:
    findings = []
    for error in report.get("errors") or []:
        if not isinstance(error, dict):
            continue
        findings.append(
            make_finding(
                "Website availability: {}".format(
                    str(error.get("code") or "diagnostic").replace("_", " ")
                ),
                severity="low",
                confidence=90,
                evidence=str(error.get("message") or ""),
                remediation=(
                    "Review the DNS, TCP, TLS and HTTP stage results in "
                    "the report before treating the website as down."
                ),
                status="informational",
                error_code=error.get("code"),
                category=error.get("category"),
            )
        )
    for warning in report.get("warnings") or []:
        findings.append(
            make_finding(
                "Website availability warning",
                severity="low",
                confidence=80,
                evidence=str(warning),
                remediation="Review the warning and schedule maintenance if needed.",
                status="informational",
            )
        )
    return findings


def _option17_result(
    *,
    mode: str,
    base_url: str,
    availability: Optional[dict],
    admin_rows: list[dict],
    admin_summary: str,
    admin_extra: dict,
    admin_findings: list[dict],
) -> ToolResult:
    rows: list[dict] = []
    if availability:
        rows.extend(availability_rows(availability))
    rows.append(
        {"label": "Authorization", "value": "Confirmed by the user"}
    )
    rows.extend(admin_rows)
    if mode == "availability":
        title = "Website Availability & Connectivity Analyzer"
        summary = str((availability or {}).get("assessment") or admin_summary)
    elif mode == "both":
        title = "Website Availability + Admin Panel Discovery"
        summary = "Availability: {}. {}".format(
            (availability or {}).get("verdict") or "INCONCLUSIVE",
            admin_summary,
        )
    else:
        title = "Admin Panel Finder"
        summary = admin_summary
    extra = dict(admin_extra)
    summary_obj = extra.get("summary") or {}
    if summary_obj:
        extra.setdefault("primary_counts", summary_obj.get("primary_counts"))
        extra.setdefault("legacy_counts", summary_obj.get("legacy_counts"))
        extra.setdefault(
            "professional_counts", summary_obj.get("professional_counts")
        )
        extra.setdefault("consistent", summary_obj.get("consistent"))
        extra.setdefault("consistency", summary_obj.get("consistency"))
    extra.update(
        {
            "mode": mode,
            "authorization_confirmed": True,
            "availability": availability,
        }
    )
    findings = []
    if availability:
        findings.extend(_availability_findings(availability))
    findings.extend(admin_findings)
    return ToolResult(
        "admin-finder", title, base_url, rows, summary, extra,
        findings=findings,
    )


def run_admin_finder(ctx: ToolContext) -> Optional[ToolResult]:
    """[17] Website availability plus evidence-based admin discovery.

    Menu/CLI mode runs the DNS -> TCP -> TLS -> HTTP availability
    analyzer first, then passive public-source discovery (homepage,
    robots.txt, sitemap.xml and referenced JavaScript), then a
    conservative common-path check.  A bare HTTP 200 is never treated
    as proof of an admin panel.  Direct historical calls with no mode
    option keep admin-only behaviour for backward compatibility.
    """
    raw = ctx.target or ctx.ask("\n[?] Enter target site URL: ", key="target")
    normalized_target, target_error = normalize_availability_target(raw or "")
    if target_error or not normalized_target:
        message = (
            target_error.get("message") if target_error else "No valid URL entered."
        )
        ctx.console.print(
            "[red][-] FAILED[/red] {}".format(escape_markup(message))
        )
        return None
    base_url = _clean_base_url(normalized_target)
    if not base_url:
        ctx.console.print("[red][-] FAILED[/red] No valid URL entered.")
        return None

    mode, explicit_mode = _option17_mode(ctx)
    if not ctx.require_authorization(base_url):
        return None

    allow_private = bool(ctx.options.get("allow_private", False))
    probe_timeout = max(1, min(ctx.timeout, 15))
    session = get_session(timeout=ctx.timeout, retries=0)
    availability: Optional[dict] = None

    def _empty_summary(planned=0, skipped=0, stop_reason=""):
        return summarize_admin_results(
            [], planned=planned, skipped=skipped, target=base_url,
            mode=mode, stop_reason=stop_reason,
        )

    try:
        # One verified trust store for availability, passive
        # discovery, baseline creation and active checks.  A
        # missing/invalid CA bundle fails closed here as INCOMPLETE
        # before any request, instead of crashing mid-baseline with
        # a raw OSError or silently using an unverified connection.
        try:
            configure_session_tls(
                session, _availability_options(ctx).ca_bundle
            )
        except CABundleError as exc:
            tls_error = classify_network_error(exc, "tls")
            reason = (
                "INCOMPLETE: {} Admin discovery was not run and no "
                "baseline was created.".format(tls_error["message"])
            )
            ctx.console.print(
                "[red][-] FAILED[/red] {}".format(escape_markup(reason))
            )
            if mode in ("both", "availability"):
                availability = {
                    "target_url": normalized_target,
                    "verdict": "TLS FAILURE",
                    "availability": "unreachable_tls",
                    "assessment": tls_error["message"],
                    "dns": {"status": "not_tested", "ipv4": [], "ipv6": []},
                    "tcp": {"status": "not_tested"},
                    "tls": {
                        "status": "failed",
                        "version": "",
                        "certificate": {},
                        "error": tls_error,
                        "ca_bundle_path": tls_error.get(
                            "ca_bundle_path", ""
                        ),
                        "ca_bundle_source": tls_error.get(
                            "ca_bundle_source", ""
                        ),
                    },
                    "http": {"status": "not_tested", "status_code": None},
                    "errors": [tls_error],
                    "warnings": [],
                }
            return _option17_result(
                mode=mode,
                base_url=base_url,
                availability=availability,
                admin_rows=[
                    {"label": "Admin discovery status", "value": "INCOMPLETE"},
                    {"label": "Admin discovery", "value": reason},
                    {
                        "label": "Baseline error",
                        "value": "{}: {}".format(
                            tls_error.get("code"), tls_error.get("message")
                        ),
                    },
                ],
                admin_summary=reason,
                admin_extra={
                    "found": 0,
                    "checked": 0,
                    "skipped": 0,
                    "scan_status": "INCOMPLETE",
                    "incomplete": True,
                    "inconclusive_scan": True,
                    "baseline_status": "failed",
                    "baseline_failures": 1,
                    "baseline_errors": [tls_error],
                    "summary": _empty_summary(stop_reason=reason),
                    "admin_discovery": {
                        "status": "incomplete",
                        "baseline_status": "failed",
                        "planned": 0,
                        "checked": 0,
                        "skipped": 0,
                        "stop_reason": reason,
                    },
                },
                admin_findings=[],
            )
        if mode in ("both", "availability"):
            availability = analyze_website_availability(
                normalized_target,
                session=session,
                options=_availability_options(ctx),
                fetcher=safe_fetch,
            )
            _print_availability(ctx, availability)
            if mode == "availability":
                return _option17_result(
                    mode=mode,
                    base_url=base_url,
                    availability=availability,
                    admin_rows=[
                        {
                            "label": "Admin discovery",
                            "value": "Not run (availability-only mode)",
                        }
                    ],
                    admin_summary="Admin discovery was not run.",
                    admin_extra={
                        "found": 0,
                        "checked": 0,
                        "skipped": 0,
                        "summary": _empty_summary(),
                        "admin_discovery": {"status": "not_run"},
                    },
                    admin_findings=[],
                )

            http = availability.get("http") or {}
            http_error = http.get("error") or {}
            availability_state = str(availability.get("availability") or "")
            skip_admin_reason = ""
            if availability_state in (
                "invalid", "blocked", "unreachable_dns", "unreachable_tcp",
                "unreachable_tls",
            ):
                skip_admin_reason = (
                    "Admin discovery was skipped because the availability "
                    "diagnosis stopped at the {} stage.".format(
                        availability_state.replace("unreachable_", "").upper()
                    )
                )
            elif http_error.get("code") in (
                "HTTP_429_RATE_LIMITED", "REDIRECT_LOOP",
                "TOO_MANY_REDIRECTS", "PROXY_ERROR",
                "DNS_RESOLUTION_FAILED", "TLS_CERTIFICATE_VERIFICATION_FAILED",
                "TLS_CA_BUNDLE_MISSING", "TLS_CA_BUNDLE_INVALID",
                "TLS_HANDSHAKE_FAILED", "CONNECTION_REFUSED",
                "CONNECTION_RESET", "NETWORK_UNREACHABLE",
                "TCP_CONNECTION_TIMEOUT", "HTTP_TIMEOUT",
            ):
                skip_admin_reason = (
                    "Admin discovery was skipped to respect the diagnosed "
                    "condition: {}".format(http_error.get("message"))
                )
            if skip_admin_reason:
                ctx.console.print(
                    "[yellow][!] WARNING[/yellow] {}".format(
                        escape_markup(skip_admin_reason)
                    )
                )
                return _option17_result(
                    mode=mode,
                    base_url=base_url,
                    availability=availability,
                    admin_rows=[
                        {"label": "Admin discovery", "value": skip_admin_reason}
                    ],
                    admin_summary=skip_admin_reason,
                    admin_extra={
                        "found": 0,
                        "checked": 0,
                        "skipped": 0,
                        "scan_status": "INCOMPLETE",
                        "incomplete": True,
                        "inconclusive_scan": True,
                        "summary": _empty_summary(
                            stop_reason=skip_admin_reason
                        ),
                        "admin_discovery": {
                            "status": "skipped",
                            "scan_status": "INCOMPLETE",
                            "stop_reason": skip_admin_reason,
                        },
                    },
                    admin_findings=[],
                )

        admin_options = _admin_discovery_options(ctx, explicit_mode)
        passive = {
            "candidates": [],
            "cms": [],
            "sources": [],
            "errors": [],
            "warnings": [],
            "requests_made": 0,
            "stop_reason": "",
            "homepage": {},
        }
        if _option_bool(ctx, ("passive_discovery",), True):
            passive = passive_discovery(
                session,
                base_url,
                fetcher=safe_fetch,
                timeout=probe_timeout,
                allow_private=allow_private,
                options=admin_options,
            )
        cms = merge_cms(passive.get("cms") or [])
        candidates = build_candidate_paths(
            passive.get("candidates") or [], cms, admin_options
        )
        planned_count = len(candidates)
        planned_candidates = list(candidates)
        budget_for_active = (
            admin_options.max_total_requests
            - int(passive.get("requests_made") or 0)
            - ADMIN_BASELINE_COUNT
        )
        budget_skipped = 0
        if budget_for_active < len(candidates):
            budget_skipped = len(candidates) - max(0, budget_for_active)
            candidates = candidates[: max(0, budget_for_active)]

        cms_text = ", ".join(
            "{} ({}%)".format(item["platform"], item["confidence"])
            for item in cms
        ) or "Not identified"
        ctx.console.print(
            "[cyan][*] INFO[/cyan] Admin discovery: CMS {}; "
            "{} passive candidate(s); {} path(s) planned.".format(
                escape_markup(cms_text),
                len(passive.get("candidates") or []),
                len(candidates),
            )
        )

        def skipped_result(
            reason: str,
            baseline_errors=None,
            incomplete: bool = False,
            baseline_failed: bool = False,
        ) -> ToolResult:
            if incomplete and not reason.startswith("INCOMPLETE"):
                reason = "INCOMPLETE: " + reason
            rows = [
                {"label": "CMS identification", "value": cms_text},
                {
                    "label": "Passive discovery",
                    "value": "{} request(s), {} candidate(s)".format(
                        passive.get("requests_made") or 0,
                        len(passive.get("candidates") or []),
                    ),
                },
                {
                    "label": "Admin discovery status",
                    "value": "INCOMPLETE" if incomplete else "SKIPPED",
                },
                {"label": "Admin discovery", "value": reason},
            ]
            for error in baseline_errors or []:
                rows.append(
                    {
                        "label": "Baseline error",
                        "value": "{}: {}".format(
                            error.get("code"), error.get("message")
                        ),
                    }
                )
            return _option17_result(
                mode=mode,
                base_url=base_url,
                availability=availability,
                admin_rows=rows,
                admin_summary=reason,
                admin_extra={
                    "found": 0,
                    "checked": 0,
                    "confirmed": 0,
                    "login": 0,
                    "restricted": 0,
                    "unverified": 0,
                    "catch_all": 0,
                    "catch_all_detected": False,
                    "waf_blocked": False,
                    "inconclusive_scan": True,
                    "scan_status": "INCOMPLETE" if incomplete else "SKIPPED",
                    "incomplete": bool(incomplete),
                    "baseline_status": (
                        "failed" if baseline_failed else "not_created"
                    ),
                    "redirects": 0,
                    "soft_404": 0,
                    "not_found": 0,
                    "rate_limited": 0,
                    "server_error": 0,
                    "inconclusive": 0,
                    "failed": 0,
                    "skipped": planned_count,
                    "unique_login_destinations": 0,
                    "login_destination_groups": {},
                    "external_redirects": 0,
                    "same_host_redirects": 0,
                    "canonical_redirects": 0,
                    "connection_errors": 0,
                    "timeouts": 0,
                    "summary": _empty_summary(
                        planned=planned_count, skipped=planned_count,
                        stop_reason=reason,
                    ),
                    "baselines": [],
                    "baseline_failures": len(baseline_errors or []),
                    "baseline_errors": baseline_errors or [],
                    "findings": [],
                    "admin_discovery": {
                        "status": "incomplete" if incomplete else "skipped",
                        "scan_status": (
                            "INCOMPLETE" if incomplete else "SKIPPED"
                        ),
                        "baseline_status": (
                            "failed" if baseline_failed else "not_created"
                        ),
                        "profile": admin_options.profile,
                        "cms": cms,
                        "passive": passive,
                        "planned_paths": planned_candidates,
                        "planned": planned_count,
                        "checked": 0,
                        "skipped": planned_count,
                        "budget_skipped": budget_skipped,
                        "stop_reason": reason,
                        "concurrency": admin_options.concurrency,
                        "delay_seconds": admin_options.delay_seconds,
                        "max_total_requests": admin_options.max_total_requests,
                    },
                },
                admin_findings=[],
            )

        if passive.get("stop_reason"):
            return skipped_result(
                str(passive["stop_reason"]), incomplete=True
            )
        if not candidates:
            return skipped_result(
                "Admin discovery was skipped because the configured "
                "request budget left no active path checks.",
                incomplete=True,
            )

        baselines: list[dict] = []
        baseline_errors: list[dict] = []
        baseline_ssrf = False
        for _ in range(ADMIN_BASELINE_COUNT):
            random_path = "/zx9q-" + secrets.token_hex(4)
            started = time.perf_counter()
            try:
                response = safe_fetch(
                    session,
                    base_url + random_path,
                    timeout=probe_timeout,
                    allow_private=allow_private,
                    follow_redirects=False,
                )
            except SSRFBlockedError as exc:
                baseline_ssrf = True
                baseline_errors.append(classify_network_error(exc, "http"))
                continue
            except (requests.RequestException, OSError) as exc:
                # OSError covers a missing CA bundle: requests raises
                # a plain IOError ("Could not find a suitable TLS CA
                # certificate bundle"), not a RequestException, and
                # it must be reported as an INCOMPLETE baseline
                # instead of crashing the scan.
                baseline_errors.append(classify_network_error(exc, "http"))
                continue
            body = response.content or b""
            baseline = _make_baseline(
                random_path, response.status_code, body
            )
            baseline.update(
                {
                    "body_hash": _fingerprint(body),
                    "content_type": str(
                        response.headers.get("Content-Type") or ""
                    ),
                    "server": str(response.headers.get("Server") or ""),
                    "response_time_ms": round(
                        (time.perf_counter() - started) * 1000, 2
                    ),
                }
            )
            baselines.append(baseline)
            if response.status_code == 429:
                return skipped_result(
                    "HTTP 429 rate limit received while building the "
                    "baseline; active admin path checks were stopped.",
                    baseline_errors,
                    incomplete=True,
                    baseline_failed=True,
                )
        if not baselines:
            if baseline_ssrf and mode == "admin" and not explicit_mode:
                # Historical direct-call contract: an SSRF-blocked
                # admin-only run returns None.
                first = baseline_errors[0] if baseline_errors else {}
                ctx.console.print(
                    "[red][-] FAILED[/red] {}".format(
                        escape_markup(first.get("message") or "Blocked.")
                    )
                )
                return None
            detail = "; ".join(
                "{}: {}".format(error.get("code"), error.get("message"))
                for error in baseline_errors
            ) or "No baseline response was received."
            return skipped_result(
                "Admin discovery could not build a baseline. " + detail,
                baseline_errors,
                incomplete=True,
                baseline_failed=True,
            )

        baseline_info = (
            baselines[0]["status"],
            baselines[0]["length"],
            baselines[0].get("body_hash") or _fingerprint(b""),
        )
        ctx.console.print(
            "[cyan][*] INFO[/cyan] Baselines: {} random path(s), "
            "statuses {}. Probing {} path(s) with concurrency {} ...".format(
                len(baselines),
                ", ".join(str(item["status"]) for item in baselines),
                len(candidates),
                admin_options.concurrency,
            )
        )

        def _probe(candidate: dict) -> dict:
            path = str(candidate.get("path") or "/")
            original_url = base_url + path
            chain: list[dict] = []
            visited = {original_url}
            current_url = original_url
            result = {
                "path": path,
                "original_url": original_url,
                "final_url": original_url,
                "status": "",
                "status_code": None,
                "classification": "INCONCLUSIVE",
                "primary_classification": "INCONCLUSIVE",
                "professional_classification": "Inconclusive",
                "confidence": 30,
                "redirect_status": None,
                "redirect_destination": "",
                "redirect_destination_kind": "",
                "redirect_external": False,
                "redirect_same_host": False,
                "canonical_redirect": False,
                "remediation": "",
                "evidence": "",
                "chain": chain,
                "redirect_chain": chain,
                "failed": False,
                "error": None,
                "title": "",
                "content_type": "",
                "server": "",
                "response_time_ms": None,
                "discovery_methods": list(candidate.get("methods") or []),
                "discovery_evidence": list(candidate.get("evidence") or []),
                "cms": [],
                "_content_key": "",
            }
            total_started = time.perf_counter()
            for _hop in range(MAX_REDIRECTS + 1):
                response = None
                last_error = None
                for attempt in range(2):
                    try:
                        response = safe_fetch(
                            session,
                            current_url,
                            timeout=probe_timeout,
                            allow_private=allow_private,
                            follow_redirects=False,
                        )
                        break
                    except (
                        SSRFBlockedError,
                        requests.RequestException,
                        OSError,
                    ) as exc:
                        # OSError: missing CA bundle (plain IOError
                        # from requests), reported per path instead
                        # of crashing the probe thread.
                        last_error = classify_network_error(exc, "http")
                        if (
                            attempt == 0
                            and last_error.get("retryable")
                            and not isinstance(exc, SSRFBlockedError)
                        ):
                            if admin_options.delay_seconds:
                                time.sleep(admin_options.delay_seconds)
                            continue
                        break
                if response is None:
                    result["failed"] = True
                    result["error"] = last_error
                    result["evidence"] = "{}: {}".format(
                        (last_error or {}).get("code") or "NETWORK_ERROR",
                        (last_error or {}).get("message")
                        or "The request failed.",
                    )
                    result["final_url"] = current_url
                    result["response_time_ms"] = round(
                        (time.perf_counter() - total_started) * 1000, 2
                    )
                    return finalize_admin_result(result)

                status = int(response.status_code)
                body = response.content or b""
                headers = dict(response.headers or {})
                location = headers.get("Location") or headers.get("location")
                chain.append(
                    {
                        "url": current_url,
                        "status": status,
                        "location": str(location or ""),
                        "destination": "",
                        "destination_kind": "",
                        "external": False,
                        "same_host": False,
                        "canonical": False,
                    }
                )
                result["status"] = str(status)
                result["status_code"] = status
                result["final_url"] = current_url
                result["title"] = _extract_title(body)
                result["content_type"] = str(
                    headers.get("Content-Type") or headers.get("content-type") or ""
                )
                result["server"] = str(
                    headers.get("Server") or headers.get("server") or ""
                )
                result["cms"] = detect_cms(body, headers, current_url)
                result["response_time_ms"] = round(
                    (time.perf_counter() - total_started) * 1000, 2
                )
                if status not in REDIRECT_STATUSES:
                    classification, evidence = _classify_final_response(
                        status,
                        len(body),
                        _fingerprint(body),
                        body,
                        urlparse(current_url).path or "/",
                        baseline_info,
                        headers=headers,
                        baselines=baselines,
                    )
                    if len(chain) > 1:
                        evidence = "{} (after {} redirect(s))".format(
                            evidence, len(chain) - 1
                        )
                    result["classification"] = classification
                    result["evidence"] = evidence
                    if status == 200:
                        text = _normalize_text(
                            _extract_text(body),
                            urlparse(current_url).path or "",
                        )
                        result["_content_key"] = "{}|{}|{}".format(
                            status,
                            _extract_title(body).lower(),
                            _fingerprint(text.encode("utf-8")),
                        )
                    if len(chain) > 1:
                        # Followed redirects are same-site by policy;
                        # record the last hop as the destination.
                        result["redirect_destination"] = current_url
                        if not result["redirect_destination_kind"]:
                            result["redirect_destination_kind"] = (
                                "same_host"
                            )
                        result["redirect_same_host"] = True
                    return finalize_admin_result(result)

                details = _redirect_destination_details(
                    base_url, location, current_url=current_url
                )
                kind = details["kind"]
                resolved = details["resolved"]
                hop = chain[-1]
                hop["destination"] = resolved
                hop["destination_kind"] = kind
                hop["external"] = details["external"]
                hop["same_host"] = details["same_host"]
                hop["canonical"] = details["canonical"]
                result["redirect_status"] = status
                result["redirect_destination"] = resolved
                result["redirect_destination_kind"] = kind
                result["redirect_external"] = bool(
                    result["redirect_external"] or details["external"]
                )
                result["redirect_same_host"] = bool(
                    result["redirect_same_host"] or details["same_host"]
                )
                result["canonical_redirect"] = bool(
                    result["canonical_redirect"] or details["canonical"]
                )
                if kind in ("missing", "malformed"):
                    if kind == "missing":
                        result["evidence"] = (
                            "redirect with no usable Location header"
                        )
                        error_code = "REDIRECT_WITHOUT_LOCATION"
                    else:
                        result["evidence"] = (
                            "redirect with a malformed or non-HTTP "
                            "Location header (not followed)"
                        )
                        error_code = "MALFORMED_REDIRECT_LOCATION"
                    result["error"] = {
                        "code": error_code,
                        "category": "redirect",
                        "message": result["evidence"],
                        "detail": "",
                        "retryable": False,
                    }
                    return finalize_admin_result(result)
                result["final_url"] = resolved
                if kind == "external":
                    result["classification"] = "REDIRECT"
                    result["evidence"] = (
                        "redirects outside the target host to {} "
                        "(not followed, unverified)".format(resolved)
                    )
                    return finalize_admin_result(result)
                if kind == "homepage":
                    result["classification"] = "REDIRECT"
                    if details["canonical"]:
                        result["evidence"] = (
                            "redirects to the canonical homepage {} "
                            "(same site, www/apex variant)".format(resolved)
                        )
                    else:
                        result["evidence"] = (
                            "redirects to the homepage {}".format(resolved)
                        )
                    return finalize_admin_result(result)
                if resolved in visited:
                    result["evidence"] = (
                        "redirect loop detected ({} already visited)".format(
                            resolved
                        )
                    )
                    result["error"] = {
                        "code": "REDIRECT_LOOP",
                        "category": "redirect",
                        "message": result["evidence"],
                        "detail": resolved,
                        "retryable": False,
                    }
                    return finalize_admin_result(result)
                visited.add(resolved)
                current_url = resolved
            result["evidence"] = (
                "redirect chain longer than {} hops".format(MAX_REDIRECTS)
            )
            result["error"] = {
                "code": "TOO_MANY_REDIRECTS",
                "category": "redirect",
                "message": result["evidence"],
                "detail": "",
                "retryable": False,
            }
            return finalize_admin_result(result)

        results: list[dict] = []
        stop_reason = ""
        for start in range(0, len(candidates), admin_options.concurrency):
            batch = candidates[start:start + admin_options.concurrency]
            if results and admin_options.delay_seconds:
                time.sleep(admin_options.delay_seconds)
            with ThreadPoolExecutor(
                max_workers=admin_options.concurrency
            ) as pool:
                batch_results = list(pool.map(_probe, batch))
            results.extend(batch_results)
            if any(item.get("status_code") == 429 for item in batch_results):
                stop_reason = (
                    "HTTP 429 rate limit received; remaining admin path "
                    "checks were stopped."
                )
                break
            if any(
                item.get("status_code") == 503
                and "retry" in str(item.get("evidence") or "").lower()
                for item in batch_results
            ):
                stop_reason = (
                    "HTTP 503 with a retry instruction received; remaining "
                    "admin path checks were stopped."
                )
                break
            if (
                baselines
                and all(item["status"] == 403 for item in baselines)
                and batch_results
                and all(item.get("status_code") == 403 for item in batch_results)
            ):
                stop_reason = (
                    "HTTP 403 blocking was confirmed on baselines and "
                    "admin paths; remaining checks were stopped."
                )
                break

        results, duplicate_paths = dedupe_admin_results(results)
        checked = len(results)
        skipped = planned_count - checked
        cms = merge_cms(
            list(cms)
            + [item for result in results for item in result.get("cms") or []]
        )
        cms_text = ", ".join(
            "{} ({}%)".format(item["platform"], item["confidence"])
            for item in cms
        ) or "Not identified"

        catch_all = False
        content_groups: dict[str, list[dict]] = {}
        for item in results:
            if item.get("_content_key"):
                content_groups.setdefault(item["_content_key"], []).append(item)
        if content_groups and checked >= 8:
            largest = max(content_groups.values(), key=len)
            if len(largest) / checked >= ADMIN_CATCH_ALL_RATIO:
                catch_all = True
                for item in largest:
                    if item["classification"] in (
                        "CONFIRMED CANDIDATE", "LOGIN PAGE", "UNVERIFIED",
                        "SOFT-404",
                    ):
                        item["classification"] = "CATCH-ALL"
                        item["evidence"] = (
                            "identical content on {}/{} paths - catch-all "
                            "site, result unreliable (was: {})".format(
                                len(largest), checked, item["evidence"]
                            )
                        )
                        finalize_admin_result(item)

        completed = [item for item in results if not item["failed"]]
        waf_blocked = bool(
            baselines
            and completed
            and all(item["status"] == 403 for item in baselines)
            and all(item.get("status_code") == 403 for item in completed)
        )
        if waf_blocked:
            for item in completed:
                if item["classification"] == "ACCESS RESTRICTED":
                    item["classification"] = "INCONCLUSIVE"
                    item["evidence"] = (
                        "HTTP 403 on every tested path including random "
                        "baselines - a WAF/firewall is refusing requests, "
                        "so this path is inconclusive, not an "
                        "access-restricted panel"
                    )
                    finalize_admin_result(item, confidence=25)
            ctx.console.print(
                "[yellow][!] WARNING[/yellow] HTTP 403 blocking was "
                "detected; admin results are inconclusive."
            )

        for item in results:
            finalize_admin_result(item)
        classification_summary = summarize_admin_results(
            results,
            planned=planned_count,
            skipped=skipped,
            budget_skipped=budget_skipped,
            target=base_url,
            mode=mode,
            stop_reason=stop_reason,
            duplicate_paths=duplicate_paths,
        )
        counts = classification_summary["legacy_counts"]
        primary_counts = classification_summary["primary_counts"]
        professional_counts = classification_summary[
            "professional_counts"
        ]
        failed = classification_summary["failed"]
        login_groups = classification_summary[
            "login_destination_groups"
        ]
        if not classification_summary["consistent"]:
            ctx.console.print(
                "[yellow][!] WARNING[/yellow] Classification summary "
                "consistency check: {}".format(
                    escape_markup(
                        "; ".join(
                            classification_summary["consistency"][
                                "errors"
                            ]
                        )
                    )
                )
            )

        for item in results:
            status = item["status"] or "?"
            methods = ", ".join(item.get("discovery_methods") or [])
            line = (
                "{} [{}] {} (HTTP {}) - {} | confidence {}% | "
                "method: {}".format(
                    item["professional_classification"],
                    item["primary_classification"],
                    item["path"],
                    status,
                    item["evidence"],
                    item["confidence"],
                    methods or "common_path",
                )
            )
            if item["classification"] == "CONFIRMED CANDIDATE":
                ctx.console.print(
                    "[green][+] SUCCESS[/green] {}".format(escape_markup(line))
                )
            elif item["classification"] in (
                "LOGIN PAGE", "ACCESS RESTRICTED", "UNVERIFIED", "REDIRECT"
            ):
                ctx.console.print(
                    "[yellow][!] WARNING[/yellow] {}".format(
                        escape_markup(line)
                    )
                )
            elif item["classification"] in ("NOT FOUND", "SOFT-404"):
                ctx.console.print(
                    "[dim][*] INFO {}[/dim]".format(escape_markup(line))
                )
            else:
                ctx.console.print(
                    "[red][-] FAILED[/red] {}".format(escape_markup(line))
                )
        if catch_all:
            ctx.console.print(
                "[yellow][!] WARNING[/yellow] Catch-all site - admin "
                "results are unreliable."
            )
        if stop_reason:
            ctx.console.print(
                "[yellow][!] WARNING[/yellow] {}".format(
                    escape_markup(stop_reason)
                )
            )

        actionable = classification_summary["found"]
        summary = (
            "Admin panel discovery: {} confirmed candidate(s), {} login "
            "page(s), {} access restricted, {} unverified, {} catch-all, "
            "{} redirect(s) ({} external redirect(s), {} same-host "
            "redirect(s)), {} soft-404, {} not found, {} rate limited, "
            "{} server error(s), {} connection error(s), {} timeout(s), "
            "{} inconclusive ({} paths checked, {} skipped, {} unique "
            "login destination(s)). A redirect is never a confirmed "
            "panel; UNVERIFIED is not confirmed."
            .format(
                counts["CONFIRMED CANDIDATE"],
                counts["LOGIN PAGE"],
                counts["ACCESS RESTRICTED"],
                primary_counts["UNVERIFIED"],
                primary_counts["CATCH_ALL"],
                primary_counts["EXTERNAL_REDIRECT"]
                + primary_counts["SAME_HOST_REDIRECT"],
                primary_counts["EXTERNAL_REDIRECT"],
                primary_counts["SAME_HOST_REDIRECT"],
                primary_counts["SOFT_404"],
                primary_counts["NOT_FOUND"],
                primary_counts["RATE_LIMITED"],
                primary_counts["SERVER_ERROR"],
                primary_counts["CONNECTION_ERROR"],
                primary_counts["TIMEOUT"],
                primary_counts["INCONCLUSIVE"],
                checked,
                skipped,
                len(login_groups),
            )
        )
        if not classification_summary["consistent"]:
            summary += (
                " Classification summary consistency check: {}."
                .format(
                    "; ".join(
                        classification_summary["consistency"]["errors"]
                    )
                )
            )
        if catch_all:
            summary = "Catch-all site - results unreliable. " + summary
        if waf_blocked:
            summary = (
                "WAF/firewall blocked tested paths (HTTP 403, including "
                "random baselines) - inconclusive. " + summary
            )
        if stop_reason:
            summary += " " + stop_reason

        def _chain_text(item: dict) -> str:
            parts = [
                "{} (HTTP {})".format(hop["url"], hop["status"])
                for hop in item["chain"]
            ]
            if item["final_url"] and (
                not item["chain"]
                or item["chain"][-1]["url"] != item["final_url"]
            ):
                parts.append(item["final_url"])
            return " -> ".join(parts)

        admin_rows = [
            {"label": "CMS identification", "value": cms_text},
            {
                "label": "Passive discovery",
                "value": "{} request(s), {} candidate(s), sources: {}".format(
                    passive.get("requests_made") or 0,
                    len(passive.get("candidates") or []),
                    ", ".join(
                        sorted(
                            {
                                str(source.get("source"))
                                for source in passive.get("sources") or []
                            }
                        )
                    ) or "none",
                ),
            },
            {
                "label": "Baselines",
                "value": "{} random path(s): {}".format(
                    len(baselines),
                    "; ".join(
                        "{} HTTP {} title={!r}".format(
                            item["path"], item["status"], item["title"]
                        )
                        for item in baselines
                    ),
                ),
            },
        ]
        admin_rows.append(
            {
                "label": "Classification summary",
                "value": (
                    "checked={} skipped={} planned={} consistent={} "
                    "primary={}".format(
                        checked, skipped, planned_count,
                        classification_summary["consistent"],
                        ", ".join(
                            "{}={}".format(name, primary_counts[name])
                            for name in primary_counts
                        ),
                    )
                ),
            }
        )
        if catch_all:
            admin_rows.append(
                {
                    "label": "Warning",
                    "value": "Catch-all site - results unreliable.",
                }
            )
        if stop_reason:
            admin_rows.append(
                {"label": "Stop reason", "value": stop_reason}
            )
        for item in results:
            admin_rows.append(
                {
                    "label": item["path"],
                    "value": (
                        "HTTP {} - {} / {} / {}: {} | confidence: {}% | "
                        "method: {} | title: {} | final URL: {} | "
                        "redirect destination: {} | chain: {}"
                        .format(
                            item["status"] or "?",
                            item["professional_classification"],
                            item["primary_classification"],
                            item["classification"],
                            item["evidence"],
                            item["confidence"],
                            ", ".join(item.get("discovery_methods") or [])
                            or "common_path",
                            item.get("title") or "-",
                            item["final_url"],
                            item.get("redirect_destination") or "-",
                            _chain_text(item),
                        )
                    ),
                }
            )

        findings_data = [
            {
                "path": item["path"],
                "original_url": item["original_url"],
                "final_url": item["final_url"],
                "status": item["status"],
                "status_code": item.get("status_code"),
                "classification": item["classification"],
                "primary_classification": item[
                    "primary_classification"
                ],
                "professional_classification": item[
                    "professional_classification"
                ],
                "confidence": item["confidence"],
                "evidence": item["evidence"],
                "remediation": item.get("remediation") or "",
                "redirect_status": item.get("redirect_status"),
                "redirect_destination": item.get(
                    "redirect_destination"
                ) or "",
                "redirect_destination_kind": item.get(
                    "redirect_destination_kind"
                ) or "",
                "redirect_external": bool(
                    item.get("redirect_external")
                ),
                "redirect_same_host": bool(
                    item.get("redirect_same_host")
                ),
                "canonical_redirect": bool(
                    item.get("canonical_redirect")
                ),
                "title": item.get("title") or "",
                "content_type": item.get("content_type") or "",
                "server": item.get("server") or "",
                "response_time_ms": item.get("response_time_ms"),
                "discovery_methods": item.get("discovery_methods") or [],
                "discovery_evidence": item.get("discovery_evidence") or [],
                "cms": item.get("cms") or [],
                "redirect_chain": item["chain"],
                "failed": item["failed"],
                "error": item.get("error"),
            }
            for item in results
        ]
        incomplete_scan = bool(stop_reason or skipped or baseline_errors)
        if baseline_errors and not summary.startswith("INCOMPLETE"):
            summary = (
                "INCOMPLETE (partial baseline: {} baseline request(s) "
                "failed): {}".format(len(baseline_errors), summary)
            )
        admin_extra = {
            "found": actionable,
            "checked": checked,
            "confirmed": counts["CONFIRMED CANDIDATE"],
            "login": counts["LOGIN PAGE"],
            "restricted": counts["ACCESS RESTRICTED"],
            "unverified": counts["UNVERIFIED"],
            "catch_all": counts["CATCH-ALL"],
            "catch_all_detected": catch_all,
            "waf_blocked": waf_blocked,
            "inconclusive_scan": bool(waf_blocked or catch_all),
            "scan_status": "INCOMPLETE" if incomplete_scan else "COMPLETE",
            "incomplete": incomplete_scan,
            "baseline_status": "partial" if baseline_errors else "created",
            "redirects": counts["REDIRECT"],
            "soft_404": counts["SOFT-404"],
            "not_found": counts["NOT FOUND"],
            "rate_limited": counts["RATE LIMITED"],
            "server_error": counts["SERVER ERROR"],
            "inconclusive": primary_counts["INCONCLUSIVE"],
            "external_redirects": primary_counts["EXTERNAL_REDIRECT"],
            "same_host_redirects": primary_counts[
                "SAME_HOST_REDIRECT"
            ],
            "canonical_redirects": classification_summary[
                "canonical_redirect_observations"
            ],
            "connection_errors": primary_counts["CONNECTION_ERROR"],
            "timeouts": primary_counts["TIMEOUT"],
            "primary_counts": primary_counts,
            "legacy_counts": counts,
            "summary": classification_summary,
            "consistent": classification_summary["consistent"],
            "consistency": classification_summary["consistency"],
            "failed": failed,
            "skipped": skipped,
            "unique_login_destinations": len(login_groups),
            "login_destination_groups": login_groups,
            "professional_counts": professional_counts,
            "cms": cms,
            "baselines": [
                {
                    "path": item["path"],
                    "status": item["status"],
                    "title": item["title"],
                    "hash": item["hash"],
                    "body_hash": item.get("body_hash"),
                    "length": item["length"],
                    "content_type": item.get("content_type"),
                    "server": item.get("server"),
                    "response_time_ms": item.get("response_time_ms"),
                }
                for item in baselines
            ],
            "baseline_failures": len(baseline_errors),
            "baseline_errors": baseline_errors,
            "findings": findings_data,
            "admin_discovery": {
                "status": (
                    "incomplete"
                    if baseline_errors
                    else "completed"
                    if not stop_reason
                    else "stopped"
                ),
                "scan_status": (
                    "INCOMPLETE" if incomplete_scan else "COMPLETE"
                ),
                "baseline_status": (
                    "partial" if baseline_errors else "created"
                ),
                "profile": admin_options.profile,
                "cms": cms,
                "passive": passive,
                "planned_paths": planned_candidates,
                "planned": planned_count,
                "checked": checked,
                "skipped": skipped,
                "budget_skipped": budget_skipped,
                "stop_reason": stop_reason,
                "concurrency": admin_options.concurrency,
                "delay_seconds": admin_options.delay_seconds,
                "max_total_requests": admin_options.max_total_requests,
                "passive_requests": passive.get("requests_made") or 0,
                "baseline_requests": len(baselines) + len(baseline_errors),
            },
            "coverage_notes": (
                "Passive public-source discovery plus conservative "
                "common-path GET checks with soft-404 baseline "
                "comparison. JavaScript-rendered panels are reported "
                "INCONCLUSIVE. Login forms are identified and reported; "
                "no login was attempted and no discovered path is "
                "claimed to be vulnerable."
            ),
        }
        admin_findings = [
            make_finding(
                "Admin panel candidate at {}".format(item["path"]),
                severity=(
                    "medium"
                    if item["classification"] == "CONFIRMED CANDIDATE"
                    else "low"
                ),
                confidence=item["confidence"],
                evidence=item["evidence"],
                remediation=(
                    "Confirm the panel is intended to be reachable and "
                    "protected by strong authentication."
                ),
                cwe="CWE-862",
                status="potential_candidate",
                path=item["path"],
                classification=item["classification"],
                primary_classification=item["primary_classification"],
                professional_classification=item[
                    "professional_classification"
                ],
                status_code=item.get("status_code"),
                redirect_destination=item.get(
                    "redirect_destination"
                ) or "",
                redirect_destination_kind=item.get(
                    "redirect_destination_kind"
                ) or "",
            )
            for item in results
            if item["classification"] in ADMIN_ACTIONABLE
        ]
        return _option17_result(
            mode=mode,
            base_url=base_url,
            availability=availability,
            admin_rows=admin_rows,
            admin_summary=summary,
            admin_extra=admin_extra,
            admin_findings=admin_findings,
        )
    finally:
        try:
            session.close()
        except Exception:
            pass


#: Per-subdomain states reported by the subdomain finder. "DNS
#: Resolved" means the name has validated A/AAAA records;
#: "HTTP/HTTPS Reachable" (opt-in --http-check probe) means a web
#: server answered.
SUBDOMAIN_STATE_DISCOVERED = "Discovered"
SUBDOMAIN_STATE_RESOLVED = "DNS Resolved"
SUBDOMAIN_STATE_HTTP = "HTTP Reachable"
SUBDOMAIN_STATE_HTTPS = "HTTPS Reachable"
SUBDOMAIN_STATE_FAILED = "DNS Resolution Failed"
SUBDOMAIN_STATE_NOT_CHECKED = "DNS Not Checked"

#: Public fallback resolvers, used ONLY when the system resolver cannot
#: be initialised — the normal state on Termux / NetHunter rootless,
#: where /etc/resolv.conf is absent. No root access is needed.
_FALLBACK_NAMESERVERS = ("8.8.8.8", "1.1.1.1")


def _format_sources(sources: set[str]) -> str:
    """Render a set of discovery sources as one stable label.

    "crt.sh", "wordlist", or "crt.sh + wordlist" — the order is fixed
    so the same host always renders the same way.
    """
    ordered = [name for name in ("crt.sh", "wordlist") if name in sources]
    return " + ".join(ordered) if ordered else "unknown"


def _query_crtsh(session: requests.Session, domain: str, timeout: int,
                 allow_private: bool = False) -> tuple[list[str], str, str]:
    """Query crt.sh (certificate transparency) for subdomains.

    Returns ``(names, status, detail)`` where ``status`` is one of
    "ok", "blocked", "rate_limited", "truncated", "failed" or "empty".
    A failure never raises: the caller continues with the wordlist
    and reports which source failed and why, instead of silently
    dropping crt.sh and still claiming both sources ran.

    The "truncated" case is the common one for very large domains:
    crt.sh returns far more than the 1 MB ``safe_fetch`` body cap, the
    JSON is cut off mid-document and cannot be parsed.
    """
    url = "https://crt.sh/?q=%25.{}&output=json".format(quote(domain, safe=""))
    try:
        response = safe_fetch(
            session, url, timeout=timeout, allow_private=allow_private
        )
    except SSRFBlockedError as exc:
        return [], "blocked", "blocked by SSRF protection ({})".format(exc)
    except requests.exceptions.Timeout:
        return [], "failed", "request timed out after {}s".format(timeout)
    except requests.RequestException as exc:
        return [], "failed", "connection error ({})".format(exc)
    if response.status_code == 429:
        return [], "rate_limited", "HTTP 429 - crt.sh rate limit, try again later"
    if response.status_code != 200:
        return [], "failed", "HTTP {} from crt.sh".format(response.status_code)
    try:
        entries = response.json()
    except ValueError:
        if getattr(response, "isf_body_truncated", False):
            return [], "truncated", (
                "response exceeded the 1 MB fetch cap and could not be "
                "parsed (large domains return far more data)"
            )
        return [], "failed", "crt.sh returned an invalid JSON response"
    if not isinstance(entries, list):
        return [], "failed", "crt.sh returned an unexpected response"
    names: set[str] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name_value", "")).strip().lower()
        for line in name.splitlines():
            host = line.strip().lstrip("*.")
            if host and host.endswith("." + domain):
                names.add(host)
    if not names:
        return [], "empty", "crt.sh returned no subdomains for this domain"
    return sorted(names), "ok", "{} names".format(len(names))


class _CnameList(list):
    """CNAME targets plus the query status for that call."""

    def __init__(self, values=(), status="SUCCESS"):
        super().__init__(values)
        self.status = status


def _resolve_records(host: str, timeout: float = 5.0) -> dict[str, object]:
    """Validate the A and AAAA records of one host via the DNS engine.

    Returns ``{"a": [...], "aaaa": [...], "error": str, "status":
    str, "statuses": {...}, "not_checked": bool}``. ``error`` is set
    only when nothing resolved. ``not_checked`` is True when nothing
    resolved and at least one query was inconclusive (timeout,
    SERVFAIL, network error): that is never reported as a missing
    or non-resolving name. Scope is enforced before any query.
    """
    enforce_scope_host(host)
    if dns is None:
        return {"a": [], "aaaa": [], "error": "dnspython is not installed",
                "status": "UNKNOWN",
                "statuses": {"A": "UNKNOWN", "AAAA": "UNKNOWN"},
                "not_checked": True}
    statuses = {}
    found = {}
    for rtype in ("A", "AAAA"):
        result = _query_dns(host, rtype,
                            timeout=max(1.0, float(timeout)))
        statuses[rtype] = result.status
        found[rtype] = sorted(set(result.values))
    a, aaaa = found["A"], found["AAAA"]
    answered = ("SUCCESS", "NO_DATA", "NXDOMAIN")
    failed = [st for st in statuses.values() if st not in answered]
    not_checked = not (a or aaaa) and bool(failed)
    if a or aaaa:
        status = "SUCCESS" if not failed else "PARTIAL"
        error = ""
    elif not_checked:
        status = failed[0]
        error = "not checked ({})".format(failed[0])
    elif "NXDOMAIN" in statuses.values():
        status = "NXDOMAIN"
        error = "DNS resolution failed (NXDOMAIN)"
    else:
        status = "NO_DATA"
        error = "DNS resolution failed or timed out"
    return {"a": a, "aaaa": aaaa, "error": error, "status": status,
            "statuses": statuses, "not_checked": not_checked}


def _cname_lookup(host: str, timeout: float = 5.0) -> list[str]:
    """Return the CNAME targets of a host (``.status`` attached).

    Runs through the shared DNS engine (system resolver first,
    public fallback resolvers next, per-attempt timeouts, TCP 53
    fallback). A failed query returns an empty list whose
    ``status`` names the failure, so callers report "not checked"
    instead of claiming there is no CNAME.
    """
    enforce_scope_host(host)
    if dns is None:
        return _CnameList([], "UNKNOWN")
    result = _query_dns(host, "CNAME", timeout=max(1.0, float(timeout)))
    return _CnameList(list(result.values), result.status)


def _classify_records(records: dict[str, object], wildcard_v4: set[str],
                     wildcard_v6: set[str]) -> tuple[list[str], list[str], bool]:
    """Split validated records into live vs wildcard-only.

    Returns ``(live_a, live_aaaa, is_wildcard)``. A host is
    wildcard-only when it resolved but every address is a wildcard-DNS
    answer — that proves nothing about the name, so it is not live.
    """
    live_a = [ip for ip in records["a"] if ip not in wildcard_v4]  # type: ignore[union-attr]
    live_aaaa = [ip for ip in records["aaaa"] if ip not in wildcard_v6]  # type: ignore[union-attr]
    is_wildcard = bool(records["a"] or records["aaaa"]) and not live_a and not live_aaaa
    return live_a, live_aaaa, is_wildcard


def _probe_http(session: requests.Session, host: str, timeout: int,
                allow_private: bool = False) -> str:
    """Actively probe one host for HTTP/HTTPS reachability.

    Tries HTTPS first, then HTTP. Returns "HTTPS Reachable",
    "HTTP Reachable" or "" (no web server answered). The fetch goes
    through ``safe_fetch`` (SSRF protection, capped body), so a host
    resolving to a private address is never probed. Only used when
    the user opts in with --http-check: enumeration stays passive
    by default.
    """
    for scheme in ("https", "http"):
        try:
            response = safe_fetch(
                session, "{}://{}/".format(scheme, host),
                timeout=timeout, allow_private=allow_private,
            )
        except (SSRFBlockedError, requests.RequestException):
            continue
        if response.status_code < 400:
            return SUBDOMAIN_STATE_HTTPS if scheme == "https" else SUBDOMAIN_STATE_HTTP
    return ""


def run_subdomain_finder(ctx: ToolContext) -> Optional[ToolResult]:
    """[11] Subdomains from crt.sh + wordlist, with source attribution and DNS validation.

    Every discovered subdomain keeps its real discovery source
    ("crt.sh", "wordlist" or "crt.sh + wordlist" — never duplicated),
    is validated against A / AAAA / CNAME records, and is reported
    with one state: Discovered, DNS Resolved, HTTP/HTTPS Reachable
    (only with --http-check), DNS Resolution Failed (answered: no
    address) or DNS Not Checked (timeout/error: inconclusive). A name that
    only resolves because of wildcard DNS is excluded and counted,
    not reported as live. DNS-resolved is never presented as proof
    of a live website.
    """
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    try:
        domain = validate_domain(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(domain):
        return None
    session = get_session(timeout=ctx.timeout)
    allow_private = bool(ctx.options.get("allow_private", False))
    http_check = bool(ctx.options.get("http_check", False))

    # --- Passive source: crt.sh certificate transparency logs ---
    ctx.console.print("[cyan][*] Querying crt.sh for {} ...[/cyan]".format(escape_markup(domain)))
    crtsh_names, crtsh_status, crtsh_detail = _query_crtsh(
        session, domain, ctx.timeout, allow_private
    )
    crtsh_set = set(crtsh_names)
    if crtsh_status == "ok":
        ctx.console.print("[cyan][*] crt.sh returned {} subdomains.[/cyan]".format(len(crtsh_names)))
    else:
        ctx.console.print(
            "[yellow][!] crt.sh {} - continuing with wordlist only.[/yellow]".format(escape_markup(crtsh_detail))
        )

    # --- Wildcard DNS detection (IPv4 and IPv6) ---
    wildcard_v4: set[str] = set()
    wildcard_v6: set[str] = set()
    wildcard_status = "SUCCESS"
    for _ in range(3):
        probe = "isf-wildcard-{}.{}".format(secrets.token_hex(4), domain)
        try:
            probe_records = _resolve_records(probe, timeout=ctx.timeout)
        except SSRFBlockedError:
            # Scope does not cover subdomains of the target (declare
            # '*.{}' to enumerate them); wildcard detection and the
            # per-name DNS validation below are scope-blocked, and
            # the summary says so instead of faking DNS failures.
            wildcard_status = "SCOPE_BLOCKED"
            break
        wildcard_v4.update(probe_records["a"])  # type: ignore[arg-type]
        wildcard_v6.update(probe_records["aaaa"])  # type: ignore[arg-type]
        if probe_records.get("not_checked"):
            wildcard_status = str(probe_records.get("status", "UNKNOWN"))
    wildcard_ips = wildcard_v4 | wildcard_v6
    if wildcard_ips:
        ctx.console.print(
            "[yellow][!] Wildcard DNS detected ({} resolves to {}). "
            "Hits resolving only to those addresses are excluded.[/yellow]".format(
                domain, ", ".join(sorted(wildcard_ips))
            )
        )

    # --- Wordlist: built-in, or a custom file via --wordlist ---
    words = list(SUBDOMAIN_WORDS)
    wordlist_path = ctx.options.get("wordlist")
    if wordlist_path:
        try:
            with open(wordlist_path, encoding="utf-8", errors="ignore") as handle:
                custom = [line.strip() for line in handle if line.strip() and not line.startswith("#")]
            if custom:
                if len(custom) > MAX_WORDLIST_WORDS:
                    ctx.console.print(
                        "[yellow][!] Wordlist capped at {} words (file has {}).[/yellow]".format(
                            MAX_WORDLIST_WORDS, len(custom)
                        )
                    )
                    custom = custom[:MAX_WORDLIST_WORDS]
                words = custom
                ctx.console.print("[cyan][*] Using custom wordlist: {} ({} words)[/cyan]".format(escape_markup(wordlist_path), len(words)))
        except OSError as exc:
            ctx.console.print("[red][!] Could not read wordlist: {}[/red]".format(escape_markup(exc)))
            return None
    # Custom wordlist entries are untrusted input: only real DNS
    # labels may become probe hosts (no spaces, dots or shell text).
    valid_words = [w for w in words
                   if re.match(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$", w)]
    if len(valid_words) != len(words):
        ctx.console.print(
            "[yellow][!] Skipped {} wordlist entr{} that are not valid "
            "DNS labels.[/yellow]".format(
                len(words) - len(valid_words),
                "y" if len(words) - len(valid_words) == 1 else "ies"))
        words = valid_words
    wordlist_hosts = {"{}.{}".format(word, domain) for word in words}
    ctx.console.print("[cyan][*] Checking {} subdomains of {} ...[/cyan]".format(len(words), escape_markup(domain)))

    # --- DNS validation: A / AAAA (+ CNAME for live hosts) ---
    # Internal entries keep the real source set; rows are rendered
    # from them at the end, so a host found by both sources appears
    # once with source "crt.sh + wordlist".
    found: dict[str, dict[str, object]] = {}
    wordlist_failed = 0
    wordlist_not_checked = 0
    wildcard_excluded = 0
    scope_blocked = 0

    def _validate(host: str) -> tuple[str, dict[str, object], list[str], list[str], bool, list[str], bool]:
        try:
            records = _resolve_records(host, timeout=ctx.timeout)
        except SSRFBlockedError:
            # Out of the declared scope: never resolved, counted
            # separately so it is never reported as a DNS failure.
            return host, {"a": [], "aaaa": [], "error": "scope blocked"}, [], [], False, [], True
        except Exception:
            # A single broken resolver answer must never kill the
            # run; it is inconclusive, not a resolution failure.
            records = {"a": [], "aaaa": [], "error": "not checked (UNKNOWN)",
                       "status": "UNKNOWN", "not_checked": True}
        live_a, live_aaaa, is_wildcard = _classify_records(records, wildcard_v4, wildcard_v6)
        cnames: list[str] = []
        if live_a or live_aaaa:
            try:
                cnames = _cname_lookup(host, timeout=ctx.timeout)
            except SSRFBlockedError:
                cnames = []
        return host, records, live_a, live_aaaa, is_wildcard, cnames, False

    candidates = sorted(crtsh_set | wordlist_hosts)
    with ThreadPoolExecutor(max_workers=ctx.threads) as pool:
        for host, records, live_a, live_aaaa, is_wildcard, cnames, blocked in pool.map(_validate, candidates):
            if blocked:
                scope_blocked += 1
                continue
            sources = set()
            if host in crtsh_set:
                sources.add("crt.sh")
            if host in wordlist_hosts:
                sources.add("wordlist")
            if is_wildcard:
                wildcard_excluded += 1
                continue
            if not live_a and not live_aaaa:
                not_checked = bool(records.get("not_checked"))
                if host in crtsh_set:
                    # Discovered by crt.sh but not resolved: keep it
                    # and say exactly why — confirmed failure, or
                    # not checked when the query was inconclusive.
                    found[host] = {
                        "subdomain": host, "sources": sources,
                        "state": (SUBDOMAIN_STATE_NOT_CHECKED
                                  if not_checked
                                  else SUBDOMAIN_STATE_FAILED),
                        "a": [], "aaaa": [], "cname": [],
                        "cname_checked": False,
                        "dns_status": str(records.get("status", "")),
                    }
                elif not_checked:
                    wordlist_not_checked += 1
                else:
                    wordlist_failed += 1
                continue
            cname_status = getattr(cnames, "status", None)
            found[host] = {
                "subdomain": host, "sources": sources,
                "state": SUBDOMAIN_STATE_RESOLVED,
                "a": live_a, "aaaa": live_aaaa, "cname": list(cnames),
                "cname_checked": cname_status in (
                    "SUCCESS", "NO_DATA", "NXDOMAIN", None),
                "cname_status": cname_status or "",
                "dns_status": str(records.get("status", "")),
            }

    # --- Optional active check: HTTP/HTTPS reachability (opt-in only) ---
    if http_check:
        resolved = [host for host, entry in found.items()
                    if entry["state"] == SUBDOMAIN_STATE_RESOLVED]
        if resolved:
            ctx.console.print("[cyan][*] Probing HTTP/HTTPS reachability for {} host(s) ...[/cyan]".format(len(resolved)))
            with ThreadPoolExecutor(max_workers=ctx.threads) as pool:
                for host, state in pool.map(
                    lambda h: (h, _probe_http(session, h, ctx.timeout, allow_private)),
                    resolved,
                ):
                    if state:
                        found[host]["state"] = state

    rows: list[dict[str, str]] = []
    counts = {
        SUBDOMAIN_STATE_DISCOVERED: 0,
        SUBDOMAIN_STATE_RESOLVED: 0,
        SUBDOMAIN_STATE_HTTP: 0,
        SUBDOMAIN_STATE_HTTPS: 0,
        SUBDOMAIN_STATE_FAILED: 0,
        SUBDOMAIN_STATE_NOT_CHECKED: 0,
    }
    for host in sorted(found):
        entry = found[host]
        state = str(entry["state"])
        counts[state] += 1
        a_list = entry["a"]  # type: ignore[assignment]
        aaaa_list = entry["aaaa"]  # type: ignore[assignment]
        cname_list = entry["cname"]  # type: ignore[assignment]
        ip = a_list[0] if a_list else (aaaa_list[0] if aaaa_list else "")
        if entry["cname_checked"]:
            cname_text = ", ".join(cname_list) if cname_list else "-"
        elif entry.get("cname_status"):
            cname_text = "not checked ({})".format(entry["cname_status"])
        else:
            cname_text = "not checked"
        rows.append({
            "subdomain": host,
            "source": _format_sources(entry["sources"]),  # type: ignore[arg-type]
            "state": state,
            "ip": ip,
            "a": ", ".join(a_list) if a_list else "-",
            "aaaa": ", ".join(aaaa_list) if aaaa_list else "-",
            "cname": cname_text,
            "dns_status": str(entry.get("dns_status", "")),
        })
    for row in rows:
        if row["state"] in (SUBDOMAIN_STATE_FAILED,
                            SUBDOMAIN_STATE_NOT_CHECKED):
            ctx.console.print("[dim][-] {}  ({} - {})[/dim]".format(
                escape_markup(row["subdomain"]),
                escape_markup(row["source"]),
                "DNS resolution failed"
                if row["state"] == SUBDOMAIN_STATE_FAILED
                else "not checked ({})".format(row["dns_status"])))
        else:
            ctx.console.print("[green][+] FOUND[/green] {}  ->  {}  ({}, {})".format(
                escape_markup(row["subdomain"]), escape_markup(row["ip"]),
                escape_markup(row["source"]), escape_markup(row["state"])))
    discovered = len(rows)
    resolved_count = counts[SUBDOMAIN_STATE_RESOLVED] + counts[SUBDOMAIN_STATE_HTTP] + counts[SUBDOMAIN_STATE_HTTPS]
    reachable_count = counts[SUBDOMAIN_STATE_HTTP] + counts[SUBDOMAIN_STATE_HTTPS]
    crtsh_only = sum(1 for e in found.values() if e["sources"] == {"crt.sh"})
    wordlist_only = sum(1 for e in found.values() if e["sources"] == {"wordlist"})
    both = sum(1 for e in found.values() if len(e["sources"]) == 2)  # type: ignore[arg-type]
    summary = (
        "Subdomain enumeration for {}: {} discovered ({} from crt.sh, {} from wordlist, {} from both); "
        "{} DNS-resolved, {} HTTP(S)-reachable, {} DNS resolution failed, {} not checked, {} excluded as wildcard DNS. "
        "crt.sh: {}. Wordlist: {} checked, {} did not resolve, {} not checked. "
        "States: DNS-resolved names validated; HTTP(S)-reachable names answered.".format(
            domain, discovered, crtsh_only, wordlist_only, both,
            resolved_count, reachable_count, counts[SUBDOMAIN_STATE_FAILED],
            counts[SUBDOMAIN_STATE_NOT_CHECKED] + wordlist_not_checked,
            wildcard_excluded, crtsh_detail, len(words), wordlist_failed,
            wordlist_not_checked,
        )
    )
    if scope_blocked:
        summary += (
            " {} name(s) were outside the declared scope and were "
            "not resolved (declare '*.{}' in the scope to enumerate "
            "subdomains).".format(scope_blocked, domain)
        )
    return ToolResult("subdomain-finder", "Subdomain Finder", domain, rows, summary,
                      {"wildcard": sorted(wildcard_ips),
                       "wildcard_status": wildcard_status,
                       "http_check": http_check,
                       "sources": {
                           "crt.sh": {"status": crtsh_status, "detail": crtsh_detail,
                                      "names": len(crtsh_names)},
                           "wordlist": {"checked": len(words),
                                        "resolved": resolved_count,
                                        "failed": wordlist_failed},
                       },
                       "scope_blocked": scope_blocked,
                       "counts": {"discovered": discovered,
                                  "dns_resolved": resolved_count,
                                  "http_reachable": counts[SUBDOMAIN_STATE_HTTP],
                                  "https_reachable": counts[SUBDOMAIN_STATE_HTTPS],
                                  "dns_failed": counts[SUBDOMAIN_STATE_FAILED],
                                  "dns_not_checked": counts[SUBDOMAIN_STATE_NOT_CHECKED] + wordlist_not_checked,
                                  "wildcard_excluded": wildcard_excluded}})


# --- SSL Certificate validation -------------------------------------------
#
# ``ssl.match_hostname`` was removed in Python 3.12, so hostname
# verification is done here with the same RFC 6125 section 6.4.3
# semantics the old helper implemented: an exact match, or a wildcard
# that is the whole left-most label and matches exactly one label
# (``*.example.com`` matches ``www.example.com`` but never
# ``example.com`` and never ``a.b.example.com``). A partial-label
# wildcard (``*foo.example.com``) matches any characters in that one
# label only, as the old helper did. The chain itself is verified by
# the real TLS handshake against the system trust store (see
# ``_fetch_certificate``); the helpers below only inspect the
# presented certificate.


def _dnsname_match(pattern: str, hostname: str) -> bool:
    """Match one SAN pattern against a hostname (RFC 6125, section 6.4.3)."""
    if not pattern or not hostname:
        return False
    parts = pattern.split(".")
    leftmost = parts[0]
    remainder = parts[1:]
    if leftmost.count("*") > 1:
        return False  # refuse to match more than one wildcard
    if "*" not in leftmost:
        return pattern.lower() == hostname.lower()
    if leftmost == "*":
        # A lone "*" matches one non-empty label; the rest must match.
        pats = ["[^.]+"]
    elif leftmost.startswith("xn--") or hostname.startswith("xn--"):
        # Never wildcard-match an internationalised (IDNA) label.
        pats = [re.escape(leftmost)]
    else:
        pats = [re.escape(leftmost).replace(r"\*", "[^.]*")]
    for frag in remainder:
        pats.append(re.escape(frag))
    pat = re.compile(r"\A" + r"\.".join(pats) + r"\Z", re.IGNORECASE)
    return pat.match(hostname) is not None


def _san_dns_names(cert: dict) -> list[str]:
    """DNS names from the certificate's subjectAltName extension."""
    return [v for kind, v in cert.get("subjectAltName", []) if kind == "DNS"]


def _san_ip_names(cert: dict) -> list[str]:
    """IP addresses from the certificate's subjectAltName extension."""
    return [v for kind, v in cert.get("subjectAltName", []) if kind == "IP Address"]


def _subject_cn(cert: dict) -> str:
    """CommonName from the certificate subject, or "" when absent."""
    return dict(item[0] for item in cert.get("subject", []) if item).get("commonName", "")


def _match_hostname(cert: dict, host: str) -> tuple[bool, str, Optional[str]]:
    """Verify ``host`` against a certificate, ``ssl.match_hostname`` style.

    Returns ``(matched, kind, matched_name)`` where ``kind`` is
    ``"exact"``, ``"wildcard"``, ``"exact (CN)"`` (matched only via the
    legacy subject commonName because the certificate has no DNS SAN)
    or ``"none"``. An IP-literal host is matched exactly against IP SANs.
    """
    host = (host or "").strip().rstrip(".")
    if not host:
        return False, "none", None
    try:
        import ipaddress

        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if is_ip:
        host_ip = ipaddress.ip_address(host)
        for name in _san_ip_names(cert):
            try:
                # Compare addresses, not text: OpenSSL renders an
                # IPv6 SAN expanded (0:0:...:1) while the target
                # may be compressed (::1).
                if ipaddress.ip_address(name) == host_ip:
                    return True, "exact", name
            except ValueError:
                continue
        return False, "none", None
    for name in _san_dns_names(cert):
        if _dnsname_match(name, host):
            kind = "wildcard" if "*" in name else "exact"
            return True, kind, name
    if not _san_dns_names(cert):
        # No DNS SAN at all: fall back to the subject CN, as the old
        # ssl.match_hostname did. A CN match is labelled as such so it
        # is never confused with a proper SAN match.
        cn = _subject_cn(cert)
        if cn and _dnsname_match(cn, host):
            kind = "wildcard" if "*" in cn else "exact (CN)"
            return True, kind, cn
    return False, "none", None


def _apex_domain(host: str) -> str:
    """Best-effort apex domain for ``host`` (strip the left-most label).

    For a two-label host the apex is the host itself. A multi-level
    public suffix such as ``co.uk`` is handled by label count only:
    the apex of ``www.example.co.uk`` is computed as ``example.co.uk``
    and the apex of ``a.b.example.co.uk`` as ``b.example.co.uk``. The
    computed apex is shown in the output, never silently assumed.
    """
    labels = (host or "").strip().rstrip(".").split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    return ".".join(labels[1:])


def _covers_apex(cert: dict, host: str) -> tuple[str, bool, str, Optional[str]]:
    """Check whether the certificate covers the apex domain of ``host``.

    Returns ``(apex, covered, kind, matched_name)``. A wildcard SAN
    such as ``*.google.com`` never covers the apex ``google.com``.
    """
    apex = _apex_domain(host)
    matched, kind, name = _match_hostname(cert, apex)
    return apex, matched, kind, name


def _parse_cert_dates(cert: dict) -> tuple[Optional[datetime], Optional[datetime]]:
    """Parse notBefore/notAfter into aware datetimes, or (None, None)."""
    try:
        not_before = parsedate_to_datetime(cert["notBefore"])
        not_after = parsedate_to_datetime(cert["notAfter"])
    except (KeyError, ValueError, TypeError):
        return None, None
    if not_before.tzinfo is None:
        not_before = not_before.replace(tzinfo=timezone.utc)
    if not_after.tzinfo is None:
        not_after = not_after.replace(tzinfo=timezone.utc)
    return not_before, not_after


def _cert_date_status(
    not_before: Optional[datetime],
    not_after: Optional[datetime],
    now: Optional[datetime] = None,
) -> tuple[str, int]:
    """Classify a certificate's validity period.

    Returns ``(status, days_left)`` with status one of ``"valid"``,
    ``"expired"``, ``"not_yet_valid"`` or ``"unknown"`` (dates missing
    or unparsable). ``days_left`` is the whole days until notAfter
    (negative when expired); -1 when unknown.
    """
    if not_before is None or not_after is None:
        return "unknown", -1
    now = now or datetime.now(timezone.utc)
    if now < not_before:
        return "not_yet_valid", (not_after - now).days
    if now > not_after:
        return "expired", (not_after - now).days
    return "valid", (not_after - now).days


def _decode_peer_cert(secure) -> dict:
    """Decode the peer certificate from an unverified TLS connection.

    With TLS verification off, ``getpeercert()`` returns an empty
    dict (CPython only populates the dict form for verified peers),
    but ``getpeercert(binary_form=True)`` still returns the DER
    bytes. Those bytes are decoded with CPython's
    ``ssl._ssl._test_decode_cert`` — the same decoder ``getpeercert()``
    uses — via a temporary PEM file that is always removed again. If
    that private API is missing or the bytes do not decode, an empty
    dict is returned and the caller reports the certificate as
    undecodable instead of crashing.
    """
    try:
        cert = secure.getpeercert()
    except (ssl.SSLError, ValueError, TypeError):
        cert = {}
    if cert:
        return cert
    try:
        der = secure.getpeercert(binary_form=True)
    except (ssl.SSLError, ValueError, TypeError):
        return {}
    if not der:
        return {}
    decoder = getattr(ssl._ssl, "_test_decode_cert", None)
    if decoder is None:
        return {}
    pem = (
        "-----BEGIN CERTIFICATE-----\n"
        + base64.encodebytes(der).decode("ascii")
        + "-----END CERTIFICATE-----\n"
    )
    fd, path = tempfile.mkstemp(prefix="isf-cert-", suffix=".pem")
    try:
        with os.fdopen(fd, "w", encoding="ascii") as handle:
            handle.write(pem)
        decoded = decoder(path)
        return dict(decoded) if isinstance(decoded, dict) else {}
    except (OSError, ValueError, TypeError, ssl.SSLError):
        return {}
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


# --- Professional TLS & SSL Security Analyzer (tool 19, ssl-info) --------
#
# One shared TLS engine for tool 19 (ssl-info) and tool 58
# (ssl-discovery, which imports from here): target normalisation,
# per-protocol handshake probing, cipher analysis, certificate and
# chain analysis, and verdicts. No second copy lives anywhere else.
#
# Honesty rules enforced by this engine:
# * A protocol is SUPPORTED only when a handshake pinned to that
#   exact protocol actually negotiated it. A local OpenSSL build
#   that cannot offer a protocol yields NOT TESTABLE - never a
#   server rejection and never "disabled".
# * The trust verdict comes only from the primary handshake with
#   certificate verification ON against the system trust store.
#   Protocol/weak-cipher/SNI probes and the certificate-inspection
#   retry after a verification failure use unverified handshakes
#   solely to observe negotiation and read the presented
#   certificate; they are labelled as inspection and never upgrade
#   the trust verdict.
# * Certificate validity and protocol security are judged
#   independently: a valid certificate does not make a legacy
#   protocol configuration secure, and TLS 1.3 support does not
#   prove legacy protocols are disabled.
# * Anything the local TLS API cannot observe is NOT TESTED, and a
#   missing optional feature (ALPN, OCSP stapling, resumption, CT)
#   is an observation, never a vulnerability finding.


class _LocalTLSUnavailable(Exception):
    """The local OpenSSL/Python TLS stack cannot offer a probe."""


#: (label, ssl.TLSVersion attribute, ssl.HAS_* attribute, legacy)
_TLS_PROTOCOL_SPECS = (
    ("SSLv2", None, "HAS_SSLv2", True),
    ("SSLv3", "SSLv3", "HAS_SSLv3", True),
    ("TLS 1.0", "TLSv1", "HAS_TLSv1", True),
    ("TLS 1.1", "TLSv1_1", "HAS_TLSv1_1", True),
    ("TLS 1.2", "TLSv1_2", "HAS_TLSv1_2", False),
    ("TLS 1.3", "TLSv1_3", "HAS_TLSv1_3", False),
)

#: Negotiated version strings reported by SSLSocket.version().
_TLS_NEGOTIATED_NAMES = {
    "SSLv2": "SSLv2",
    "SSLv3": "SSLv3",
    "TLS 1.0": "TLSv1",
    "TLS 1.1": "TLSv1.1",
    "TLS 1.2": "TLSv1.2",
    "TLS 1.3": "TLSv1.3",
}

_LEGACY_PROTOCOLS = ("SSLv2", "SSLv3", "TLS 1.0", "TLS 1.1")


def parse_tls_target(raw, option_port=None):
    """Normalise a TLS target to ``(host, port)``.

    Accepts a URL (``https://example.com:8443/path``), a bare
    domain, ``host:port``, an IPv4 literal, a bracketed or bare
    IPv6 literal (``[::1]:8443``, ``::1``). The port defaults to
    443; an explicit ``--port`` option overrides any port in the
    target text. Userinfo in a URL is discarded, never echoed.
    Raises ValueError for anything that is not a valid host/port.
    """
    text = (raw or "").strip()
    if not text:
        raise ValueError("No target entered. Enter a domain like "
                         "'example.com' or 'example.com:8443'.")
    port = None
    host = ""
    if "://" in text:
        parsed = urlparse(text)
        if parsed.scheme.lower() not in ("https", "http", "tls", "ssl"):
            raise ValueError(
                "Unsupported scheme '{}'. Use a domain, host:port or "
                "an https:// URL.".format(parsed.scheme))
        host = parsed.hostname or ""
        try:
            port = parsed.port
        except ValueError:
            raise ValueError("Invalid port in target '{}'.".format(text))
    else:
        candidate = text.split("/")[0].split("?")[0].split("#")[0]
        if "@" in candidate:
            candidate = candidate.rsplit("@", 1)[1]
        if candidate.startswith("["):
            closing = candidate.find("]")
            if closing < 0:
                raise ValueError("Invalid bracketed host '{}'.".format(text))
            host = candidate[1:closing]
            rest = candidate[closing + 1:]
            if rest:
                if not rest.startswith(":") or not rest[1:].isdigit():
                    raise ValueError(
                        "Invalid port in target '{}'.".format(text))
                port = int(rest[1:])
        elif candidate.count(":") == 1:
            host_part, _, port_part = candidate.partition(":")
            if not port_part.isdigit():
                raise ValueError(
                    "Invalid port in target '{}'.".format(text))
            host, port = host_part, int(port_part)
        else:
            # Bare domain / IPv4 / bare IPv6 literal (many colons).
            host = candidate
    if option_port is not None and str(option_port) != "":
        try:
            port = int(option_port)
        except (TypeError, ValueError):
            raise ValueError("--port must be a number between 1 and 65535.")
    if port is None:
        port = 443
    if not 1 <= port <= 65535:
        raise ValueError("Port {} is out of range (1-65535).".format(port))
    host = host.strip().rstrip(".")
    try:
        host = validate_domain(host)
    except ValueError:
        host = validate_host(host)
    return host, port


def openssl_capabilities() -> dict:
    """What the local TLS stack can offer, protocol by protocol."""
    protocols = {}
    for label, _version_attr, has_attr, _legacy in _TLS_PROTOCOL_SPECS:
        protocols[label] = bool(getattr(ssl, has_attr, False))
    return {
        "openssl_version": getattr(ssl, "OPENSSL_VERSION", "unknown"),
        "python_ssl_has_alpn": bool(getattr(ssl, "HAS_ALPN", False)),
        "protocols_offerable": protocols,
    }


def _tls_version_value(label):
    """ssl.TLSVersion member for a protocol label, or None."""
    for spec_label, version_attr, _has, _legacy in _TLS_PROTOCOL_SPECS:
        if spec_label == label:
            if version_attr is None:
                return None
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", DeprecationWarning)
                return getattr(ssl.TLSVersion, version_attr, None)
    return None


def _make_probe_context(label):
    """Unverified context pinned to exactly one protocol.

    Raises _LocalTLSUnavailable when the local stack cannot offer
    the protocol (missing HAS_* flag, no TLSVersion member, or the
    context/cipher configuration is refused locally). That is a
    statement about this machine, never about the server.
    """
    spec = None
    for entry in _TLS_PROTOCOL_SPECS:
        if entry[0] == label:
            spec = entry
            break
    if spec is None:
        raise _LocalTLSUnavailable("unknown protocol {}".format(label))
    _label, _version_attr, has_attr, legacy = spec
    if not getattr(ssl, has_attr, False):
        raise _LocalTLSUnavailable(
            "local OpenSSL ({}) does not offer {}".format(
                getattr(ssl, "OPENSSL_VERSION", "unknown"), label))
    version = _tls_version_value(label)
    if version is None:
        raise _LocalTLSUnavailable(
            "local Python TLS API has no {} version selector".format(label))
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = version
            context.maximum_version = version
        if legacy:
            # Legacy protocols and their cipher suites sit below the
            # default security level; offering them for this probe
            # only is what makes the test a real handshake test.
            context.set_ciphers("DEFAULT@SECLEVEL=0")
    except _LocalTLSUnavailable:
        raise
    except Exception as exc:
        raise _LocalTLSUnavailable(
            "local TLS stack cannot configure a {} probe ({}: {})".format(
                label, type(exc).__name__, exc))
    return context


# --- Cipher suite analysis -------------------------------------------------
#
# Parsed from the negotiated suite name (and the secret-bits count
# the handshake reports). Properties that the name does not carry
# are reported as unknown, never invented. The certificate
# signature algorithm, the handshake signature algorithm and the
# cipher-suite hash are three different things and are reported in
# three different fields.

_TLS13_CIPHERS = {
    "TLS_AES_128_GCM_SHA256": ("AES-128", "GCM", 128, "SHA256"),
    "TLS_AES_256_GCM_SHA384": ("AES-256", "GCM", 256, "SHA384"),
    "TLS_CHACHA20_POLY1305_SHA256": ("ChaCha20", "Poly1305", 256, "SHA256"),
    "TLS_AES_128_CCM_SHA256": ("AES-128", "CCM", 128, "SHA256"),
    "TLS_AES_128_CCM_8_SHA256": ("AES-128", "CCM-8", 128, "SHA256"),
}


def analyze_cipher(name, protocol=None, bits=None) -> dict:
    """Classify one negotiated cipher suite from its name.

    Returns key exchange, authentication, encryption, mode, hash
    (with its role: MAC, PRF or HKDF), key size when the name or
    the handshake states it, forward secrecy, weak flags and an
    assessment of STRONG / ACCEPTABLE / WEAK / INCONCLUSIVE.
    """
    raw = str(name or "").strip()
    upper = raw.upper()
    result = {
        "name": raw or None,
        "protocol": protocol,
        "key_exchange": "unknown",
        "authentication": "unknown",
        "encryption": "unknown",
        "mode": "unknown",
        "cipher_hash": None,
        "hash_role": None,
        "key_size_bits": int(bits) if isinstance(bits, int) and bits else None,
        "forward_secrecy": None,
        "weak_flags": [],
        "notes": [],
        "assessment": "INCONCLUSIVE",
    }
    if not raw:
        result["notes"].append("no cipher suite was negotiated")
        return result
    weak = result["weak_flags"]
    notes = result["notes"]

    if upper in _TLS13_CIPHERS:
        encryption, mode, key_bits, hash_name = _TLS13_CIPHERS[upper]
        result.update({
            "key_exchange": "ephemeral Diffie-Hellman (TLS 1.3)",
            "authentication": "certificate (see certificate signature)",
            "encryption": encryption,
            "mode": mode,
            "cipher_hash": hash_name,
            "hash_role": "HKDF",
            "forward_secrecy": True,
            "assessment": "STRONG",
        })
        if result["key_size_bits"] is None:
            result["key_size_bits"] = key_bits
        notes.append("TLS 1.3 suite: AEAD encryption with ephemeral "
                     "key exchange; the hash is the HKDF hash, not a MAC")
        return result

    tokens = upper.split("-")
    joined = "-".join(tokens)
    # Key exchange / authentication prefix.
    kx_map = (
        ("ECDHE", "ECDHE", True),
        ("DHE", "DHE", True),
        ("AECDH", "anonymous ECDH", True),
        ("ADH", "anonymous DH", True),
        ("ECDH", "static ECDH", False),
        ("DH", "static DH", False),
        ("RSA", "RSA", False),
        ("PSK", "PSK", False),
        ("SRP", "SRP", True),
    )
    rest = tokens
    for prefix, label, forward in kx_map:
        if tokens and tokens[0] == prefix:
            result["key_exchange"] = label
            result["forward_secrecy"] = forward
            rest = tokens[1:]
            if prefix in ("AECDH", "ADH"):
                weak.append("anonymous_key_exchange")
                result["authentication"] = "none (anonymous)"
            elif prefix == "RSA":
                weak.append("rsa_key_exchange_no_forward_secrecy")
                result["authentication"] = "RSA certificate"
            elif prefix in ("ECDH", "DH"):
                weak.append("static_key_exchange_no_forward_secrecy")
            break
    else:
        # Suites like AES128-SHA carry implicit RSA key exchange.
        if tokens and re.match(r"^(AES|CAMELLIA|ARIA|SEED|DES|RC4|NULL|IDEA)",
                               tokens[0]):
            result["key_exchange"] = "RSA (implicit)"
            result["forward_secrecy"] = False
            result["authentication"] = "RSA certificate"
            weak.append("rsa_key_exchange_no_forward_secrecy")
    if rest and rest[0] in ("RSA", "ECDSA", "DSS", "PSK"):
        if result["authentication"] == "unknown":
            result["authentication"] = rest[0] + " certificate"
        rest = rest[1:]
    body = "-".join(rest) if rest else joined

    # Encryption + mode.
    enc_patterns = (
        (r"AES-?128|AES128", "AES-128", 128),
        (r"AES-?256|AES256", "AES-256", 256),
        (r"CHACHA20", "ChaCha20", 256),
        (r"CAMELLIA128", "Camellia-128", 128),
        (r"CAMELLIA256", "Camellia-256", 256),
        (r"ARIA128", "ARIA-128", 128),
        (r"ARIA256", "ARIA-256", 256),
        (r"SEED", "SEED", 128),
        (r"DES-CBC3|3DES", "3DES", 168),
        (r"DES", "DES", 56),
        (r"RC4", "RC4", 128),
        (r"IDEA", "IDEA", 128),
        (r"NULL", "NULL (no encryption)", 0),
    )
    for pattern, label, key_bits in enc_patterns:
        if re.search(pattern, body):
            result["encryption"] = label
            if result["key_size_bits"] is None:
                result["key_size_bits"] = key_bits
            break
    if "POLY1305" in body:
        result["mode"] = "Poly1305 (AEAD)"
    elif "GCM" in body:
        result["mode"] = "GCM (AEAD)"
    elif "CCM" in body:
        result["mode"] = "CCM (AEAD)"
    elif result["encryption"] in ("RC4", "NULL (no encryption)"):
        result["mode"] = "stream"
    elif result["encryption"] != "unknown":
        result["mode"] = "CBC"
        notes.append("CBC mode suite (pre-AEAD construction)")

    # Hash: the trailing token. In CBC/stream suites it is the MAC;
    # in AEAD suites (TLS <= 1.2) it is the PRF hash.
    hash_name = None
    for token in ("SHA384", "SHA256", "SHA224", "SHA", "MD5"):
        if body.endswith(token) or ("-" + token) in body:
            hash_name = "SHA1" if token == "SHA" else token
            break
    if hash_name:
        result["cipher_hash"] = hash_name
        result["hash_role"] = ("PRF" if "AEAD" in result["mode"]
                               else "MAC")
    if "EXPORT" in joined:
        weak.append("export_grade")
    if result["encryption"] == "RC4":
        weak.append("rc4")
    if result["encryption"] == "DES":
        weak.append("des")
    if result["encryption"] == "3DES":
        weak.append("3des")
    if result["encryption"] == "NULL (no encryption)":
        weak.append("null_encryption")
    if hash_name == "MD5":
        weak.append("md5_mac")
    if hash_name == "SHA1":
        weak.append("sha1_mac")
    if (result["key_size_bits"] is not None
            and 0 < result["key_size_bits"] < 128):
        weak.append("key_size_below_128_bits")

    if result["encryption"] == "unknown" and not weak:
        result["assessment"] = "INCONCLUSIVE"
        notes.append("suite name not recognised; properties not assumed")
    elif weak:
        result["assessment"] = "WEAK"
    elif "AEAD" in result["mode"] and result["forward_secrecy"]:
        result["assessment"] = "STRONG"
    else:
        result["assessment"] = "ACCEPTABLE"
    return result


# --- Certificate DER parsing (stdlib only) ---------------------------------
#
# getpeercert() does not expose the signature algorithm, public-key
# algorithm/size, basic constraints or CT extension. A small,
# defensive ASN.1 DER reader extracts exactly those fields from the
# presented leaf (and from chain certificates when the TLS API
# enumerates them). Any parse failure returns {} and the caller
# reports those fields as not available instead of guessing.

_OID_SIGNATURE_ALGORITHMS = {
    "1.2.840.113549.1.1.2": ("md5WithRSAEncryption", "MD5"),
    "1.2.840.113549.1.1.3": ("md5WithRSAEncryption", "MD5"),
    "1.2.840.113549.1.1.4": ("md5WithRSAEncryption", "MD5"),
    "1.2.840.113549.1.1.5": ("sha1WithRSAEncryption", "SHA1"),
    "1.2.840.113549.1.1.11": ("sha256WithRSAEncryption", "SHA256"),
    "1.2.840.113549.1.1.12": ("sha384WithRSAEncryption", "SHA384"),
    "1.2.840.113549.1.1.13": ("sha512WithRSAEncryption", "SHA512"),
    "1.2.840.113549.1.1.14": ("sha224WithRSAEncryption", "SHA224"),
    "1.2.840.113549.1.1.10": ("RSASSA-PSS", None),
    "1.2.840.10045.4.1": ("ecdsa-with-SHA1", "SHA1"),
    "1.2.840.10045.4.3.1": ("ecdsa-with-SHA224", "SHA224"),
    "1.2.840.10045.4.3.2": ("ecdsa-with-SHA256", "SHA256"),
    "1.2.840.10045.4.3.3": ("ecdsa-with-SHA384", "SHA384"),
    "1.2.840.10045.4.3.4": ("ecdsa-with-SHA512", "SHA512"),
    "1.3.101.112": ("Ed25519", None),
    "1.3.101.113": ("Ed448", None),
    "2.16.840.1.101.3.4.3.1": ("dsa-with-SHA224", "SHA224"),
    "2.16.840.1.101.3.4.3.2": ("dsa-with-SHA256", "SHA256"),
    "1.2.840.10040.4.3": ("dsa-with-SHA1", "SHA1"),
}

_OID_PUBLIC_KEY_ALGORITHMS = {
    "1.2.840.113549.1.1.1": "RSA",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.2.1": "EC",
    "1.3.101.112": "Ed25519",
    "1.3.101.113": "Ed448",
    "1.2.840.10040.4.1": "DSA",
    "1.2.840.113549.1.3.1": "DH",
}

_OID_EC_CURVES = {
    "1.2.840.10045.3.1.7": ("prime256v1 (P-256)", 256),
    "1.3.132.0.34": ("secp384r1 (P-384)", 384),
    "1.3.132.0.35": ("secp521r1 (P-521)", 521),
    "1.3.132.0.10": ("secp256k1", 256),
    "1.3.132.0.33": ("secp224r1 (P-224)", 224),
    "1.2.840.10045.3.1.1": ("prime192v1 (P-192)", 192),
}

_OID_NAME_ATTRIBUTES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "1.2.840.113549.1.9.1": "emailAddress",
}


def _der_read(data, offset, end):
    """Read one DER TLV. Returns (tag, content_start, content_end)."""
    if offset >= end or offset + 2 > len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    pos = offset + 1
    if tag & 0x1F == 0x1F:  # multi-byte tag number
        while pos < end and data[pos] & 0x80:
            pos += 1
        pos += 1
    if pos >= end:
        raise ValueError("truncated DER length")
    first = data[pos]
    pos += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or pos + count > end:
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[pos:pos + count], "big")
        pos += count
    else:
        length = first
    content_end = pos + length
    if content_end > end or content_end > len(data):
        raise ValueError("DER length overruns buffer")
    return tag, pos, content_end


def _der_children(data, start, end):
    """List of (tag, content_start, content_end) inside a container."""
    children = []
    pos = start
    while pos < end:
        tag, content_start, content_end = _der_read(data, pos, end)
        children.append((tag, content_start, content_end))
        pos = content_end
    return children


def _der_oid(data, start, end):
    if start >= end:
        return ""
    first = data[start]
    parts = [first // 40, first % 40]
    value = 0
    for byte in data[start + 1:end]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(part) for part in parts)


def _der_string(data, tag, start, end):
    raw = data[start:end]
    try:
        if tag == 0x1E:  # BMPString
            return raw.decode("utf-16-be", "replace")
        if tag == 0x14:  # TeletexString: treat as latin-1
            return raw.decode("latin-1", "replace")
        return raw.decode("utf-8", "replace")
    except Exception:
        return ""


def _der_name(data, start, end):
    """RDNSequence -> (display string, {attribute: value})."""
    attrs = {}
    display = []
    for _tag, rdn_start, rdn_end in _der_children(data, start, end):
        for _atag, atv_start, atv_end in _der_children(
                data, rdn_start, rdn_end):
            pair = _der_children(data, atv_start, atv_end)
            if len(pair) != 2:
                continue
            oid = _der_oid(data, pair[0][1], pair[0][2])
            value = _der_string(data, pair[1][0], pair[1][1], pair[1][2])
            label = _OID_NAME_ATTRIBUTES.get(oid, oid)
            attrs.setdefault(label, value)
            display.append("{}={}".format(label, value))
    return ", ".join(display), attrs


def _der_time(data, tag, start, end):
    text = data[start:end].decode("ascii", "replace").strip()
    try:
        if tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            year = int(text[0:2])
            year += 2000 if year < 50 else 1900
            moment = datetime(year, int(text[2:4]), int(text[4:6]),
                              int(text[6:8]), int(text[8:10]),
                              int(text[10:12]), tzinfo=timezone.utc)
        else:  # GeneralizedTime YYYYMMDDHHMMSSZ
            moment = datetime(int(text[0:4]), int(text[4:6]),
                              int(text[6:8]), int(text[8:10]),
                              int(text[10:12]), int(text[12:14]),
                              tzinfo=timezone.utc)
    except (ValueError, IndexError):
        return None
    return moment


def parse_certificate_der(der) -> dict:
    """Extract certificate fields from DER bytes; {} on any failure."""
    if not isinstance(der, (bytes, bytearray)) or not der:
        return {}
    data = bytes(der)
    try:
        tag, cert_start, cert_end = _der_read(data, 0, len(data))
        if tag != 0x30:
            return {}
        parts = _der_children(data, cert_start, cert_end)
        if len(parts) < 3:
            return {}
        tbs_tag, tbs_start, tbs_end = parts[0]
        if tbs_tag != 0x30:
            return {}
        # Outer signature algorithm.
        sig_children = _der_children(data, parts[1][1], parts[1][2])
        sig_oid = (_der_oid(data, sig_children[0][1], sig_children[0][2])
                   if sig_children else "")
        sig_name, sig_hash = _OID_SIGNATURE_ALGORITHMS.get(
            sig_oid, (sig_oid or None, None))

        fields = _der_children(data, tbs_start, tbs_end)
        index = 0
        if fields and fields[0][0] == 0xA0:  # [0] version
            index = 1
        serial_raw = data[fields[index][1]:fields[index][2]]
        serial = serial_raw.hex().upper().lstrip("0") or "0"
        if len(serial) % 2:
            serial = "0" + serial
        # fields: serial, signature, issuer, validity, subject, spki, ...
        issuer_start, issuer_end = fields[index + 2][1], fields[index + 2][2]
        subject_start, subject_end = (fields[index + 4][1],
                                      fields[index + 4][2])
        issuer_text, issuer_attrs = _der_name(data, issuer_start, issuer_end)
        subject_text, subject_attrs = _der_name(
            data, subject_start, subject_end)
        validity = _der_children(
            data, fields[index + 3][1], fields[index + 3][2])
        not_before = (_der_time(data, validity[0][0], validity[0][1],
                                validity[0][2]) if len(validity) > 0 else None)
        not_after = (_der_time(data, validity[1][0], validity[1][1],
                               validity[1][2]) if len(validity) > 1 else None)

        # SubjectPublicKeyInfo.
        spki = _der_children(data, fields[index + 5][1], fields[index + 5][2])
        spki_alg = _der_children(data, spki[0][1], spki[0][2])
        key_oid = _der_oid(data, spki_alg[0][1], spki_alg[0][2])
        key_alg = _OID_PUBLIC_KEY_ALGORITHMS.get(key_oid, key_oid)
        key_size = None
        key_curve = None
        if key_alg in ("RSA", "RSA-PSS") and len(spki) > 1:
            bit_start = spki[1][1]
            if data[bit_start] == 0:  # unused-bits byte
                rsa_tag, rsa_start, rsa_end = _der_read(
                    data, bit_start + 1, spki[1][2])
                if rsa_tag == 0x30:
                    rsa_parts = _der_children(data, rsa_start, rsa_end)
                    if rsa_parts:
                        modulus = data[rsa_parts[0][1]:rsa_parts[0][2]]
                        modulus = modulus.lstrip(b"\x00")
                        if modulus:
                            key_size = (len(modulus) - 1) * 8 + \
                                modulus[0].bit_length()
        elif key_alg == "EC" and len(spki_alg) > 1:
            curve_oid = _der_oid(data, spki_alg[1][1], spki_alg[1][2])
            key_curve, key_size = _OID_EC_CURVES.get(
                curve_oid, (curve_oid, None))
        elif key_alg == "Ed25519":
            key_size = 256
        elif key_alg == "Ed448":
            key_size = 448

        # Extensions: SAN, basic constraints, CT SCT list.
        sans_dns, sans_ip = [], []
        is_ca = None
        ct_sct_present = False
        for field_tag, field_start, field_end in fields[index + 6:]:
            if field_tag != 0xA3:  # [3] extensions
                continue
            wrapper = _der_children(data, field_start, field_end)
            if not wrapper:
                continue
            for _etag, ext_start, ext_end in _der_children(
                    data, wrapper[0][1], wrapper[0][2]):
                ext = _der_children(data, ext_start, ext_end)
                if len(ext) < 2:
                    continue
                ext_oid = _der_oid(data, ext[0][1], ext[0][2])
                value = ext[-1]  # OCTET STRING (critical flag may precede)
                if ext_oid == "1.3.6.1.4.1.11129.2.4.2":
                    ct_sct_present = True
                elif ext_oid == "2.5.29.17":  # subjectAltName
                    inner_tag, inner_start, inner_end = _der_read(
                        data, value[1], value[2])
                    if inner_tag == 0x30:
                        for name_tag, name_start, name_end in _der_children(
                                data, inner_start, inner_end):
                            if name_tag == 0x82:  # dNSName
                                sans_dns.append(data[name_start:name_end]
                                                .decode("ascii", "replace"))
                            elif name_tag == 0x87:  # iPAddress
                                raw_ip = data[name_start:name_end]
                                try:
                                    sans_ip.append(str(
                                        ipaddress.ip_address(raw_ip)))
                                except ValueError:
                                    pass
                elif ext_oid == "2.5.29.19":  # basicConstraints
                    inner_tag, inner_start, inner_end = _der_read(
                        data, value[1], value[2])
                    if inner_tag == 0x30:
                        is_ca = False
                        for bc_tag, bc_start, bc_end in _der_children(
                                data, inner_start, inner_end):
                            if bc_tag == 0x01:  # BOOLEAN cA
                                is_ca = data[bc_start:bc_end] != b"\x00"
        return {
            "subject": subject_text,
            "subject_cn": subject_attrs.get("CN", ""),
            "issuer": issuer_text,
            "issuer_cn": issuer_attrs.get("CN", ""),
            "issuer_org": issuer_attrs.get("O", ""),
            "serial_number": serial,
            "not_before": not_before.isoformat() if not_before else None,
            "not_after": not_after.isoformat() if not_after else None,
            "signature_algorithm": sig_name,
            "signature_hash": sig_hash,
            "public_key_algorithm": key_alg,
            "public_key_size_bits": key_size,
            "public_key_curve": key_curve,
            "sans_dns": sans_dns,
            "sans_ip": sans_ip,
            "is_ca": is_ca,
            "ct_sct_present": ct_sct_present,
            "self_signed_name": bool(
                data[issuer_start:issuer_end] == data[subject_start:subject_end]),
        }
    except Exception:
        return {}


# --- Certificate chain analysis --------------------------------------------


def _chain_entry_from_der(der, role):
    info = parse_certificate_der(der)
    if not info:
        return None
    return {
        "role": role,
        "subject": info.get("subject") or "",
        "subject_cn": info.get("subject_cn") or "",
        "issuer": info.get("issuer") or "",
        "issuer_cn": info.get("issuer_cn") or "",
        "serial_number": info.get("serial_number"),
        "not_before": info.get("not_before"),
        "not_after": info.get("not_after"),
        "is_ca": info.get("is_ca"),
        "self_signed": bool(info.get("self_signed_name")),
        "signature_algorithm": info.get("signature_algorithm"),
        "public_key_algorithm": info.get("public_key_algorithm"),
        "public_key_size_bits": info.get("public_key_size_bits"),
    }


def _entry_expired(entry, now=None):
    raw = entry.get("not_after")
    if not raw:
        return None
    try:
        moment = datetime.fromisoformat(str(raw).replace("Z", "+00:00"))
    except ValueError:
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return (now or datetime.now(timezone.utc)) > moment


def analyze_certificate_chain(entries, trust_ok, trust_error="",
                              enumerated=False, leaf_self_signed=False):
    """Judge the presented chain against the trust outcome.

    ``entries`` is leaf-first. A server-supplied chain is never
    treated as trusted: trust comes only from ``trust_ok``, the
    verified handshake against the system trust store. When the
    TLS API cannot enumerate the chain (``enumerated`` False) only
    the leaf is listed and completeness is judged from the
    verification outcome, with intermediate detail NOT TESTED.
    """
    entries = list(entries or [])
    relationships = []
    for position in range(len(entries) - 1):
        child, parent = entries[position], entries[position + 1]
        linked = bool(child.get("issuer")) and \
            child.get("issuer") == parent.get("subject")
        relationships.append({
            "certificate": child.get("subject_cn") or child.get("subject"),
            "issuer": child.get("issuer_cn") or child.get("issuer"),
            "next_certificate": parent.get("subject_cn")
            or parent.get("subject"),
            "issuer_matches_next_subject": linked,
        })
    expired_intermediates = [
        entry.get("subject_cn") or entry.get("subject")
        for entry in entries[1:] if _entry_expired(entry) is True
    ]
    error_text = str(trust_error or "").lower()
    missing_suspected = bool(
        not trust_ok and not leaf_self_signed and (
            "unable to get local issuer" in error_text
            or "unable to verify the first certificate" in error_text
            or "unknown issuer" in error_text))
    relationship_broken = any(
        not item["issuer_matches_next_subject"] for item in relationships)
    if trust_ok:
        status = "VERIFIED"
        completeness = ("complete - chain verified to the system "
                        "trust store")
        detail = ("verified handshake against the system trust store; "
                  "the server-supplied chain was validated, not "
                  "trusted on its own")
    elif leaf_self_signed:
        status = "SELF_SIGNED"
        completeness = "self-signed leaf; no CA chain to verify"
        detail = "leaf subject and issuer are identical"
    elif relationship_broken:
        status = "INVALID_CHAIN"
        completeness = "broken - an issuer does not match the next subject"
        detail = "server-supplied chain is internally inconsistent"
    elif missing_suspected:
        status = "INCOMPLETE_SUSPECTED"
        completeness = ("incomplete - an intermediate certificate "
                        "appears to be missing")
        detail = ("verification could not build a path to a trusted "
                  "root ({})".format(trust_error or "unknown issuer"))
    elif entries:
        status = "UNTRUSTED"
        completeness = ("not established - verification failed "
                        "({})".format(trust_error or "untrusted chain"))
        detail = ("server-supplied certificates are listed for "
                  "inspection; they are not trusted")
    else:
        status = "NOT_TESTED"
        completeness = "no certificate was presented"
        detail = "chain could not be inspected"
    return {
        "status": status,
        "completeness": completeness,
        "detail": detail,
        "trust_store": "system trust store",
        "trust_verified": bool(trust_ok),
        "enumerated": bool(enumerated),
        "server_supplied_count": len(entries) if enumerated else None,
        "certificates": entries,
        "issuer_relationships": relationships,
        "expired_intermediates": expired_intermediates,
        "expired_intermediate_check": (
            "tested" if enumerated and len(entries) > 1 else "NOT TESTED"),
        "missing_intermediate_suspected": missing_suspected,
    }


# --- Pinned connection + certificate fetch ---------------------------------


def _sni_hostname(host):
    """SNI value for a host: the DNS name, or None for IP literals."""
    try:
        ipaddress.ip_address(host)
        return None
    except ValueError:
        return host


def _connect_pinned(host, port, timeout, allow_private, context,
                    ips=None, server_hostname="__host__", session=None):
    """Connect to a validated IP; SNI/cert host stays the original.

    Resolves exactly once through ``resolve_and_validate_host``
    unless pre-validated ``ips`` are supplied, then pins the TCP
    connection to one of those addresses (IPv4 or IPv6). Returns
    ``(secure_socket, peer_ip, ascii_host)``.
    """
    if ips:
        ascii_host, addresses = host, list(ips)
    else:
        ascii_host, addresses = resolve_and_validate_host(
            host, allow_private=allow_private,
            timeout=max(1.0, float(timeout)))
    sni = _sni_hostname(ascii_host) if server_hostname == "__host__" \
        else server_hostname
    last_error = None
    for ip in addresses:
        try:
            raw = socket.create_connection((ip, port), timeout=timeout)
        except OSError as exc:
            last_error = exc
            continue
        try:
            if session is not None:
                secure = context.wrap_socket(
                    raw, server_hostname=sni, session=session)
            else:
                secure = context.wrap_socket(raw, server_hostname=sni)
            return secure, ip, ascii_host
        except Exception:
            try:
                raw.close()
            except Exception:
                pass
            raise
    raise last_error or OSError("could not connect to any resolved address")


def _pinned_tls_connect(host, port, timeout, allow_private, context,
                        ips=None, server_hostname="__host__", session=None):
    """Shared pinned TLS connector (tool 58 uses this same path)."""
    secure, _ip, _host = _connect_pinned(
        host, port, timeout, allow_private, context, ips=ips,
        server_hostname=server_hostname, session=session)
    return secure


def _call_connector(connector, host, port, timeout, allow_private,
                    context, ips=None, server_hostname="__host__",
                    session=None):
    """Invoke a connector, normalising to (secure, peer_ip)."""
    if connector is None:
        secure, peer_ip, _host = _connect_pinned(
            host, port, timeout, allow_private, context, ips=ips,
            server_hostname=server_hostname, session=session)
        return secure, peer_ip
    secure = connector(host, port, timeout, allow_private, context,
                       ips=ips, server_hostname=server_hostname,
                       session=session)
    if isinstance(secure, tuple):
        return secure[0], (secure[1] if len(secure) > 1 else None)
    return secure, None


def _peer_der(secure):
    try:
        der = secure.getpeercert(binary_form=True)
    except Exception:
        return None
    return der if isinstance(der, (bytes, bytearray)) and der else None


def _chain_ders(secure):
    """Server-supplied chain DERs when the TLS API enumerates them."""
    for method_name in ("get_unverified_chain", "get_verified_chain"):
        method = getattr(secure, method_name, None)
        if not callable(method):
            continue
        try:
            chain = method()
        except Exception:
            continue
        ders = [item for item in (chain or [])
                if isinstance(item, (bytes, bytearray))]
        if ders:
            return ders
    return []


def _handshake_facts(secure, peer_ip):
    facts = {
        "tls_version": None,
        "cipher": None,
        "peer_ip": peer_ip,
        "alpn": {"status": "NOT TESTED",
                 "detail": "ALPN result not exposed for this connection"},
        "compression": {"status": "NOT TESTED",
                        "detail": "compression result not exposed for "
                                  "this connection"},
        "session": None,
        "session_reused": None,
    }
    try:
        facts["tls_version"] = secure.version()
    except Exception:
        pass
    try:
        cipher = secure.cipher()
        facts["cipher"] = tuple(cipher) if cipher else None
    except Exception:
        pass
    selected_alpn = getattr(secure, "selected_alpn_protocol", None)
    if callable(selected_alpn):
        try:
            chosen = selected_alpn()
        except Exception:
            chosen = None
        if chosen:
            facts["alpn"] = {"status": "SUPPORTED", "selected": chosen,
                             "detail": "server selected ALPN {}".format(chosen)}
        else:
            facts["alpn"] = {
                "status": "NOT SUPPORTED", "selected": None,
                "detail": "server selected no ALPN protocol from "
                          "h2, http/1.1"}
    compression = getattr(secure, "compression", None)
    if callable(compression):
        try:
            method = compression()
        except Exception:
            method = None
        if method:
            facts["compression"] = {
                "status": "ENABLED", "method": method,
                "detail": "TLS compression negotiated ({})".format(method)}
        else:
            facts["compression"] = {
                "status": "NOT SUPPORTED", "method": None,
                "detail": "no TLS compression negotiated"}
    facts["session"] = getattr(secure, "session", None)
    reused = getattr(secure, "session_reused", None)
    facts["session_reused"] = bool(reused) if reused is not None else None
    return facts


def _offer_alpn(context):
    setter = getattr(context, "set_alpn_protocols", None)
    if callable(setter):
        try:
            setter(["h2", "http/1.1"])
        except Exception:
            pass


def fetch_tls_certificate(host, port=443, timeout=10.0,
                          allow_private=False, ips=None, connector=None):
    """Primary certificate fetch with verification ON.

    The first handshake verifies the chain against the system trust
    store (hostname is judged separately so each check reports on
    its own). Only when that fails with a certificate verification
    error is the presented certificate read through a clearly
    separated unverified inspection handshake; ``chain_ok`` stays
    False and the original verification error is kept. One limited
    retry with backoff covers a transient timeout/reset. Network
    and handshake errors propagate to the caller.
    """
    last_error = None
    for attempt in range(2):
        try:
            return _fetch_tls_once(host, port, timeout, allow_private,
                                   ips, connector)
        except (socket.timeout, TimeoutError, ConnectionResetError) as exc:
            last_error = exc
            if attempt == 0:
                time.sleep(0.3)
                continue
            raise
    raise last_error  # pragma: no cover - loop always returns/raises


def _fetch_tls_once(host, port, timeout, allow_private, ips, connector):
    verify_ctx = ssl.create_default_context()
    verify_ctx.check_hostname = False
    _offer_alpn(verify_ctx)
    try:
        secure, peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, verify_ctx,
            ips=ips)
        with secure:
            facts = _handshake_facts(secure, peer_ip)
            cert = {}
            try:
                cert = secure.getpeercert() or {}
            except Exception:
                cert = {}
            der = _peer_der(secure)
            if not cert and der:
                cert = _decode_peer_cert(secure)
            chain_ders = _chain_ders(secure)
            return dict(facts, cert=cert, cert_der=der,
                        chain_ders=chain_ders, chain_ok=True,
                        chain_error="", trust_status="verified",
                        certificate_source="verified handshake")
    except ssl.SSLCertVerificationError as exc:
        inspect_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        inspect_ctx.check_hostname = False
        inspect_ctx.verify_mode = ssl.CERT_NONE
        _offer_alpn(inspect_ctx)
        secure, peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, inspect_ctx,
            ips=ips)
        with secure:
            facts = _handshake_facts(secure, peer_ip)
            return dict(facts, cert=_decode_peer_cert(secure),
                        cert_der=_peer_der(secure),
                        chain_ders=_chain_ders(secure), chain_ok=False,
                        chain_error=str(exc), trust_status="failed",
                        certificate_source="unverified inspection "
                                           "handshake (trust verdict "
                                           "from the verified attempt)")


def _fetch_certificate(host, timeout, allow_private=False, port=443):
    """Back-compatible tuple form of fetch_tls_certificate."""
    fetched = fetch_tls_certificate(host, port, timeout, allow_private)
    return (fetched.get("cert") or {}, fetched.get("tls_version"),
            fetched.get("cipher"), bool(fetched.get("chain_ok")),
            fetched.get("chain_error") or "")


# --- Per-protocol probing ----------------------------------------------------

_REJECTION_MARKERS = (
    "protocol version", "protocol_version", "handshake failure",
    "handshake_failure", "unsupported protocol", "no protocols available",
    "wrong version number", "alert protocol", "tlsv1 alert",
    "sslv3 alert", "no shared cipher", "protocol not supported",
    "unsupported_protocol", "inappropriate fallback",
)


def _classify_handshake_error(exc):
    """(status, category) for a failed probe handshake.

    REJECTED only when the server's alert proves it refused the
    offered protocol/ciphers. Timeouts, resets and ambiguous
    errors are INCONCLUSIVE - they prove nothing about the server.
    """
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "INCONCLUSIVE", "timeout"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "INCONCLUSIVE", "certificate verification"
    if isinstance(exc, ssl.SSLError):
        text = str(exc).lower()
        if any(marker in text for marker in _REJECTION_MARKERS):
            return "REJECTED", "server alert"
        if "eof" in text or "connection reset" in text:
            return "INCONCLUSIVE", "connection closed"
        return "INCONCLUSIVE", "tls error"
    if isinstance(exc, (ConnectionResetError, BrokenPipeError)):
        return "INCONCLUSIVE", "connection reset"
    if isinstance(exc, OSError):
        return "INCONCLUSIVE", "network error"
    return "INCONCLUSIVE", type(exc).__name__


def _protocol_assessment(label, status, cipher_analysis=None):
    legacy = label in _LEGACY_PROTOCOLS
    if status == "SUPPORTED":
        if legacy:
            return "LEGACY PROTOCOL ENABLED - disable {}".format(label)
        if cipher_analysis and cipher_analysis.get("assessment") == "WEAK":
            return "supported with a weak cipher suite"
        return "modern protocol supported"
    if status == "REJECTED":
        return ("legacy protocol rejected by the server" if legacy
                else "server rejected this protocol")
    if status == "NOT TESTABLE":
        return "NOT TESTABLE with the local OpenSSL build"
    return "inconclusive - no conclusion about server support"


def probe_tls_protocol(host, port, label, timeout, allow_private=False,
                       ips=None, connector=None):
    """One real handshake pinned to exactly ``label`` protocol."""
    entry = {
        "protocol": label,
        "legacy": label in _LEGACY_PROTOCOLS,
        "attempted": False,
        "status": "NOT TESTABLE",
        "negotiated_version": None,
        "cipher": None,
        "cipher_analysis": None,
        "failure_reason": None,
        "evidence": "",
        "assessment": "",
    }
    try:
        context = _make_probe_context(label)
    except _LocalTLSUnavailable as exc:
        entry["failure_reason"] = str(exc)
        entry["evidence"] = ("probe not attempted: {}; this says "
                             "nothing about the server".format(exc))
        entry["assessment"] = _protocol_assessment(label, "NOT TESTABLE")
        return entry
    entry["attempted"] = True
    try:
        secure, _peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, context,
            ips=ips)
        with secure:
            negotiated = None
            cipher = None
            try:
                negotiated = secure.version()
            except Exception:
                pass
            try:
                raw_cipher = secure.cipher()
                cipher = tuple(raw_cipher) if raw_cipher else None
            except Exception:
                pass
        entry["negotiated_version"] = negotiated
        entry["cipher"] = list(cipher) if cipher else None
        if negotiated == _TLS_NEGOTIATED_NAMES.get(label):
            entry["status"] = "SUPPORTED"
            entry["evidence"] = (
                "handshake pinned to {} negotiated {} with cipher {}"
                .format(label, negotiated,
                        cipher[0] if cipher else "unknown"))
            if cipher:
                entry["cipher_analysis"] = analyze_cipher(
                    cipher[0], protocol=label,
                    bits=cipher[2] if len(cipher) > 2 else None)
        else:
            # The handshake completed at another version: that never
            # proves support for the pinned protocol.
            entry["status"] = "INCONCLUSIVE"
            entry["failure_reason"] = (
                "negotiated {} instead of {}".format(
                    negotiated or "an unknown version", label))
            entry["evidence"] = entry["failure_reason"]
    except Exception as exc:
        status, category = _classify_handshake_error(exc)
        entry["status"] = status
        entry["failure_reason"] = "{}: {}".format(category, exc)
        entry["evidence"] = (
            "{} handshake {} ({})".format(
                label,
                "rejected by the server" if status == "REJECTED"
                else "inconclusive",
                exc))
    entry["assessment"] = _protocol_assessment(
        label, entry["status"], entry.get("cipher_analysis"))
    return entry


def probe_tls_protocols(host, port, timeout, allow_private=False,
                        ips=None, connector=None):
    """Probe SSLv2..TLS 1.3, one pinned handshake each.

    One failed handshake never stops the remaining probes.
    """
    probe_timeout = max(1.0, min(float(timeout), 8.0))
    results = []
    for label, _version, _has, _legacy in _TLS_PROTOCOL_SPECS:
        results.append(probe_tls_protocol(
            host, port, label, probe_timeout, allow_private,
            ips=ips, connector=connector))
    return results


def _legacy_tls_probe(host, port, timeout, allow_private=False,
                      ips=None, connector=None):
    """Shared legacy-TLS (<=1.1) probe for tool 58.

    One real capped handshake: accepted only when a legacy version
    actually negotiated, rejected only on a server alert, and
    inconclusive for network/local failures.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
        context.set_ciphers("DEFAULT@SECLEVEL=0")
    except Exception as exc:
        return {"accepted": None, "negotiated_version": "",
                "detail": "local TLS stack cannot offer legacy TLS "
                          "({})".format(type(exc).__name__)}
    try:
        secure, _peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, context,
            ips=ips)
        with secure:
            version = secure.version() or ""
        if version in ("TLSv1", "TLSv1.1", "SSLv3"):
            return {"accepted": True, "negotiated_version": version,
                    "detail": "server completed a {} handshake".format(version)}
        return {"accepted": False, "negotiated_version": version,
                "detail": "negotiated {} instead of legacy TLS".format(
                    version or "an unknown version")}
    except ssl.SSLError as exc:
        status, _category = _classify_handshake_error(exc)
        if status == "REJECTED":
            return {"accepted": False, "negotiated_version": "",
                    "detail": "server rejected the legacy TLS "
                              "handshake ({})".format(exc)}
        return {"accepted": None, "negotiated_version": "",
                "detail": "legacy probe inconclusive ({})".format(exc)}
    except Exception as exc:
        return {"accepted": None, "negotiated_version": "",
                "detail": "legacy probe inconclusive ({}: {})".format(
                    type(exc).__name__, exc)}


#: Weak suites offered on their own at TLS 1.2: if the server
#: completes this handshake it accepts a weak suite, whatever the
#: primary handshake negotiated.
_WEAK_CIPHER_OFFER = (
    "RC4-SHA:DES-CBC-SHA:DES-CBC3-SHA:EXP-RC4-MD5:NULL-SHA:"
    "AES128-SHA:AES256-SHA:ECDHE-RSA-DES-CBC3-SHA:"
    "ECDHE-RSA-AES128-SHA:ECDHE-RSA-AES256-SHA:@SECLEVEL=0")


def _weak_cipher_probe(host, port, timeout, allow_private, ips, connector):
    entry = {"attempted": False, "status": "NOT TESTABLE",
             "cipher": None, "cipher_analysis": None,
             "negotiated_version": None, "failure_reason": None,
             "evidence": "", "assessment": ""}
    try:
        context = _make_probe_context("TLS 1.2")
        context.set_ciphers(_WEAK_CIPHER_OFFER)
    except _LocalTLSUnavailable as exc:
        entry["failure_reason"] = str(exc)
        entry["evidence"] = "weak-cipher probe not attempted: {}".format(exc)
        entry["assessment"] = "NOT TESTABLE with the local OpenSSL build"
        return entry
    except Exception as exc:
        entry["failure_reason"] = (
            "local TLS stack cannot offer the weak cipher list "
            "({}: {})".format(type(exc).__name__, exc))
        entry["evidence"] = entry["failure_reason"]
        entry["assessment"] = "NOT TESTABLE with the local OpenSSL build"
        return entry
    entry["attempted"] = True
    try:
        secure, _peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, context,
            ips=ips)
        with secure:
            entry["negotiated_version"] = secure.version()
            cipher = secure.cipher()
            entry["cipher"] = list(cipher) if cipher else None
        if cipher:
            entry["cipher_analysis"] = analyze_cipher(
                cipher[0], protocol="TLS 1.2",
                bits=cipher[2] if len(cipher) > 2 else None)
        if entry["cipher_analysis"] and \
                entry["cipher_analysis"]["assessment"] == "WEAK":
            entry["status"] = "WEAK CIPHER ACCEPTED"
            entry["evidence"] = (
                "server completed a TLS 1.2 handshake offering only "
                "weak suites, negotiating {}".format(cipher[0]))
            entry["assessment"] = "weak cipher suite accepted"
        else:
            entry["status"] = "INCONCLUSIVE"
            entry["evidence"] = (
                "weak-only offer negotiated {}; not classified weak"
                .format(cipher[0] if cipher else "no cipher"))
            entry["assessment"] = "inconclusive"
    except Exception as exc:
        status, category = _classify_handshake_error(exc)
        entry["status"] = ("REJECTED" if status == "REJECTED"
                           else "INCONCLUSIVE")
        entry["failure_reason"] = "{}: {}".format(category, exc)
        entry["evidence"] = (
            "weak-only TLS 1.2 offer {} ({})".format(
                "rejected by the server" if status == "REJECTED"
                else "inconclusive", exc))
        entry["assessment"] = (
            "no weak suite accepted from the weak-only offer"
            if status == "REJECTED" else "inconclusive")
    return entry


# --- Certificate summary, verdicts and findings ------------------------------


def _expiry_warning(date_status, days_left):
    if date_status == "expired":
        return "expired"
    if date_status != "valid":
        return date_status
    if days_left <= 7:
        return "expires within 7 days"
    if days_left <= 15:
        return "expires within 15 days"
    if days_left <= 30:
        return "expires within 30 days"
    return "none"


def _certificate_summary(host, cert, der_info, chain_ok, chain_error):
    """Merge getpeercert() facts with DER facts into one record."""
    cert = cert or {}
    der_info = der_info or {}
    subject = dict(item[0] for item in cert.get("subject", []) if item)
    issuer = dict(item[0] for item in cert.get("issuer", []) if item)
    not_before, not_after = _parse_cert_dates(cert)
    if not_before is None and der_info.get("not_before"):
        try:
            not_before = datetime.fromisoformat(der_info["not_before"])
            not_after = datetime.fromisoformat(der_info["not_after"])
        except (ValueError, TypeError):
            not_before = not_after = None
    date_status, days_left = _cert_date_status(not_before, not_after)
    matched, match_kind, matched_name = _match_hostname(cert, host)
    if not cert and der_info:
        # Hostname judgement from DER SANs when the dict form is absent.
        synthetic = {"subjectAltName": tuple(
            [("DNS", name) for name in der_info.get("sans_dns", [])]
            + [("IP Address", name) for name in der_info.get("sans_ip", [])]),
            "subject": ((("commonName", der_info.get("subject_cn", "")),),)}
        matched, match_kind, matched_name = _match_hostname(synthetic, host)
    apex, apex_covered, apex_kind, apex_name = _covers_apex(cert, host)
    sans_dns = _san_dns_names(cert) or list(der_info.get("sans_dns", []))
    sans_ip = _san_ip_names(cert) or list(der_info.get("sans_ip", []))
    self_signed = bool(der_info.get("self_signed_name")) or (
        bool(subject) and subject == issuer)
    signature_hash = der_info.get("signature_hash")
    key_alg = der_info.get("public_key_algorithm")
    key_size = der_info.get("public_key_size_bits")
    weak_signature = signature_hash in ("MD5", "SHA1")
    weak_key = bool(
        (key_alg in ("RSA", "RSA-PSS") and key_size and key_size < 2048)
        or (key_alg == "EC" and key_size and key_size < 224)
        or key_alg == "DSA")
    return {
        "subject": der_info.get("subject") or subject.get("commonName", ""),
        "subject_cn": subject.get("commonName")
        or der_info.get("subject_cn", ""),
        "issuer": der_info.get("issuer")
        or issuer.get("organizationName", issuer.get("commonName", "")),
        "issuer_cn": issuer.get("commonName")
        or der_info.get("issuer_cn", ""),
        "issuer_org": issuer.get("organizationName")
        or der_info.get("issuer_org", ""),
        "serial_number": str(cert.get("serialNumber")
                             or der_info.get("serial_number") or "") or None,
        "not_before": (not_before.isoformat() if not_before
                       else str(cert.get("notBefore", "")) or None),
        "not_after": (not_after.isoformat() if not_after
                      else str(cert.get("notAfter", "")) or None),
        "not_before_raw": str(cert.get("notBefore", "")),
        "not_after_raw": str(cert.get("notAfter", "")),
        "days_remaining": days_left if date_status != "unknown" else None,
        "date_status": date_status,
        "expiry_warning": _expiry_warning(date_status, days_left),
        "sans_dns": sans_dns,
        "sans_ip": sans_ip,
        "hostname_matched": matched,
        "hostname_match_kind": match_kind,
        "hostname_matched_name": matched_name,
        "apex_domain": apex,
        "apex_covered": apex_covered,
        "apex_match_kind": apex_kind,
        "apex_matched_name": apex_name,
        "signature_algorithm": der_info.get("signature_algorithm"),
        "signature_hash": signature_hash,
        "weak_signature": weak_signature,
        "handshake_signature_algorithm": "NOT TESTED",
        "handshake_signature_detail": (
            "the handshake signature algorithm is not exposed by the "
            "local TLS API; it is distinct from the certificate "
            "signature algorithm and the cipher-suite hash"),
        "public_key_algorithm": key_alg,
        "public_key_size_bits": key_size,
        "public_key_curve": der_info.get("public_key_curve"),
        "weak_public_key": weak_key,
        "is_ca": der_info.get("is_ca"),
        "self_signed": self_signed,
        "ct_sct_present": bool(der_info.get("ct_sct_present")),
        "trust_verified": bool(chain_ok),
        "trust_error": chain_error or "",
        "der_parsed": bool(der_info),
    }


def _tls_verdicts(certificate, protocols, cipher_analyses,
                  weak_probe, trust_status):
    """Independent certificate / protocol verdicts + overall.

    Certificate validity and protocol security never substitute
    for each other, and an untested protocol is never reported as
    disabled: SECURE CONFIGURATION OBSERVED requires TLS 1.0 and
    TLS 1.1 to have been tested and rejected (SSLv2/SSLv3 may be
    NOT TESTABLE on a modern local stack, which is listed, not
    hidden), a modern protocol supported, no weak cipher observed
    and a valid, trusted, hostname-matching certificate.
    """
    by_label = {entry["protocol"]: entry for entry in protocols}
    legacy_enabled = [label for label in _LEGACY_PROTOCOLS
                      if by_label.get(label, {}).get("status") == "SUPPORTED"]
    modern_supported = [label for label in ("TLS 1.2", "TLS 1.3")
                        if by_label.get(label, {}).get("status") == "SUPPORTED"]
    weak_ciphers = [item for item in cipher_analyses
                    if item.get("assessment") == "WEAK"]
    weak_accepted = bool(weak_probe
                         and weak_probe.get("status") == "WEAK CIPHER ACCEPTED")
    date_status = certificate.get("date_status")
    days_left = certificate.get("days_remaining")

    if date_status == "expired":
        certificate_verdict = "CERTIFICATE EXPIRED"
    elif not certificate.get("hostname_matched"):
        certificate_verdict = "HOSTNAME MISMATCH"
    elif trust_status == "failed":
        certificate_verdict = "TRUST VERIFICATION FAILED"
    elif trust_status != "verified":
        certificate_verdict = "INCONCLUSIVE"
    elif date_status == "valid" and days_left is not None and days_left <= 30:
        certificate_verdict = "CERTIFICATE EXPIRING"
    elif date_status == "valid":
        certificate_verdict = "CERTIFICATE VALID"
    else:
        certificate_verdict = "INCONCLUSIVE"

    if legacy_enabled:
        protocol_verdict = "LEGACY TLS ENABLED"
    elif weak_ciphers or weak_accepted:
        protocol_verdict = "WEAK CIPHER DETECTED"
    elif (modern_supported
          and by_label.get("TLS 1.0", {}).get("status") == "REJECTED"
          and by_label.get("TLS 1.1", {}).get("status") == "REJECTED"
          and by_label.get("SSLv3", {}).get("status") in ("REJECTED",
                                                          "NOT TESTABLE")
          and by_label.get("SSLv2", {}).get("status") in ("REJECTED",
                                                          "NOT TESTABLE")):
        protocol_verdict = "SECURE CONFIGURATION OBSERVED"
    else:
        protocol_verdict = "INCONCLUSIVE"

    verdicts = []
    for verdict in (certificate_verdict, protocol_verdict):
        if verdict not in verdicts:
            verdicts.append(verdict)
    if certificate_verdict == "CERTIFICATE VALID" \
            and protocol_verdict == "SECURE CONFIGURATION OBSERVED":
        overall = "SECURE CONFIGURATION OBSERVED"
    elif certificate_verdict in ("CERTIFICATE EXPIRED", "HOSTNAME MISMATCH",
                                 "TRUST VERIFICATION FAILED"):
        overall = certificate_verdict
    elif protocol_verdict in ("LEGACY TLS ENABLED", "WEAK CIPHER DETECTED"):
        overall = protocol_verdict
    elif certificate_verdict == "CERTIFICATE EXPIRING":
        overall = "CERTIFICATE EXPIRING"
    elif "INCONCLUSIVE" in (certificate_verdict, protocol_verdict):
        overall = "INCONCLUSIVE"
    else:
        overall = certificate_verdict
    return {
        "verdict": overall,
        "verdicts": verdicts,
        "certificate_verdict": certificate_verdict,
        "protocol_verdict": protocol_verdict,
        "legacy_enabled": legacy_enabled,
        "modern_supported": modern_supported,
        "weak_cipher_names": sorted({item.get("name") for item in weak_ciphers
                                     if item.get("name")}),
        "not_testable_protocols": [
            entry["protocol"] for entry in protocols
            if entry["status"] == "NOT TESTABLE"],
        "inconclusive_protocols": [
            entry["protocol"] for entry in protocols
            if entry["status"] == "INCONCLUSIVE"],
    }


def _tls_findings(host, certificate, protocols, cipher_analyses,
                  weak_probe, chain, extras, trust_status):
    findings = []
    date_status = certificate.get("date_status")
    days_left = certificate.get("days_remaining")
    if date_status == "expired":
        findings.append(make_finding(
            "Expired certificate on {}".format(host),
            severity="high", confidence=95,
            evidence="Certificate expired {} day(s) ago (notAfter {})."
                     .format(-(days_left or 0), certificate.get("not_after")),
            remediation="Install a renewed certificate.",
            status="confirmed"))
    elif date_status == "valid" and days_left is not None and days_left <= 30:
        severity = "medium" if days_left <= 7 else "low"
        findings.append(make_finding(
            "Certificate expiring soon on {}".format(host),
            severity=severity, confidence=95,
            evidence="{} day(s) left ({}).".format(
                days_left, certificate.get("expiry_warning")),
            remediation="Renew the certificate before it expires.",
            status="configuration"))
    elif date_status == "not_yet_valid":
        findings.append(make_finding(
            "Certificate not yet valid on {}".format(host),
            severity="medium", confidence=95,
            evidence="notBefore is {}.".format(certificate.get("not_before")),
            remediation="Install a certificate whose validity period "
                        "has started and check server time.",
            status="configuration"))
    if not certificate.get("hostname_matched"):
        findings.append(make_finding(
            "Certificate hostname mismatch on {}".format(host),
            severity="medium", confidence=95,
            evidence="SANs: {}".format(
                ", ".join(certificate.get("sans_dns", [])
                          + certificate.get("sans_ip", [])) or "none"),
            remediation="Install a certificate covering {}.".format(host),
            status="configuration"))
    if trust_status == "failed":
        findings.append(make_finding(
            "Certificate trust verification failed on {}".format(host),
            severity="medium", confidence=95,
            evidence=certificate.get("trust_error")
            or "chain could not be verified",
            remediation="Serve a complete chain from a publicly "
                        "trusted CA.",
            status="configuration"))
    if certificate.get("self_signed"):
        findings.append(make_finding(
            "Self-signed certificate on {}".format(host),
            severity="medium", confidence=90,
            evidence="Subject and issuer are identical ({}).".format(
                certificate.get("subject")),
            remediation="Use a certificate from a trusted CA for "
                        "public services.",
            status="configuration"))
    if chain.get("missing_intermediate_suspected"):
        findings.append(make_finding(
            "Incomplete certificate chain on {}".format(host),
            severity="medium", confidence=80,
            evidence=chain.get("detail"),
            remediation="Serve the intermediate certificate(s) with "
                        "the leaf.",
            status="configuration"))
    if chain.get("expired_intermediates"):
        findings.append(make_finding(
            "Expired intermediate certificate on {}".format(host),
            severity="high", confidence=95,
            evidence="Expired intermediate(s): {}".format(
                ", ".join(chain["expired_intermediates"])),
            remediation="Replace the expired intermediate in the "
                        "served chain.",
            status="confirmed"))
    if certificate.get("weak_signature"):
        findings.append(make_finding(
            "Weak certificate signature algorithm on {}".format(host),
            severity="medium", confidence=95,
            evidence="Certificate signature algorithm: {} ({}). This "
                     "is the certificate signature, distinct from "
                     "the handshake signature and cipher hash."
                     .format(certificate.get("signature_algorithm"),
                             certificate.get("signature_hash")),
            remediation="Reissue the certificate with a SHA-256 or "
                        "stronger signature.",
            status="configuration"))
    if certificate.get("weak_public_key"):
        findings.append(make_finding(
            "Weak certificate public key on {}".format(host),
            severity="medium", confidence=95,
            evidence="Public key: {} {} bits.".format(
                certificate.get("public_key_algorithm"),
                certificate.get("public_key_size_bits")),
            remediation="Reissue with RSA 2048+ or EC P-256+ keys.",
            status="configuration"))
    for entry in protocols:
        if entry["legacy"] and entry["status"] == "SUPPORTED":
            findings.append(make_finding(
                "Legacy protocol {} enabled on {}".format(
                    entry["protocol"], host),
                severity="medium", confidence=95,
                evidence=entry.get("evidence"),
                remediation="Disable {}; require TLS 1.2 or newer."
                            .format(entry["protocol"]),
                status="confirmed"))
    seen_weak = set()
    for item in cipher_analyses:
        if item.get("assessment") != "WEAK" or item.get("name") in seen_weak:
            continue
        seen_weak.add(item.get("name"))
        findings.append(make_finding(
            "Weak cipher suite negotiated on {}: {}".format(
                host, item.get("name")),
            severity="medium", confidence=90,
            evidence="{}; key exchange {}; flags: {}".format(
                item.get("protocol"), item.get("key_exchange"),
                ", ".join(item.get("weak_flags", []))),
            remediation="Disable weak suites; prefer ECDHE/DHE with "
                        "AES-GCM or ChaCha20-Poly1305.",
            status="confirmed"))
    if weak_probe and weak_probe.get("status") == "WEAK CIPHER ACCEPTED" \
            and (weak_probe.get("cipher") or [None])[0] not in seen_weak:
        findings.append(make_finding(
            "Weak cipher suite accepted on {}: {}".format(
                host, (weak_probe.get("cipher") or ["unknown"])[0]),
            severity="medium", confidence=90,
            evidence=weak_probe.get("evidence"),
            remediation="Disable weak suites; prefer ECDHE/DHE with "
                        "AES-GCM or ChaCha20-Poly1305.",
            status="confirmed"))
    compression = (extras or {}).get("compression") or {}
    if compression.get("status") == "ENABLED":
        findings.append(make_finding(
            "TLS compression enabled on {}".format(host),
            severity="medium", confidence=90,
            evidence=compression.get("detail"),
            remediation="Disable TLS compression.",
            status="confirmed"))
    return findings


# --- Extras + full analysis --------------------------------------------------


def _sni_probe(host, port, timeout, allow_private, ips, connector,
               certificate):
    """Compare the certificate served with and without SNI."""
    if _sni_hostname(host) is None:
        return {"status": "NOT TESTED",
                "detail": "target is an IP literal; SNI does not apply"}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        secure, _peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, context,
            ips=ips, server_hostname=None)
        with secure:
            cert = _decode_peer_cert(secure)
            der_info = parse_certificate_der(_peer_der(secure))
            negotiated = secure.version()
    except Exception as exc:
        return {"status": "INCONCLUSIVE",
                "detail": "handshake without SNI did not complete "
                          "({}: {}); the server may require SNI"
                          .format(type(exc).__name__, exc)}
    no_sni_serial = str(cert.get("serialNumber")
                        or der_info.get("serial_number") or "")
    no_sni_subject = der_info.get("subject") or dict(
        item[0] for item in cert.get("subject", []) if item).get(
            "commonName", "")
    same = bool(no_sni_serial) and \
        no_sni_serial.upper() == str(
            certificate.get("serial_number") or "").upper()
    if not no_sni_serial:
        same = bool(no_sni_subject) and no_sni_subject in (
            certificate.get("subject"), certificate.get("subject_cn"))
    return {
        "status": "SAME CERTIFICATE" if same else "DIFFERENT CERTIFICATE",
        "detail": ("handshake without SNI negotiated {} and presented "
                   "{} (serial {})".format(
                       negotiated, no_sni_subject or "an unnamed cert",
                       no_sni_serial or "unknown")),
        "without_sni_subject": no_sni_subject,
        "without_sni_serial": no_sni_serial or None,
        "without_sni_tls_version": negotiated,
    }


def _resumption_probe(host, port, timeout, allow_private, ips, connector,
                      session, trust_status):
    if session is None:
        return {"status": "NOT TESTED",
                "detail": "no session object was exposed by the "
                          "primary handshake"}
    try:
        if trust_status == "verified":
            context = ssl.create_default_context()
            context.check_hostname = False
        else:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        secure, _peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, context,
            ips=ips, session=session)
        with secure:
            reused = getattr(secure, "session_reused", None)
            negotiated = secure.version()
    except Exception as exc:
        return {"status": "INCONCLUSIVE",
                "detail": "resumption handshake did not complete "
                          "({}: {})".format(type(exc).__name__, exc)}
    if reused:
        return {"status": "SUPPORTED",
                "detail": "second handshake reused the session ({})"
                          .format(negotiated)}
    return {"status": "NOT OBSERVED",
            "detail": "second handshake ({}) did not reuse the "
                      "session; TLS 1.3 tickets are issued "
                      "asynchronously, so this is an observation, "
                      "not a failure".format(negotiated)}


def _inspection_fetch(host, port, timeout, allow_private, ips, connector,
                      protocols, weak_probe):
    """Read the certificate via a supported probe configuration.

    Used when the primary (modern, verified) handshake cannot
    complete - for example a legacy-only or weak-cipher-only
    server. The fetch is unverified inspection only; the trust
    verdict stays not verified.
    """
    context = None
    source = None
    for entry in protocols:
        if entry["status"] == "SUPPORTED":
            try:
                context = _make_probe_context(entry["protocol"])
                source = "{} inspection handshake".format(entry["protocol"])
                break
            except _LocalTLSUnavailable:
                continue
    if context is None and weak_probe \
            and weak_probe.get("status") == "WEAK CIPHER ACCEPTED":
        try:
            context = _make_probe_context("TLS 1.2")
            context.set_ciphers(_WEAK_CIPHER_OFFER)
            source = "weak-cipher inspection handshake"
        except Exception:
            context = None
    if context is None:
        return None
    _offer_alpn(context)
    try:
        secure, peer_ip = _call_connector(
            connector, host, port, timeout, allow_private, context,
            ips=ips)
        with secure:
            facts = _handshake_facts(secure, peer_ip)
            return dict(facts, cert=_decode_peer_cert(secure),
                        cert_der=_peer_der(secure),
                        chain_ders=_chain_ders(secure), chain_ok=False,
                        chain_error="",
                        trust_status="not_verified",
                        certificate_source="unverified " + source +
                        " (primary verified handshake did not complete)")
    except Exception:
        return None


def _error_category(exc):
    if isinstance(exc, DNSResolutionError):
        return "DNS_FAILURE"
    if isinstance(exc, (socket.timeout, TimeoutError)):
        return "TIMEOUT"
    if isinstance(exc, ConnectionRefusedError):
        return "CONNECTION_REFUSED"
    if isinstance(exc, ssl.SSLError):
        return "TLS_FAILURE"
    if isinstance(exc, socket.gaierror):
        return "DNS_FAILURE"
    return "CONNECTION_FAILURE"


def analyze_tls_target(host, port=443, timeout=10.0, allow_private=False,
                       connector=None):
    """Full TLS analysis for one host:port.

    Resolves and validates the host exactly once and pins every
    handshake (primary, protocol, weak-cipher, SNI, resumption)
    to the validated addresses, IPv4 and IPv6 alike. SSRF/scope
    blocks raise; DNS/connection/TLS failures return an analysis
    dict with ``status`` ERROR and verdict ERROR, including the
    per-protocol results gathered before giving up.
    """
    analysis = {
        "host": host,
        "port": port,
        "status": "SUCCESS",
        "error": None,
        "openssl": openssl_capabilities(),
        "dns": {"addresses": [], "ipv4": [], "ipv6": [],
                "sni": _sni_hostname(host)},
        "certificate": {},
        "chain": {},
        "protocols": [],
        "ciphers": [],
        "weak_cipher_probe": {},
        "extras": {},
        "tls_version": None,
        "cipher": None,
        "peer_ip": None,
        "trust_status": "not_verified",
        "certificate_source": None,
        "verdicts": {},
        "findings": [],
    }
    try:
        ascii_host, ips = resolve_and_validate_host(
            host, allow_private=allow_private,
            timeout=max(1.0, float(timeout)))
    except DNSResolutionError as exc:
        analysis["status"] = "ERROR"
        analysis["error"] = {"category": "DNS_FAILURE", "detail": str(exc)}
        analysis["verdicts"] = {"verdict": "ERROR", "verdicts": ["ERROR"],
                                "certificate_verdict": "ERROR",
                                "protocol_verdict": "ERROR"}
        return analysis
    analysis["host"] = ascii_host
    analysis["dns"]["addresses"] = list(ips)
    for ip in ips:
        try:
            version = ipaddress.ip_address(ip).version
        except ValueError:
            continue
        analysis["dns"]["ipv4" if version == 4 else "ipv6"].append(ip)

    probe_timeout = max(1.0, min(float(timeout), 8.0))
    fetched = None
    primary_error = None
    try:
        fetched = fetch_tls_certificate(
            ascii_host, port, timeout, allow_private, ips=ips,
            connector=connector)
    except Exception as exc:  # one failed handshake must not crash
        primary_error = exc

    protocols = probe_tls_protocols(
        ascii_host, port, timeout, allow_private, ips=ips,
        connector=connector)
    analysis["protocols"] = protocols
    weak_probe = _weak_cipher_probe(
        ascii_host, port, probe_timeout, allow_private, ips, connector)
    analysis["weak_cipher_probe"] = weak_probe

    if fetched is None:
        fetched = _inspection_fetch(
            ascii_host, port, probe_timeout, allow_private, ips,
            connector, protocols, weak_probe)
    if fetched is None:
        exc = primary_error or OSError("TLS handshake did not complete")
        analysis["status"] = "ERROR"
        analysis["error"] = {"category": _error_category(exc),
                             "detail": "{}: {}".format(
                                 type(exc).__name__, exc)}
        analysis["verdicts"] = {"verdict": "ERROR", "verdicts": ["ERROR"],
                                "certificate_verdict": "ERROR",
                                "protocol_verdict": "ERROR"}
        return analysis

    session = fetched.pop("session", None)
    analysis["tls_version"] = fetched.get("tls_version")
    analysis["cipher"] = (list(fetched["cipher"])
                          if fetched.get("cipher") else None)
    analysis["peer_ip"] = fetched.get("peer_ip")
    analysis["trust_status"] = fetched.get("trust_status", "not_verified")
    analysis["certificate_source"] = fetched.get("certificate_source")
    cert = fetched.get("cert") or {}
    der_info = parse_certificate_der(fetched.get("cert_der"))
    certificate = _certificate_summary(
        ascii_host, cert, der_info, bool(fetched.get("chain_ok")),
        fetched.get("chain_error") or "")
    analysis["certificate"] = certificate

    chain_ders = fetched.get("chain_ders") or []
    entries = []
    enumerated = bool(chain_ders)
    if enumerated:
        for position, der in enumerate(chain_ders):
            role = ("leaf" if position == 0 else
                    "root" if position == len(chain_ders) - 1
                    and len(chain_ders) > 1 else "intermediate")
            entry = _chain_entry_from_der(der, role)
            if entry:
                entries.append(entry)
    if not entries:
        entries = [{
            "role": "leaf",
            "subject": certificate.get("subject") or "",
            "subject_cn": certificate.get("subject_cn") or "",
            "issuer": certificate.get("issuer") or "",
            "issuer_cn": certificate.get("issuer_cn") or "",
            "serial_number": certificate.get("serial_number"),
            "not_before": certificate.get("not_before"),
            "not_after": certificate.get("not_after"),
            "is_ca": certificate.get("is_ca"),
            "self_signed": certificate.get("self_signed"),
            "signature_algorithm": certificate.get("signature_algorithm"),
            "public_key_algorithm": certificate.get("public_key_algorithm"),
            "public_key_size_bits": certificate.get("public_key_size_bits"),
        }]
        enumerated = False
    chain = analyze_certificate_chain(
        entries, bool(fetched.get("chain_ok")),
        fetched.get("chain_error") or "", enumerated=enumerated,
        leaf_self_signed=bool(certificate.get("self_signed")))
    analysis["chain"] = chain

    # Cipher analysis per version: primary + every supported
    # protocol probe + the weak-cipher probe when it negotiated.
    cipher_analyses = []
    seen = set()

    def _add_cipher(cipher, protocol_label):
        if not cipher:
            return
        key = (protocol_label, cipher[0])
        if key in seen:
            return
        seen.add(key)
        cipher_analyses.append(analyze_cipher(
            cipher[0], protocol=protocol_label,
            bits=cipher[2] if len(cipher) > 2 else None))

    primary_label = None
    for label, negotiated in _TLS_NEGOTIATED_NAMES.items():
        if negotiated == analysis["tls_version"]:
            primary_label = label
            break
    _add_cipher(fetched.get("cipher"), primary_label or analysis["tls_version"])
    for entry in protocols:
        if entry.get("cipher_analysis"):
            key = (entry["protocol"], entry["cipher_analysis"].get("name"))
            if key not in seen:
                seen.add(key)
                cipher_analyses.append(entry["cipher_analysis"])
    if weak_probe.get("cipher_analysis"):
        key = ("TLS 1.2 (weak-only offer)",
               weak_probe["cipher_analysis"].get("name"))
        if key not in seen:
            weak_item = dict(weak_probe["cipher_analysis"])
            weak_item["protocol"] = "TLS 1.2 (weak-only offer)"
            cipher_analyses.append(weak_item)
    analysis["ciphers"] = cipher_analyses

    extras = {
        "alpn": fetched.get("alpn") or {"status": "NOT TESTED",
                                        "detail": "not observed"},
        "compression": fetched.get("compression")
        or {"status": "NOT TESTED", "detail": "not observed"},
        "secure_renegotiation": {
            "status": "NOT TESTED",
            "detail": "secure renegotiation support is not exposed "
                      "by the local TLS API"},
        "ocsp_stapling": {
            "status": "NOT TESTED",
            "detail": "OCSP stapling is not exposed by the local "
                      "TLS API"},
        "certificate_transparency": {
            "status": "SCT PRESENT" if certificate.get("ct_sct_present")
            else "NOT OBSERVED",
            "detail": ("embedded Signed Certificate Timestamp "
                       "extension present in the leaf certificate"
                       if certificate.get("ct_sct_present") else
                       "no embedded SCT extension in the leaf; CT "
                       "delivery by OCSP or TLS extension is "
                       "NOT TESTED")},
        "session_resumption": _resumption_probe(
            ascii_host, port, probe_timeout, allow_private, ips,
            connector, session, analysis["trust_status"]),
        "sni_behavior": _sni_probe(
            ascii_host, port, probe_timeout, allow_private, ips,
            connector, certificate),
    }
    analysis["extras"] = extras
    analysis["verdicts"] = _tls_verdicts(
        certificate, protocols, cipher_analyses, weak_probe,
        analysis["trust_status"])
    analysis["findings"] = _tls_findings(
        ascii_host, certificate, protocols, cipher_analyses,
        weak_probe, chain, extras, analysis["trust_status"])
    return analysis


def _ssl_error_result(host, port, analysis):
    error = analysis.get("error") or {}
    rows = [
        {"label": "[Certificate Validation]", "value": ""},
        {"label": "Target", "value": "{}:{}".format(host, port)},
        {"label": "Overall verdict", "value": "ERROR"},
        {"label": "Error category", "value": error.get("category", "ERROR")},
        {"label": "Error detail", "value": error.get("detail", "")},
        {"label": "[TLS Protocol Analysis]", "value": ""},
        {"label": "Protocol | Status | Cipher | Assessment",
         "value": "per-protocol results below"},
    ]
    for entry in analysis.get("protocols") or []:
        rows.append({
            "label": entry["protocol"],
            "value": "{} | {} | {}".format(
                entry["status"],
                (entry.get("cipher") or ["-"])[0],
                entry.get("assessment") or "")})
    rows.append({"label": "[Security Findings]", "value": ""})
    rows.append({"label": "Findings",
                 "value": "none - the TLS analysis could not complete"})
    summary = "SSL certificate for {}: ERROR - {} ({}).".format(
        host, error.get("category", "ERROR"), error.get("detail", ""))
    extra = {
        "status": "ERROR",
        "error": error,
        "target": {"host": host, "port": port},
        "dns": analysis.get("dns"),
        "openssl": analysis.get("openssl"),
        "protocols": analysis.get("protocols") or [],
        "weak_cipher_probe": analysis.get("weak_cipher_probe") or {},
        "verdict": "ERROR",
        "verdicts": ["ERROR"],
        "certificate_verdict": "ERROR",
        "protocol_verdict": "ERROR",
        "overall": "ERROR",
    }
    return ToolResult("ssl-info", "SSL Certificate Info", host, rows,
                      summary, extra)


def run_ssl_info(ctx: ToolContext) -> Optional[ToolResult]:
    """[19] Professional TLS & SSL Security Analyzer.

    Certificate validation, per-protocol handshake testing
    (SSLv2-TLS 1.3), cipher analysis, chain analysis and extras,
    behind the shared authorization gate and SSRF/IP pinning.
    Accepts a domain, URL or host:port; --port overrides.
    """
    raw = ctx.target or ctx.ask(
        "\n[?] Enter domain or host:port (e.g. example.com): ",
        key="target")
    try:
        host, port = parse_tls_target(raw, ctx.options.get("port"))
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    auth_target = host if port == 443 else "{}:{}".format(host, port)
    if not ctx.require_authorization(auth_target):
        return None
    ctx.console.print(
        "[cyan][*] Analyzing TLS for {}:{} ...[/cyan]".format(
            escape_markup(host), port))
    try:
        analysis = analyze_tls_target(
            host, port, float(ctx.timeout),
            allow_private=bool(ctx.options.get("allow_private", False)))
    except SSRFBlockedError as exc:
        # Scope/SSRF blocks (never a DNS failure, which analyze
        # reports as an ERROR result) stop before any connection.
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    if analysis.get("status") == "ERROR":
        return _ssl_error_result(host, port, analysis)

    certificate = analysis["certificate"]
    chain = analysis["chain"]
    verdicts = analysis["verdicts"]
    date_status = certificate["date_status"]
    days_left = certificate["days_remaining"]
    if date_status == "expired":
        validity = "Certificate EXPIRED {} day(s) ago!".format(
            -(days_left or 0))
    elif date_status == "not_yet_valid":
        validity = "Not yet valid - valid from {}.".format(
            certificate.get("not_before_raw") or certificate.get("not_before"))
    elif date_status == "unknown":
        validity = "Validity dates missing or unreadable."
    elif days_left is not None and days_left <= 30:
        validity = "Expires soon: {} day(s) left ({}).".format(
            days_left, certificate["expiry_warning"])
    else:
        validity = "Valid for {} more day(s).".format(days_left)
    sans = certificate["sans_dns"] + certificate["sans_ip"]
    if certificate["hostname_matched"]:
        hostname_check = "PASS - matches SAN {} ({} match)".format(
            certificate["hostname_matched_name"],
            certificate["hostname_match_kind"])
    else:
        hostname_check = "FAIL - no SAN in this certificate matches {}".format(host)
    try:
        ipaddress.ip_address(host)
        apex_check = "N/A - target is an IP address, not a domain"
    except ValueError:
        if certificate["apex_covered"]:
            apex_check = "PASS - {} is covered by SAN {} ({} match)".format(
                certificate["apex_domain"], certificate["apex_matched_name"],
                certificate["apex_match_kind"])
        else:
            apex_check = (
                "FAIL - {} is NOT covered "
                "(a wildcard such as *.{} does not match the apex)".format(
                    certificate["apex_domain"], certificate["apex_domain"]))
    if analysis["trust_status"] == "verified":
        chain_check = "PASS - verified against the system trust store"
    elif analysis["trust_status"] == "failed":
        chain_check = "FAIL - {}".format(
            certificate.get("trust_error") or "untrusted chain")
    else:
        chain_check = ("NOT VERIFIED - primary verified handshake did "
                       "not complete; certificate read by inspection")
    reasons = []
    if not certificate["hostname_matched"]:
        reasons.append("hostname does not match any SAN")
    if date_status != "valid":
        reasons.append("certificate dates are {}".format(date_status))
    if analysis["trust_status"] != "verified":
        reasons.append("trust chain could not be verified")
    overall = "VALID" if not reasons else "INVALID"
    cipher = analysis.get("cipher")
    cipher_text = ("{} ({} bits, {})".format(
        cipher[0], cipher[2] if len(cipher) > 2 else "?",
        analysis.get("tls_version") or "TLS") if cipher else "N/A")
    key_text = certificate.get("public_key_algorithm") or "not available"
    if certificate.get("public_key_size_bits"):
        key_text += " {} bits".format(certificate["public_key_size_bits"])
    if certificate.get("public_key_curve"):
        key_text += " ({})".format(certificate["public_key_curve"])

    rows = [
        {"label": "[Certificate Validation]", "value": ""},
        {"label": "Target", "value": "{}:{}".format(host, port)},
        {"label": "Subject",
         "value": certificate.get("subject_cn") or "N/A"},
        {"label": "Issuer",
         "value": certificate.get("issuer_org")
         or certificate.get("issuer_cn") or "N/A"},
        {"label": "Serial",
         "value": certificate.get("serial_number") or "N/A"},
        {"label": "Issued on",
         "value": certificate.get("not_before_raw")
         or certificate.get("not_before") or "N/A"},
        {"label": "Expires on",
         "value": certificate.get("not_after_raw")
         or certificate.get("not_after") or "N/A"},
        {"label": "Validity", "value": validity},
        {"label": "Days remaining",
         "value": str(days_left) if days_left is not None else "unknown"},
        {"label": "Signature algorithm",
         "value": certificate.get("signature_algorithm")
         or "not available"},
        {"label": "Public key", "value": key_text},
        {"label": "Self-signed",
         "value": "yes" if certificate.get("self_signed") else "no"},
        {"label": "TLS version", "value": analysis.get("tls_version") or "N/A"},
        {"label": "Cipher suite", "value": cipher_text},
        {"label": "Hostname check", "value": hostname_check},
        {"label": "Apex domain", "value": apex_check},
        {"label": "Trust chain", "value": chain_check},
        {"label": "Certificate verdict",
         "value": verdicts["certificate_verdict"]},
        {"label": "Protocol verdict", "value": verdicts["protocol_verdict"]},
        {"label": "TLS verdict", "value": verdicts["verdict"]},
        {"label": "Overall verdict",
         "value": overall if not reasons
         else "INVALID - " + "; ".join(reasons)},
    ]
    if sans:
        shown = ", ".join(sans[:10])
        if len(sans) > 10:
            shown += " (+{} more - full list in the report)".format(
                len(sans) - 10)
        rows.append({"label": "Alt names", "value": shown})
    else:
        rows.append({"label": "Alt names", "value": "None"})

    rows.append({"label": "[TLS Protocol Analysis]", "value": ""})
    rows.append({"label": "Protocol | Status | Cipher | Assessment",
                 "value": "one pinned handshake per protocol"})
    for entry in analysis["protocols"]:
        rows.append({
            "label": entry["protocol"],
            "value": "{} | {} | {}".format(
                entry["status"],
                (entry.get("cipher") or ["-"])[0],
                entry.get("assessment") or "")})
    weak_probe = analysis.get("weak_cipher_probe") or {}
    rows.append({
        "label": "Weak-cipher offer (TLS 1.2)",
        "value": "{} | {} | {}".format(
            weak_probe.get("status", "NOT TESTED"),
            (weak_probe.get("cipher") or ["-"])[0],
            weak_probe.get("assessment") or "")})

    rows.append({"label": "[Cipher Analysis]", "value": ""})
    if analysis["ciphers"]:
        for item in analysis["ciphers"]:
            rows.append({
                "label": "{} cipher".format(item.get("protocol") or "TLS"),
                "value": "{} - {}; key exchange {}; encryption {} {}; "
                         "hash {} ({}); forward secrecy {}; flags: {}"
                         .format(
                             item.get("name"), item.get("assessment"),
                             item.get("key_exchange"),
                             item.get("encryption"), item.get("mode"),
                             item.get("cipher_hash") or "unknown",
                             item.get("hash_role") or "unknown role",
                             item.get("forward_secrecy"),
                             ", ".join(item.get("weak_flags", []))
                             or "none")})
    else:
        rows.append({"label": "Cipher analysis",
                     "value": "no cipher suite was negotiated"})

    rows.append({"label": "[Certificate Chain]", "value": ""})
    rows.append({"label": "Chain status", "value": chain.get("status", "")})
    rows.append({"label": "Chain completeness",
                 "value": chain.get("completeness", "")})
    for entry in chain.get("certificates", []):
        rows.append({
            "label": "Chain {} ({})".format(
                entry.get("role"), entry.get("subject_cn")
                or entry.get("subject") or "unnamed"),
            "value": "issuer {}; expires {}; CA: {}".format(
                entry.get("issuer_cn") or entry.get("issuer") or "unknown",
                entry.get("not_after") or "unknown",
                entry.get("is_ca"))})
    if not chain.get("enumerated"):
        rows.append({
            "label": "Intermediate certificates",
            "value": "NOT TESTED - chain enumeration not exposed by "
                     "the local TLS API; completeness judged from "
                     "the verification outcome"})

    rows.append({"label": "[Extras]", "value": ""})
    extra_labels = (
        ("alpn", "ALPN"), ("compression", "Compression"),
        ("secure_renegotiation", "Secure renegotiation"),
        ("session_resumption", "Session resumption"),
        ("ocsp_stapling", "OCSP stapling"),
        ("certificate_transparency", "Certificate Transparency"),
        ("sni_behavior", "SNI behavior"),
    )
    for key, label in extra_labels:
        item = analysis["extras"].get(key) or {}
        rows.append({"label": label,
                     "value": "{} - {}".format(item.get("status", "NOT TESTED"),
                                               item.get("detail", ""))})

    rows.append({"label": "[Security Findings]", "value": ""})
    if analysis["findings"]:
        for finding in analysis["findings"]:
            rows.append({
                "label": "Finding ({})".format(finding.get("severity")),
                "value": "{} - {}".format(finding.get("title"),
                                          finding.get("evidence"))})
    else:
        rows.append({"label": "Findings",
                     "value": "none observed in the checks performed"})

    summary = "SSL certificate for {}: {}. TLS verdict: {}.".format(
        host,
        "VALID - hostname, dates and trust chain all pass"
        if overall == "VALID"
        else "INVALID - " + "; ".join(reasons),
        verdicts["verdict"])
    extra = {
        "status": "SUCCESS",
        "target": {"host": host, "port": port},
        "dns": analysis["dns"],
        "openssl": analysis["openssl"],
        "peer_ip": analysis.get("peer_ip"),
        "certificate_source": analysis.get("certificate_source"),
        "trust_status": analysis["trust_status"],
        "certificate": certificate,
        "chain": chain,
        "protocols": analysis["protocols"],
        "ciphers": analysis["ciphers"],
        "weak_cipher_probe": weak_probe,
        "extras": analysis["extras"],
        "subject_alt_names": sans,
        "hostname_check": {
            "matched": certificate["hostname_matched"],
            "kind": certificate["hostname_match_kind"],
            "matched_name": certificate["hostname_matched_name"],
        },
        "apex": {
            "domain": certificate["apex_domain"],
            "covered": certificate["apex_covered"],
            "kind": certificate["apex_match_kind"],
            "matched_name": certificate["apex_matched_name"],
        },
        "date_check": {
            "status": date_status,
            "days_left": days_left if days_left is not None else -1,
            "not_before": certificate.get("not_before_raw") or "",
            "not_after": certificate.get("not_after_raw") or "",
            "expiry_warning": certificate["expiry_warning"],
        },
        "chain_check": {
            "ok": analysis["trust_status"] == "verified",
            "detail": certificate.get("trust_error") or "",
            "status": chain.get("status"),
        },
        "tls_version": analysis.get("tls_version"),
        "cipher": list(cipher) if cipher else None,
        "overall": overall,
        "verdict": verdicts["verdict"],
        "verdicts": verdicts["verdicts"],
        "certificate_verdict": verdicts["certificate_verdict"],
        "protocol_verdict": verdicts["protocol_verdict"],
        "legacy_enabled": verdicts["legacy_enabled"],
        "modern_supported": verdicts["modern_supported"],
        "weak_cipher_names": verdicts["weak_cipher_names"],
        "not_testable_protocols": verdicts["not_testable_protocols"],
        "inconclusive_protocols": verdicts["inconclusive_protocols"],
    }
    return ToolResult("ssl-info", "SSL Certificate Info", host, rows,
                      summary, extra, analysis["findings"])



PLUGINS = [
    Plugin("url-scan", "URL Scanner", "Web Utilities",
           "Check if a URL is up or down, with status and response time.",
           run_url_scan, ["-t/--target"], requires_authorization=True),
    Plugin("admin-finder", "Availability + Admin Finder", "Web Utilities",
           "Website availability diagnosis (DNS/TCP/TLS/HTTP/redirects) plus passive-first admin panel discovery with CMS detection, soft-404 filtering and evidence-based classification.",
           run_admin_finder,
           ["-t/--target", "--option17-mode", "--dns-timeout",
            "--tcp-timeout", "--tls-timeout", "--http-timeout",
            "--availability-retries", "--admin-profile", "--admin-path",
            "--admin-base-path", "--admin-threads", "--admin-delay",
            "--admin-max-paths", "--admin-max-total-requests",
            "--cafile"],
           requires_authorization=True),
    Plugin("subdomain-finder", "Subdomain Finder", "Web Utilities",
           "crt.sh + wordlist subdomains with source attribution, A/AAAA/CNAME validation and wildcard detection. --http-check adds an active HTTP/HTTPS reachability probe.",
           run_subdomain_finder, ["-t/--target", "--wordlist", "--http-check"], requires_authorization=True),
    Plugin("ssl-info", "SSL Certificate Info", "Web Utilities",
           "Professional TLS & SSL analyzer: certificate validation, per-protocol handshake testing (SSLv2-TLS 1.3), cipher and chain analysis (--port).",
           run_ssl_info, ["-t/--target", "--port"],
           requires_authorization=True),
]
