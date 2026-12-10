"""ISF web plugins: URL scanner, admin finder, subdomain finder, SSL info.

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

from isf.core.report import ToolResult, make_finding
from isf.core.utils import (
    escape_markup,
    MAX_REDIRECTS,
    SSRFBlockedError,
    describe_fetch_error,
    enforce_scope_host,
    get_session,
    normalize_domain,
    normalize_url,
    resolve_and_validate_host,
    resolve_hostname,
    safe_fetch,
    validate_domain,
    validate_host,
)
from isf.plugins import Plugin, ToolContext

#: Maximum words accepted from a custom subdomain wordlist.
MAX_WORDLIST_WORDS = 10_000

ADMIN_PATHS = [
    "/admin", "/admin.php", "/admin/", "/administrator", "/administrator/",
    "/login", "/login.php", "/wp-admin", "/wp-admin/", "/wp-login.php",
    "/cpanel", "/dashboard", "/admin/login.php", "/manager", "/controlpanel",
    "/backend", "/user/login", "/signin", "/admin/index.php", "/panel",
]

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
    "backend", "manager", "controlpanel", "control-panel", "phpmyadmin",
    "plesk", "webmin", "adminer",
)

#: Known panel fingerprints: (name, markers searched in title + body).
#: A marker must appear in the page itself — the probed path alone is
#: never evidence.
_PANEL_FINGERPRINTS = (
    ("WordPress login", ("wp-login.php", "wordpress")),
    ("cPanel", ("cpanel",)),
    ("phpMyAdmin", ("phpmyadmin",)),
    ("Plesk", ("plesk",)),
    ("Webmin", ("webmin",)),
    ("Adminer", ("adminer",)),
    ("Joomla administrator", ("joomla",)),
)

_PASSWORD_INPUT_RE = re.compile(
    r"<input[^>]*\btype\s*=\s*[\"']?password\b", re.IGNORECASE)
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


def _normalize_host(netloc: str) -> str:
    """Lowercase a netloc and drop a default port, for same-host checks."""
    host = (netloc or "").lower()
    if "@" in host:  # drop any userinfo
        host = host.rsplit("@", 1)[1]
    if host.endswith(":80") or host.endswith(":443"):
        host = host.rsplit(":", 1)[0]
    return host.rstrip(".")


def _redirect_destination_kind(base_url: str, location: Optional[str],
                               current_url: Optional[str] = None) -> tuple[str, str]:
    """Classify a redirect destination without fetching it.

    Relative locations resolve against ``current_url`` (the page that
    issued the redirect), not the site root. Returns
    ``(kind, resolved_url)`` where kind is "missing" (no usable
    Location header), "external" (a different host than the authorized
    target — must not be followed), "homepage", "login" or "internal"
    (same host, neither homepage nor login — safe to follow).
    """
    if not location or not location.strip():
        return "missing", ""
    resolved = urljoin(current_url or (base_url + "/"), location.strip())
    parsed = urlparse(resolved)
    if not parsed.scheme or not parsed.netloc:
        return "missing", resolved
    if _normalize_host(parsed.netloc) != _normalize_host(urlparse(base_url).netloc):
        return "external", resolved
    path = (parsed.path or "/").lower()
    if path in ("", "/"):
        return "homepage", resolved
    segments = [seg for seg in path.split("/") if seg]
    if any(_is_login_segment(seg) for seg in segments):
        return "login", resolved
    return "internal", resolved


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
        return "SERVER ERROR", "HTTP {} - server error, result unreliable".format(status)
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


def run_admin_finder(ctx: ToolContext) -> Optional[ToolResult]:
    """[17] Find admin panels with evidence-based classification.

    Baselines come from several random impossible paths; every probe
    is compared with them by content similarity and title. A redirect
    is never a confirmed panel: the chain is tracked hop by hop on the
    authorized host only, the final URL is reported, and CONFIRMED
    requires evidence (login form / panel fingerprint). If most paths
    return identical content the site is catch-all and the result is
    reported as unreliable instead of confirmed.
    """
    raw = ctx.target or ctx.ask("\n[?] Enter target site URL: ", key="target")
    base_url = _clean_base_url(raw or "")
    if not base_url:
        ctx.console.print("[red][!] No valid URL entered.[/red]")
        return None
    if not ctx.require_authorization(base_url):
        return None
    session = get_session(timeout=ctx.timeout, retries=1)
    allow_private = bool(ctx.options.get("allow_private", False))
    probe_timeout = max(1, min(ctx.timeout, 15))

    baselines: list[dict] = []
    baseline_failures = 0
    for _ in range(ADMIN_BASELINE_COUNT):
        random_path = "/zx9q-" + secrets.token_hex(4)
        try:
            response = safe_fetch(
                session, base_url + random_path, timeout=probe_timeout,
                allow_private=allow_private, follow_redirects=False,
            )
        except SSRFBlockedError as exc:
            ctx.console.print("[red][!] {}[/red]".format(escape_markup(describe_fetch_error(exc))))
            return None
        except requests.RequestException:
            baseline_failures += 1
            continue
        baselines.append(_make_baseline(
            random_path, response.status_code, response.content or b""))
    if not baselines:
        ctx.console.print("[red][!] Could not reach the target site.[/red]")
        return None
    baseline_info = (baselines[0]["status"], baselines[0]["length"],
                     _fingerprint(b""))
    ctx.console.print(
        "[cyan][*] Baselines: {} random path(s), statuses {}. "
        "Probing {} paths ...[/cyan]".format(
            len(baselines),
            ", ".join(str(b["status"]) for b in baselines),
            len(ADMIN_PATHS))
    )

    def _probe(path: str) -> dict:
        """Probe one admin path, tracking the full redirect chain."""
        original_url = base_url + path
        chain: list[dict] = []
        visited = {original_url}
        current_url = original_url
        result = {
            "path": path,
            "original_url": original_url,
            "final_url": original_url,
            "status": "",
            "classification": "INCONCLUSIVE",
            "evidence": "",
            "chain": chain,
            "failed": False,
            "_content_key": "",
        }
        for _hop in range(MAX_REDIRECTS + 1):
            try:
                response = safe_fetch(
                    session, current_url, timeout=probe_timeout,
                    allow_private=allow_private, follow_redirects=False,
                )
            except (SSRFBlockedError, requests.RequestException) as exc:
                result["failed"] = True
                result["evidence"] = "request failed or was blocked ({})".format(
                    type(exc).__name__)
                result["final_url"] = current_url
                return result
            status = response.status_code
            body = response.content or b""
            headers = dict(response.headers or {})
            location = headers.get("Location") or headers.get("location")
            chain.append({"url": current_url, "status": status,
                          "location": location or ""})
            result["status"] = str(status)
            result["final_url"] = current_url
            if status not in REDIRECT_STATUSES:
                classification, evidence = _classify_final_response(
                    status, len(body), _fingerprint(body), body,
                    urlparse(current_url).path or "/", baseline_info,
                    headers=headers, baselines=baselines)
                if len(chain) > 1:
                    evidence = "{} (after {} redirect(s))".format(
                        evidence, len(chain) - 1)
                result["classification"] = classification
                result["evidence"] = evidence
                if status == 200:
                    text = _normalize_text(
                        _extract_text(body), urlparse(current_url).path or "")
                    result["_content_key"] = "{}|{}|{}".format(
                        status, _extract_title(body).lower(),
                        _fingerprint(text.encode("utf-8")))
                return result
            kind, resolved = _redirect_destination_kind(
                base_url, location, current_url=current_url)
            if kind == "missing":
                result["evidence"] = "redirect with no usable Location header"
                return result
            result["final_url"] = resolved
            if kind == "external":
                result["classification"] = "REDIRECT"
                result["evidence"] = (
                    "redirects outside the target host to {} "
                    "(not followed, unverified)".format(resolved))
                return result
            if kind == "homepage":
                result["classification"] = "REDIRECT"
                result["evidence"] = "redirects to the homepage {}".format(resolved)
                return result
            if resolved in visited:
                result["evidence"] = (
                    "redirect loop detected ({} already visited)".format(resolved))
                return result
            visited.add(resolved)
            current_url = resolved
        result["evidence"] = "redirect chain longer than {} hops".format(MAX_REDIRECTS)
        return result

    results: list[dict] = []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for item in pool.map(_probe, ADMIN_PATHS):
            results.append(item)
    checked = len(results)

    # Catch-all detection: most paths returning identical HTTP 200
    # content means the site answers everything the same way, so no
    # individual path can be trusted as a panel.
    catch_all = False
    content_groups: dict[str, list[dict]] = {}
    for item in results:
        if item["_content_key"]:
            content_groups.setdefault(item["_content_key"], []).append(item)
    if content_groups:
        largest = max(content_groups.values(), key=len)
        if checked and len(largest) / checked >= ADMIN_CATCH_ALL_RATIO:
            catch_all = True
            for item in largest:
                if item["classification"] in (
                        "CONFIRMED CANDIDATE", "LOGIN PAGE", "UNVERIFIED",
                        "SOFT-404"):
                    item["classification"] = "CATCH-ALL"
                    item["evidence"] = (
                        "identical content on {}/{} paths - catch-all site, "
                        "result unreliable (was: {})".format(
                            len(largest), checked, item["evidence"]))

    counts = {name: 0 for name in ADMIN_CLASSIFICATIONS}
    for item in results:
        counts[item["classification"]] += 1
    failed = sum(1 for item in results if item["failed"])

    login_groups: dict[str, list[str]] = {}
    for item in results:
        if item["classification"] in ("CONFIRMED CANDIDATE", "LOGIN PAGE"):
            login_groups.setdefault(item["final_url"], []).append(item["path"])

    for item in results:
        classification = item["classification"]
        status = item["status"] or "?"
        if classification == "CONFIRMED CANDIDATE":
            ctx.console.print("[green][+] CONFIRMED CANDIDATE[/green] {}  (HTTP {}) - {}".format(
                escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        elif classification == "LOGIN PAGE":
            ctx.console.print("[yellow][+] LOGIN PAGE[/yellow] {}  (HTTP {}) - {}".format(
                escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        elif classification == "ACCESS RESTRICTED":
            ctx.console.print("[yellow][+] ACCESS RESTRICTED[/yellow] {}  (HTTP {}) - {}".format(
                escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        elif classification == "UNVERIFIED":
            ctx.console.print("[yellow][?] UNVERIFIED[/yellow] {}  (HTTP {}) - {}".format(
                escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        elif classification == "CATCH-ALL":
            ctx.console.print("[red][!] CATCH-ALL[/red] {}  (HTTP {})".format(
                escape_markup(item["path"]), status))
        elif classification == "REDIRECT":
            ctx.console.print("[dim]      REDIRECT      {}  (HTTP {}) - {}[/dim]".format(
                escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        elif classification == "SOFT-404":
            ctx.console.print("[dim]      soft-404      {}  (HTTP {}) - {}[/dim]".format(
                escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        elif classification in ("RATE LIMITED", "SERVER ERROR", "INCONCLUSIVE"):
            ctx.console.print("[dim]      {}  {}  (HTTP {}) - {}[/dim]".format(
                classification.lower(), escape_markup(item["path"]), status, escape_markup(item["evidence"])))
        else:
            ctx.console.print("[dim]      not found     {}  (HTTP {})[/dim]".format(
                escape_markup(item["path"]), status))
    if catch_all:
        ctx.console.print(
            "[red][!] Catch-all site - results unreliable. "
            "Most paths return identical content.[/red]")

    actionable = counts["CONFIRMED CANDIDATE"] + counts["LOGIN PAGE"] \
        + counts["ACCESS RESTRICTED"]
    summary = (
        "Admin panel scan: {} confirmed candidate(s), {} login page(s), "
        "{} access restricted, {} unverified, {} catch-all, {} redirect(s), "
        "{} soft-404, {} not found, {} rate limited, {} server error(s), "
        "{} inconclusive ({} paths checked, {} unique login destination(s)). "
        "A redirect is never a confirmed panel; UNVERIFIED is not confirmed."
        .format(
            counts["CONFIRMED CANDIDATE"], counts["LOGIN PAGE"],
            counts["ACCESS RESTRICTED"], counts["UNVERIFIED"],
            counts["CATCH-ALL"], counts["REDIRECT"], counts["SOFT-404"],
            counts["NOT FOUND"], counts["RATE LIMITED"],
            counts["SERVER ERROR"], counts["INCONCLUSIVE"], checked,
            len(login_groups))
    )
    if catch_all:
        summary = "Catch-all site - results unreliable. " + summary

    def _chain_text(item: dict) -> str:
        parts = ["{} (HTTP {})".format(hop["url"], hop["status"])
                 for hop in item["chain"]]
        if item["final_url"] and (not item["chain"]
                                  or item["chain"][-1]["url"] != item["final_url"]):
            parts.append(item["final_url"])
        return " -> ".join(parts)

    rows = [{
        "label": "Baselines",
        "value": "{} random path(s): {}".format(
            len(baselines),
            "; ".join("{} HTTP {} title={!r}".format(
                b["path"], b["status"], b["title"]) for b in baselines)),
    }]
    if catch_all:
        rows.append({"label": "Warning",
                     "value": "Catch-all site - results unreliable."})
    for item in results:
        rows.append({
            "label": item["path"],
            "value": "HTTP {} - {}: {} | final URL: {} | chain: {}".format(
                item["status"] or "?", item["classification"],
                item["evidence"], item["final_url"], _chain_text(item)),
        })

    findings = [{
        "path": item["path"],
        "original_url": item["original_url"],
        "final_url": item["final_url"],
        "status": item["status"],
        "classification": item["classification"],
        "evidence": item["evidence"],
        "redirect_chain": item["chain"],
        "failed": item["failed"],
    } for item in results]

    return ToolResult("admin-finder", "Admin Panel Finder", base_url, rows, summary,
                      {"found": actionable, "checked": checked,
                       "confirmed": counts["CONFIRMED CANDIDATE"],
                       "login": counts["LOGIN PAGE"],
                       "restricted": counts["ACCESS RESTRICTED"],
                       "unverified": counts["UNVERIFIED"],
                       "catch_all": counts["CATCH-ALL"],
                       "catch_all_detected": catch_all,
                       "redirects": counts["REDIRECT"],
                       "soft_404": counts["SOFT-404"],
                       "not_found": counts["NOT FOUND"],
                       "rate_limited": counts["RATE LIMITED"],
                       "server_error": counts["SERVER ERROR"],
                       "inconclusive": counts["INCONCLUSIVE"],
                       "failed": failed,
                       "skipped": 0,
                       "unique_login_destinations": len(login_groups),
                       "login_destination_groups": login_groups,
                       "baselines": [{
                           "path": b["path"], "status": b["status"],
                           "title": b["title"], "hash": b["hash"],
                           "length": b["length"]} for b in baselines],
                       "baseline_failures": baseline_failures,
                       "findings": findings,
                       "coverage_notes": (
                           "Static HTML analysis with soft-404 baseline "
                           "comparison; JavaScript-rendered panels are "
                           "reported INCONCLUSIVE. Login forms are "
                           "identified and reported; no login was "
                           "attempted.")},
                      findings=[make_finding(
                          "Admin panel candidate at {}".format(item["path"]),
                          severity="medium"
                          if item["classification"] == "CONFIRMED CANDIDATE"
                          else "low",
                          confidence={"CONFIRMED CANDIDATE": 80,
                                      "LOGIN PAGE": 70,
                                      "ACCESS RESTRICTED": 50}.get(
                                          item["classification"], 30),
                          evidence=item["evidence"],
                          remediation="Confirm the panel is intended to be "
                                      "reachable and protected by strong "
                                      "authentication.",
                          cwe="CWE-862",
                          status="potential_candidate",
                          path=item["path"],
                          classification=item["classification"],
                      ) for item in results
                      if item["classification"] in ADMIN_ACTIONABLE])


#: Per-subdomain states reported by the subdomain finder. "DNS
#: Resolved" means the name has validated A/AAAA records;
#: "HTTP/HTTPS Reachable" (opt-in --http-check probe) means a web
#: server answered.
SUBDOMAIN_STATE_DISCOVERED = "Discovered"
SUBDOMAIN_STATE_RESOLVED = "DNS Resolved"
SUBDOMAIN_STATE_HTTP = "HTTP Reachable"
SUBDOMAIN_STATE_HTTPS = "HTTPS Reachable"
SUBDOMAIN_STATE_FAILED = "DNS Resolution Failed"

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


def _resolve_records(host: str, timeout: float = 5.0) -> dict[str, object]:
    """Validate the A and AAAA records of one host (system resolver).

    Returns ``{"a": [...], "aaaa": [...], "error": str}``. ``error`` is
    set only when nothing resolved at all (NXDOMAIN, timeout or any
    other resolver failure). ``resolve_hostname`` has a real timeout,
    so a stalled resolver cannot hang the enumeration.
    """
    # Phase 6: DNS-layer scope — an out-of-scope name is refused
    # before the resolver is touched (ScopeBlockedError propagates
    # to the caller, which counts it separately from DNS failure).
    enforce_scope_host(host)
    ips = resolve_hostname(host, timeout=timeout)
    a = sorted({ip for ip in ips if "." in ip and ":" not in ip})
    aaaa = sorted({ip for ip in ips if ":" in ip})
    return {
        "a": a,
        "aaaa": aaaa,
        "error": "" if (a or aaaa) else "DNS resolution failed or timed out",
    }


def _cname_lookup(host: str, timeout: float = 5.0) -> list[str]:
    """Return the CNAME targets of a host, or [] when unavailable.

    Uses dnspython when installed (system resolver, public fallback
    on Termux where /etc/resolv.conf is absent). Any DNS error means
    "no CNAME answer", never a failure of the whole enumeration.
    Only called for hosts that already resolved, so a dead name costs
    no extra query.
    """
    if dns is None:
        return []
    enforce_scope_host(host)
    try:
        resolver = dns.resolver.Resolver()
        if not resolver.nameservers:
            raise dns.exception.DNSException("No nameservers configured.")
    except (dns.exception.DNSException, OSError):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(_FALLBACK_NAMESERVERS)
    resolver.lifetime = max(1.0, timeout)
    resolver.timeout = max(1.0, timeout)
    try:
        answers = resolver.resolve(host, "CNAME")
        return [str(answer.target).rstrip(".") for answer in answers]
    except Exception:
        return []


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
    (only with --http-check) or DNS Resolution Failed. A name that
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
    for _ in range(3):
        probe = "isf-wildcard-{}-{}".format(secrets.token_hex(3), domain)
        try:
            enforce_scope_host(probe)
        except SSRFBlockedError:
            # Scope does not cover subdomains of the target (declare
            # '*.{}' to enumerate them); wildcard detection and the
            # per-name DNS validation below are scope-blocked, and
            # the summary says so instead of faking DNS failures.
            break
        for ip in resolve_hostname(probe):
            (wildcard_v6 if ":" in ip else wildcard_v4).add(ip)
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
            # A single broken resolver answer must never kill the run.
            records = {"a": [], "aaaa": [], "error": "DNS lookup error"}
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
                if host in crtsh_set:
                    # Discovered by crt.sh but does not resolve: keep it
                    # and say so, instead of silently dropping it or
                    # calling it live.
                    found[host] = {
                        "subdomain": host, "sources": sources,
                        "state": SUBDOMAIN_STATE_FAILED,
                        "a": [], "aaaa": [], "cname": [],
                        "cname_checked": dns is not None,
                    }
                else:
                    wordlist_failed += 1
                continue
            found[host] = {
                "subdomain": host, "sources": sources,
                "state": SUBDOMAIN_STATE_RESOLVED,
                "a": live_a, "aaaa": live_aaaa, "cname": cnames,
                "cname_checked": dns is not None,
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
        })
    for row in rows:
        if row["state"] == SUBDOMAIN_STATE_FAILED:
            ctx.console.print("[dim][-] {}  ({} - DNS resolution failed)[/dim]".format(
                escape_markup(row["subdomain"]), escape_markup(row["source"])))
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
        "{} DNS-resolved, {} HTTP(S)-reachable, {} DNS resolution failed, {} excluded as wildcard DNS. "
        "crt.sh: {}. Wordlist: {} checked, {} did not resolve. "
        "States: DNS-resolved names validated; HTTP(S)-reachable names answered.".format(
            domain, discovered, crtsh_only, wordlist_only, both,
            resolved_count, reachable_count, counts[SUBDOMAIN_STATE_FAILED],
            wildcard_excluded, crtsh_detail, len(words), wordlist_failed,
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
        for name in _san_ip_names(cert):
            if name == host:
                return True, "exact", name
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


def _fetch_certificate(
    host: str, timeout: float, allow_private: bool = False
) -> tuple[dict, Optional[str], Optional[tuple], bool, str]:
    """Fetch the peer certificate for ``host`` on port 443 with SNI.

    Returns ``(cert, tls_version, cipher, chain_ok, chain_error)``.
    The host is validated and resolved exactly once through
    ``resolve_and_validate_host`` and the TCP connection is pinned
    to a validated public address (SNI keeps the original hostname),
    so a private/metadata target or a DNS answer that changes after
    validation can never move the connection. The first attempt uses
    the default verifying context (system trust store, TLS
    verification ON, ``check_hostname=False`` because the hostname
    is verified separately by ``_match_hostname`` so each check can
    be reported on its own). If the handshake fails only because the
    chain is untrusted or the dates are bad
    (``SSLCertVerificationError``), the connection is retried once
    with a non-verifying context for the sole purpose of reading the
    presented certificate; ``chain_ok`` stays False and the original
    verification error is kept as ``chain_error``. The certificate is
    never reported as trusted on the basis of that second connection.
    Network errors (DNS, refused, timeout) propagate to the caller.
    """
    ascii_host, ips = resolve_and_validate_host(
        host, allow_private=allow_private, timeout=max(1.0, float(timeout)))

    def _connect():
        last_error = None
        for ip in ips:
            try:
                return socket.create_connection((ip, 443), timeout=timeout)
            except OSError as exc:
                last_error = exc
        raise last_error

    verify_ctx = ssl.create_default_context()
    verify_ctx.check_hostname = False
    try:
        with _connect() as sock:
            with verify_ctx.wrap_socket(sock, server_hostname=ascii_host) as secure:
                return (
                    secure.getpeercert(),
                    secure.version(),
                    secure.cipher(),
                    True,
                    "",
                )
    except ssl.SSLCertVerificationError as exc:
        insecure_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        insecure_ctx.check_hostname = False
        insecure_ctx.verify_mode = ssl.CERT_NONE
        with _connect() as sock:
            with insecure_ctx.wrap_socket(sock, server_hostname=ascii_host) as secure:
                return (
                    _decode_peer_cert(secure),
                    secure.version(),
                    secure.cipher(),
                    False,
                    str(exc),
                )


def run_ssl_info(ctx: ToolContext) -> Optional[ToolResult]:
    """[13] Fetch a website's SSL certificate, validate it and report expiry."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    try:
        # A domain or an IP literal; anything else is refused before
        # the authorization prompt and before any network contact.
        candidate = normalize_domain(raw)
        try:
            host = validate_domain(candidate)
        except ValueError:
            host = validate_host((raw or "").strip().strip("[]"))
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(host):
        return None
    ctx.console.print("[cyan][*] Fetching SSL certificate for {} ...[/cyan]".format(escape_markup(host)))
    try:
        cert, tls_version, cipher, chain_ok, chain_error = _fetch_certificate(
            host, ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    except socket.gaierror:
        ctx.console.print("[red][!] Could not resolve domain.[/red]")
        return None
    except ConnectionRefusedError:
        ctx.console.print("[red][!] Connection refused - port 443 may be closed.[/red]")
        return None
    except ssl.SSLError as exc:
        ctx.console.print("[red][!] SSL error: {}[/red]".format(escape_markup(exc)))
        return None
    except (socket.timeout, OSError) as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(escape_markup(exc)))
        return None
    subject = dict(item[0] for item in cert.get("subject", []) if item)
    issuer = dict(item[0] for item in cert.get("issuer", []) if item)
    not_before, not_after = _parse_cert_dates(cert)
    date_status, days_left = _cert_date_status(not_before, not_after)
    if date_status == "expired":
        validity = "Certificate EXPIRED {} day(s) ago!".format(-days_left)
    elif date_status == "not_yet_valid":
        validity = "Not yet valid - valid from {}.".format(
            cert.get("notBefore", "N/A")
        )
    elif date_status == "unknown":
        validity = "Validity dates missing or unreadable."
    elif days_left <= 30:
        validity = "Expires soon: {} day(s) left.".format(days_left)
    else:
        validity = "Valid for {} more day(s).".format(days_left)
    sans = _san_dns_names(cert) + _san_ip_names(cert)
    matched, match_kind, matched_name = _match_hostname(cert, host)
    apex, apex_covered, apex_kind, apex_name = _covers_apex(cert, host)
    if matched:
        hostname_check = "PASS - matches SAN {} ({} match)".format(
            matched_name, match_kind
        )
    else:
        hostname_check = "FAIL - no SAN in this certificate matches {}".format(host)
    try:
        ipaddress.ip_address(host)
        apex_check = "N/A - target is an IP address, not a domain"
    except ValueError:
        apex_check = None
    if apex_check is not None:
        pass
    elif apex_covered:
        apex_check = "PASS - {} is covered by SAN {} ({} match)".format(
            apex, apex_name, apex_kind
        )
    else:
        apex_check = (
            "FAIL - {} is NOT covered "
            "(a wildcard such as *.{} does not match the apex)".format(apex, apex)
        )
    if chain_ok:
        chain_check = "PASS - verified against the system trust store"
    else:
        chain_check = "FAIL - {}".format(chain_error or "untrusted chain")
    reasons = []
    if not matched:
        reasons.append("hostname does not match any SAN")
    if date_status != "valid":
        reasons.append("certificate dates are {}".format(date_status))
    if not chain_ok:
        reasons.append("trust chain could not be verified")
    overall = "VALID" if not reasons else "INVALID"
    if cipher:
        cipher_text = "{} ({} bits, {})".format(cipher[0], cipher[2], cipher[1])
    else:
        cipher_text = "N/A"
    rows = [
        {"label": "Subject", "value": subject.get("commonName", "N/A")},
        {"label": "Issuer", "value": issuer.get("organizationName", issuer.get("commonName", "N/A"))},
        {"label": "Issued on", "value": str(cert.get("notBefore", "N/A"))},
        {"label": "Expires on", "value": str(cert.get("notAfter", "N/A"))},
        {"label": "Validity", "value": validity},
        {"label": "TLS version", "value": tls_version or "N/A"},
        {"label": "Cipher suite", "value": cipher_text},
        {"label": "Hostname check", "value": hostname_check},
        {"label": "Apex domain", "value": apex_check},
        {"label": "Trust chain", "value": chain_check},
        {"label": "Overall verdict",
         "value": overall if not reasons else "INVALID - " + "; ".join(reasons)},
    ]
    if sans:
        shown = ", ".join(sans[:10])
        if len(sans) > 10:
            shown += " (+{} more - full list in the report)".format(len(sans) - 10)
        rows.append({"label": "Alt names", "value": shown})
    else:
        rows.append({"label": "Alt names", "value": "None"})
    summary = "SSL certificate for {}: {}.".format(
        host,
        "VALID - hostname, dates and trust chain all pass"
        if overall == "VALID"
        else "INVALID - " + "; ".join(reasons),
    )
    extra = {
        "subject_alt_names": sans,
        "hostname_check": {
            "matched": matched,
            "kind": match_kind,
            "matched_name": matched_name,
        },
        "apex": {
            "domain": apex,
            "covered": apex_covered,
            "kind": apex_kind,
            "matched_name": apex_name,
        },
        "date_check": {
            "status": date_status,
            "days_left": days_left,
            "not_before": str(cert.get("notBefore", "")),
            "not_after": str(cert.get("notAfter", "")),
        },
        "chain_check": {"ok": chain_ok, "detail": chain_error},
        "tls_version": tls_version,
        "cipher": list(cipher) if cipher else None,
        "overall": overall,
    }
    return ToolResult("ssl-info", "SSL Certificate Info", host, rows, summary, extra)


PLUGINS = [
    Plugin("url-scan", "URL Scanner", "Web Utilities",
           "Check if a URL is up or down, with status and response time.",
           run_url_scan, ["-t/--target"], requires_authorization=True),
    Plugin("admin-finder", "Admin Panel Finder", "Web Utilities",
           "Find admin panels: multi-baseline soft-404/catch-all filtering, redirect-chain tracking and evidence-based confirmation (a bare 200 is UNVERIFIED, never confirmed).",
           run_admin_finder, ["-t/--target"], requires_authorization=True),
    Plugin("subdomain-finder", "Subdomain Finder", "Web Utilities",
           "crt.sh + wordlist subdomains with source attribution, A/AAAA/CNAME validation and wildcard detection. --http-check adds an active HTTP/HTTPS reachability probe.",
           run_subdomain_finder, ["-t/--target", "--wordlist", "--http-check"], requires_authorization=True),
    Plugin("ssl-info", "SSL Certificate Info", "Web Utilities",
           "Validate a certificate: SAN hostname match, apex coverage, dates, trust chain, TLS version and cipher.",
           run_ssl_info, ["-t/--target"], requires_authorization=True),
]
