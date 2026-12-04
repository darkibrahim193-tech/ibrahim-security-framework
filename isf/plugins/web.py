"""ISF web plugins: URL scanner, admin finder, subdomain finder, SSL info.

Pure helpers: ``is_soft_404`` (soft-404 comparison for the admin
finder), ``is_wildcard_ip`` (wildcard-DNS check for the subdomain
finder), ``_dnsname_match`` / ``_match_hostname`` / ``_covers_apex`` /
``_cert_date_status`` (SSL certificate validation) are unit-testable
without network access.
"""

from __future__ import annotations

import base64
import hashlib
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

from isf.core.report import ToolResult
from isf.core.utils import (
    MAX_REDIRECTS,
    SSRFBlockedError,
    get_session,
    normalize_domain,
    normalize_url,
    resolve_hostname,
    safe_fetch,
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
    if not ctx.confirm_authorization(url):
        return None
    ctx.console.print("[cyan][*] Checking {} ...[/cyan]".format(url))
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
        ctx.console.print("[red][!] Error: {}[/red]".format(exc))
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
ADMIN_CLASSIFICATIONS = (
    "CONFIRMED CANDIDATE", "REDIRECT", "LOGIN PAGE", "ACCESS RESTRICTED",
    "NOT FOUND", "SOFT-404", "INCONCLUSIVE",
)

#: Findings a human should review; counted in ``extra["found"]``.
ADMIN_ACTIONABLE = frozenset({"CONFIRMED CANDIDATE", "LOGIN PAGE", "ACCESS RESTRICTED"})

#: URL path segments that mark a login page.
_LOGIN_PATH_MARKERS = ("login", "signin", "sign-in", "sign_in", "logon", "auth", "authenticate")

#: Markers of a login form in a response body.
_PASSWORD_MARKERS = ('type="password"', "type='password'", 'name="password"', "name='password'")


def _is_login_segment(segment: str) -> bool:
    """Return True when one URL path segment looks like a login page."""
    seg = segment.lower()
    if seg in _LOGIN_PATH_MARKERS:
        return True
    if seg.startswith(("login-", "login_", "signin-", "signin_", "auth-")):
        return True
    return "login" in seg or "signin" in seg or "sign-in" in seg or "sign_in" in seg


def _looks_like_login_page(path: str, body: bytes) -> bool:
    """True when a 200 response is a login form, not an admin dashboard.

    Both halves must hold: the path must be a login path and the body
    must contain a password field. The word "login" alone in the body
    does not count — an admin dashboard may say "Admin Login".
    """
    segments = [seg for seg in (path or "/").lower().split("/") if seg]
    if not any(_is_login_segment(seg) for seg in segments):
        return False
    text = (body or b"").decode("utf-8", errors="ignore").lower()
    return any(marker in text for marker in _PASSWORD_MARKERS)


def _normalize_host(netloc: str) -> str:
    """Lowercase a netloc and drop a default port, for same-host checks."""
    host = (netloc or "").lower()
    if host.endswith(":80") or host.endswith(":443"):
        host = host.rsplit(":", 1)[0]
    return host


def _redirect_destination_kind(base_url: str, location: Optional[str]) -> tuple[str, str]:
    """Classify a redirect destination without fetching it.

    Returns ``(kind, resolved_url)`` where kind is "missing" (no usable
    Location header), "external" (a different host than the authorized
    target — must not be followed), "homepage", "login" or "internal"
    (same host, neither homepage nor login — safe to follow).
    """
    if not location or not location.strip():
        return "missing", ""
    resolved = urljoin(base_url + "/", location.strip())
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
) -> tuple[str, str]:
    """Classify a non-redirect response against the soft-404 baseline.

    Returns ``(classification, note)``. A status code alone never
    confirms an admin panel: a 200 must also differ from the baseline
    soft-404 page, and a login form is reported as a login page.
    """
    baseline_status, baseline_length, baseline_fp = baseline
    if is_soft_404(baseline_status, baseline_length, baseline_fp, status, length, fingerprint):
        return "SOFT-404", "matches the baseline soft-404 page"
    if status == 200:
        if _looks_like_login_page(final_path, body):
            return "LOGIN PAGE", "login form"
        return "CONFIRMED CANDIDATE", "differs from the baseline soft-404 page"
    if status in (401, 403):
        return "ACCESS RESTRICTED", "HTTP {} - the server refuses access".format(status)
    if status == 404:
        return "NOT FOUND", "HTTP 404"
    return "INCONCLUSIVE", "HTTP {} - unexpected status".format(status)


def run_admin_finder(ctx: ToolContext) -> Optional[ToolResult]:
    """[10] Find admin panels: soft-404 filtering plus redirect verification.

    A 301/302/303/307/308 is never a confirmed panel — the redirect
    destination is inspected, followed only while it stays on the
    authorized target's host, and the final response is compared with
    the baseline soft-404 page.
    """
    raw = ctx.target or ctx.ask("\n[?] Enter target site URL: ", key="target")
    base_url = normalize_url(raw)
    if not base_url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    base_url = base_url.rstrip("/")
    if not ctx.confirm_authorization(base_url):
        return None
    session = get_session(timeout=ctx.timeout)
    allow_private = bool(ctx.options.get("allow_private", False))
    random_path = "/isf-random-" + secrets.token_hex(4)
    try:
        baseline = safe_fetch(
            session, base_url + random_path, timeout=ctx.timeout,
            allow_private=allow_private, follow_redirects=False,
        )
        baseline_status = baseline.status_code
        baseline_length = len(baseline.content or b"")
        baseline_fp = _fingerprint(baseline.content or b"")
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] Blocked by SSRF protection: {}[/red]".format(exc))
        return None
    except requests.RequestException:
        ctx.console.print("[red][!] Could not reach the target site.[/red]")
        return None
    ctx.console.print(
        "[cyan][*] Baseline soft-404: HTTP {} ({} bytes). Probing {} paths ...[/cyan]".format(
            baseline_status, baseline_length, len(ADMIN_PATHS))
    )

    baseline_info = (baseline_status, baseline_length, baseline_fp)

    def _follow_redirect(path: str, status: int, location: Optional[str]) -> dict[str, str]:
        """Resolve one redirect chain, staying on the target host.

        External, homepage and login destinations are reported without
        being fetched. A redirect is never a confirmed panel.
        """
        kind, resolved = _redirect_destination_kind(base_url, location)
        if kind == "missing":
            return {"path": path, "status": str(status), "classification": "INCONCLUSIVE",
                    "detail": "redirect with no Location header"}
        if kind == "external":
            return {"path": path, "status": str(status), "classification": "REDIRECT",
                    "detail": "redirects to {} (outside the target host - not followed)".format(resolved)}
        if kind == "homepage":
            return {"path": path, "status": str(status), "classification": "REDIRECT",
                    "detail": "redirects to the homepage"}
        if kind == "login":
            return {"path": path, "status": str(status), "classification": "LOGIN PAGE",
                    "detail": "redirects to login page {}".format(resolved)}
        # Same-host redirect: follow hop by hop, re-checking every hop.
        current_url = resolved
        current_status = status
        for _hop in range(MAX_REDIRECTS):
            try:
                hop = safe_fetch(
                    session, current_url, timeout=5,
                    allow_private=allow_private, follow_redirects=False,
                )
            except (SSRFBlockedError, requests.RequestException):
                return {"path": path, "status": str(current_status), "classification": "INCONCLUSIVE",
                        "detail": "redirect target {} could not be fetched".format(current_url)}
            hop_status = hop.status_code
            hop_body = hop.content or b""
            hop_location = hop.headers.get("Location") if hop.headers else None
            if hop_status not in REDIRECT_STATUSES:
                classification, note = _classify_final_response(
                    hop_status, len(hop_body), _fingerprint(hop_body), hop_body,
                    urlparse(current_url).path or "/", baseline_info)
                return {"path": path, "status": str(hop_status), "classification": classification,
                        "detail": "{} (final URL {})".format(note, current_url),
                        "final_url": current_url}
            kind, resolved = _redirect_destination_kind(base_url, hop_location)
            if kind == "missing":
                return {"path": path, "status": str(hop_status), "classification": "INCONCLUSIVE",
                        "detail": "redirect chain ends without a Location header"}
            if kind == "external":
                return {"path": path, "status": str(hop_status), "classification": "REDIRECT",
                        "detail": "redirect chain leaves the target host to {} (not followed)".format(resolved)}
            if kind == "homepage":
                return {"path": path, "status": str(hop_status), "classification": "REDIRECT",
                        "detail": "redirect chain ends at the homepage"}
            if kind == "login":
                return {"path": path, "status": str(hop_status), "classification": "LOGIN PAGE",
                        "detail": "redirect chain ends at login page {}".format(resolved)}
            current_url = resolved
            current_status = hop_status
        return {"path": path, "status": str(current_status), "classification": "INCONCLUSIVE",
                "detail": "redirect chain longer than {} hops".format(MAX_REDIRECTS)}

    def _probe(path: str) -> dict[str, str]:
        """Probe one admin path and classify the result."""
        try:
            response = safe_fetch(
                session, base_url + path, timeout=5,
                allow_private=allow_private, follow_redirects=False,
            )
        except (SSRFBlockedError, requests.RequestException):
            return {"path": path, "status": "", "classification": "INCONCLUSIVE",
                    "detail": "request failed or was blocked"}
        status = response.status_code
        body = response.content or b""
        if status in REDIRECT_STATUSES:
            location = response.headers.get("Location") if response.headers else None
            return _follow_redirect(path, status, location)
        classification, note = _classify_final_response(
            status, len(body), _fingerprint(body), body, path, baseline_info)
        return {"path": path, "status": str(status), "classification": classification,
                "detail": note, "final_url": base_url + path}

    counts = {name: 0 for name in ADMIN_CLASSIFICATIONS}
    results: list[dict[str, str]] = []
    checked = 0
    with ThreadPoolExecutor(max_workers=10) as pool:
        for item in pool.map(_probe, ADMIN_PATHS):
            checked += 1
            counts[item["classification"]] += 1
            results.append(item)
            classification = item["classification"]
            status = item["status"] or "?"
            if classification == "CONFIRMED CANDIDATE":
                ctx.console.print("[green][+] CONFIRMED CANDIDATE[/green] {}  (HTTP {})".format(item["path"], status))
            elif classification == "LOGIN PAGE":
                ctx.console.print("[yellow][+] LOGIN PAGE[/yellow] {}  (HTTP {}) - {}".format(item["path"], status, item["detail"]))
            elif classification == "ACCESS RESTRICTED":
                ctx.console.print("[yellow][+] ACCESS RESTRICTED[/yellow] {}  (HTTP {})".format(item["path"], status))
            elif classification == "REDIRECT":
                ctx.console.print("[dim]      REDIRECT      {}  (HTTP {}) - {}[/dim]".format(item["path"], status, item["detail"]))
            elif classification == "SOFT-404":
                ctx.console.print("[dim]      soft-404      {}  (HTTP {})[/dim]".format(item["path"], status))
            elif classification == "INCONCLUSIVE":
                ctx.console.print("[dim]      inconclusive  {}  (HTTP {}) - {}[/dim]".format(item["path"], status, item["detail"]))
            else:
                ctx.console.print("[dim]      not found     {}  (HTTP {})[/dim]".format(item["path"], status))
    actionable = counts["CONFIRMED CANDIDATE"] + counts["LOGIN PAGE"] + counts["ACCESS RESTRICTED"]
    summary = (
        "Admin panel scan: {} confirmed candidate(s), {} login page(s), {} access restricted, "
        "{} redirect(s), {} soft-404, {} not found, {} inconclusive ({} paths checked). "
        "A redirect is never a confirmed panel.".format(
            counts["CONFIRMED CANDIDATE"], counts["LOGIN PAGE"], counts["ACCESS RESTRICTED"],
            counts["REDIRECT"], counts["SOFT-404"], counts["NOT FOUND"],
            counts["INCONCLUSIVE"], checked)
    )
    rows = ([{"label": "Baseline soft-404", "value": "HTTP {} ({} bytes)".format(baseline_status, baseline_length)}]
            + [{"label": item["path"],
                "value": "HTTP {} - {}: {}".format(item["status"] or "?", item["classification"], item["detail"])}
               for item in results])
    return ToolResult("admin-finder", "Admin Panel Finder", base_url, rows, summary,
                      {"found": actionable, "checked": checked,
                       "confirmed": counts["CONFIRMED CANDIDATE"],
                       "login": counts["LOGIN PAGE"],
                       "restricted": counts["ACCESS RESTRICTED"],
                       "redirects": counts["REDIRECT"],
                       "soft_404": counts["SOFT-404"],
                       "not_found": counts["NOT FOUND"],
                       "inconclusive": counts["INCONCLUSIVE"]})


#: Per-subdomain states reported by the subdomain finder. "DNS
#: Resolved" means the name has validated A/AAAA records — it is NOT
#: proof of a live website; only "HTTP/HTTPS Reachable" (opt-in
#: --http-check probe) says a web server answered.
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
    domain = normalize_domain(raw)
    if not domain:
        ctx.console.print("[red][!] No domain entered.[/red]")
        return None
    if not ctx.confirm_authorization(domain):
        return None
    session = get_session(timeout=ctx.timeout)
    allow_private = bool(ctx.options.get("allow_private", False))
    http_check = bool(ctx.options.get("http_check", False))

    # --- Passive source: crt.sh certificate transparency logs ---
    ctx.console.print("[cyan][*] Querying crt.sh for {} ...[/cyan]".format(domain))
    crtsh_names, crtsh_status, crtsh_detail = _query_crtsh(
        session, domain, ctx.timeout, allow_private
    )
    crtsh_set = set(crtsh_names)
    if crtsh_status == "ok":
        ctx.console.print("[cyan][*] crt.sh returned {} subdomains.[/cyan]".format(len(crtsh_names)))
    else:
        ctx.console.print(
            "[yellow][!] crt.sh {} - continuing with wordlist only.[/yellow]".format(crtsh_detail)
        )

    # --- Wildcard DNS detection (IPv4 and IPv6) ---
    wildcard_v4: set[str] = set()
    wildcard_v6: set[str] = set()
    for _ in range(3):
        probe = "isf-wildcard-{}-{}".format(secrets.token_hex(3), domain)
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
                ctx.console.print("[cyan][*] Using custom wordlist: {} ({} words)[/cyan]".format(wordlist_path, len(words)))
        except OSError as exc:
            ctx.console.print("[red][!] Could not read wordlist: {}[/red]".format(exc))
            return None
    wordlist_hosts = {"{}.{}".format(word, domain) for word in words}
    ctx.console.print("[cyan][*] Checking {} subdomains of {} ...[/cyan]".format(len(words), domain))

    # --- DNS validation: A / AAAA (+ CNAME for live hosts) ---
    # Internal entries keep the real source set; rows are rendered
    # from them at the end, so a host found by both sources appears
    # once with source "crt.sh + wordlist".
    found: dict[str, dict[str, object]] = {}
    wordlist_failed = 0
    wildcard_excluded = 0

    def _validate(host: str) -> tuple[str, dict[str, object], list[str], list[str], bool, list[str]]:
        try:
            records = _resolve_records(host, timeout=ctx.timeout)
        except Exception:
            # A single broken resolver answer must never kill the run.
            records = {"a": [], "aaaa": [], "error": "DNS lookup error"}
        live_a, live_aaaa, is_wildcard = _classify_records(records, wildcard_v4, wildcard_v6)
        cnames = _cname_lookup(host, timeout=ctx.timeout) if (live_a or live_aaaa) else []
        return host, records, live_a, live_aaaa, is_wildcard, cnames

    candidates = sorted(crtsh_set | wordlist_hosts)
    with ThreadPoolExecutor(max_workers=ctx.threads) as pool:
        for host, records, live_a, live_aaaa, is_wildcard, cnames in pool.map(_validate, candidates):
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
                row["subdomain"], row["source"]))
        else:
            ctx.console.print("[green][+] FOUND[/green] {}  ->  {}  ({}, {})".format(
                row["subdomain"], row["ip"], row["source"], row["state"]))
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
        "DNS-resolved is not proof of a live website.".format(
            domain, discovered, crtsh_only, wordlist_only, both,
            resolved_count, reachable_count, counts[SUBDOMAIN_STATE_FAILED],
            wildcard_excluded, crtsh_detail, len(words), wordlist_failed,
        )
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
    return dict(item[0] for item in cert.get("subject", [])).get("commonName", "")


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

    For a two-label host the apex is the host itself. Limitation: a
    multi-level public suffix such as ``co.uk`` is not resolved, so
    the apex of ``www.example.co.uk`` is computed as ``example.co.uk``
    (correct here) but the apex of ``a.b.example.co.uk`` comes out as
    ``b.example.co.uk`` instead of ``example.co.uk``. The value is
    shown in the output, never silently assumed.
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
    host: str, timeout: float
) -> tuple[dict, Optional[str], Optional[tuple], bool, str]:
    """Fetch the peer certificate for ``host`` on port 443 with SNI.

    Returns ``(cert, tls_version, cipher, chain_ok, chain_error)``.
    The first attempt uses the default verifying context (system trust
    store, TLS verification ON, ``check_hostname=False`` because the
    hostname is verified separately by ``_match_hostname`` so each
    check can be reported on its own). If the handshake fails only
    because the chain is untrusted or the dates are bad
    (``SSLCertVerificationError``), the connection is retried once
    with a non-verifying context for the sole purpose of reading the
    presented certificate; ``chain_ok`` stays False and the original
    verification error is kept as ``chain_error``. The certificate is
    never reported as trusted on the basis of that second connection.
    Network errors (DNS, refused, timeout) propagate to the caller.
    """
    verify_ctx = ssl.create_default_context()
    verify_ctx.check_hostname = False
    try:
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with verify_ctx.wrap_socket(sock, server_hostname=host) as secure:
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
        with socket.create_connection((host, 443), timeout=timeout) as sock:
            with insecure_ctx.wrap_socket(sock, server_hostname=host) as secure:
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
    host = normalize_domain(raw)
    if not host:
        ctx.console.print("[red][!] No domain entered.[/red]")
        return None
    if not ctx.confirm_authorization(host):
        return None
    ctx.console.print("[cyan][*] Fetching SSL certificate for {} ...[/cyan]".format(host))
    try:
        cert, tls_version, cipher, chain_ok, chain_error = _fetch_certificate(
            host, ctx.timeout
        )
    except socket.gaierror:
        ctx.console.print("[red][!] Could not resolve domain.[/red]")
        return None
    except ConnectionRefusedError:
        ctx.console.print("[red][!] Connection refused - port 443 may be closed.[/red]")
        return None
    except ssl.SSLError as exc:
        ctx.console.print("[red][!] SSL error: {}[/red]".format(exc))
        return None
    except (socket.timeout, OSError) as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(exc))
        return None
    subject = dict(item[0] for item in cert.get("subject", []))
    issuer = dict(item[0] for item in cert.get("issuer", []))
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
    sans = _san_dns_names(cert)
    matched, match_kind, matched_name = _match_hostname(cert, host)
    apex, apex_covered, apex_kind, apex_name = _covers_apex(cert, host)
    if matched:
        hostname_check = "PASS - matches SAN {} ({} match)".format(
            matched_name, match_kind
        )
    else:
        hostname_check = "FAIL - no SAN in this certificate matches {}".format(host)
    if apex_covered:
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
           "Find admin panels: soft-404 filtering and redirect verification (a redirect is never a confirmed panel).",
           run_admin_finder, ["-t/--target"], requires_authorization=True),
    Plugin("subdomain-finder", "Subdomain Finder", "Web Utilities",
           "crt.sh + wordlist subdomains with source attribution, A/AAAA/CNAME validation and wildcard detection. --http-check adds an active HTTP/HTTPS reachability probe.",
           run_subdomain_finder, ["-t/--target", "--wordlist", "--http-check"], requires_authorization=True),
    Plugin("ssl-info", "SSL Certificate Info", "Web Utilities",
           "Validate a certificate: SAN hostname match, apex coverage, dates, trust chain, TLS version and cipher.",
           run_ssl_info, ["-t/--target"], requires_authorization=True),
]
