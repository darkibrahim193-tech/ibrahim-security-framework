"""ISF web plugins: URL scanner, admin finder, subdomain finder, SSL info.

Pure helpers: ``is_soft_404`` (soft-404 comparison for the admin
finder) and ``is_wildcard_ip`` (wildcard-DNS check for the subdomain
finder) are unit-testable without network access.
"""

from __future__ import annotations

import hashlib
import re
import secrets
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Optional
from urllib.parse import quote

import requests

from isf.core.report import ToolResult
from isf.core.utils import (
    SSRFBlockedError,
    get_session,
    normalize_domain,
    normalize_url,
    resolve_host,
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


def run_admin_finder(ctx: ToolContext) -> Optional[ToolResult]:
    """[10] Find admin panels, filtering out soft-404 false positives."""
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

    def _probe(path: str) -> tuple[str, Optional[int], int, str]:
        try:
            response = safe_fetch(
                session, base_url + path, timeout=5,
                allow_private=allow_private, follow_redirects=False,
            )
            body = response.content or b""
            return path, response.status_code, len(body), _fingerprint(body)
        except (SSRFBlockedError, requests.RequestException):
            return path, None, 0, ""

    found: list[dict[str, str]] = []
    checked = 0
    with ThreadPoolExecutor(max_workers=10) as pool:
        for path, status, length, fingerprint in pool.map(_probe, ADMIN_PATHS):
            checked += 1
            if status is None:
                continue
            if status in (200, 301, 302, 401, 403) and not is_soft_404(
                baseline_status, baseline_length, baseline_fp, status, length, fingerprint
            ):
                found.append({"path": path, "status": str(status), "result": "FOUND"})
                ctx.console.print("[green][+] FOUND[/green] {}  (HTTP {})".format(path, status))
            else:
                ctx.console.print("[dim]      not found    {}  (HTTP {})[/dim]".format(path, status))
    summary = "Possible admin panels: {} ({} paths checked, soft-404 filtered).".format(len(found), checked)
    rows = ([{"label": "Baseline soft-404", "value": "HTTP {} ({} bytes)".format(baseline_status, baseline_length)}]
            + [{"label": item["path"], "value": "HTTP {}".format(item["status"])} for item in found])
    return ToolResult("admin-finder", "Admin Panel Finder", base_url, rows, summary,
                      {"found": len(found), "checked": checked})


def run_subdomain_finder(ctx: ToolContext) -> Optional[ToolResult]:
    """[11] Subdomains from crt.sh + wordlist, with wildcard detection."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    domain = normalize_domain(raw)
    if not domain:
        ctx.console.print("[red][!] No domain entered.[/red]")
        return None
    if not ctx.confirm_authorization(domain):
        return None
    session = get_session(timeout=ctx.timeout)
    found: dict[str, dict[str, str]] = {}

    # --- Passive source: crt.sh certificate transparency logs ---
    ctx.console.print("[cyan][*] Querying crt.sh for {} ...[/cyan]".format(domain))
    try:
        response = safe_fetch(
            session,
            "https://crt.sh/?q=%25.{}&output=json".format(quote(domain, safe="")),
            timeout=ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
        if response.status_code == 200:
            for entry in response.json():
                name = str(entry.get("name_value", "")).strip().lower()
                for line in name.splitlines():
                    host = line.strip().lstrip("*.")
                    if host and host.endswith("." + domain):
                        found.setdefault(host, {"subdomain": host, "source": "crt.sh", "ip": ""})
    except SSRFBlockedError as exc:
        ctx.console.print("[yellow][!] crt.sh blocked by SSRF protection ({}) - continuing with wordlist only.[/yellow]".format(exc))
    except (requests.RequestException, ValueError):
        ctx.console.print("[yellow][!] crt.sh unavailable - continuing with wordlist only.[/yellow]")

    # --- Wildcard DNS detection ---
    wildcard_ips: set[str] = set()
    for _ in range(3):
        probe = "isf-wildcard-{}-{}".format(secrets.token_hex(3), domain)
        ip = resolve_host(probe)
        if ip:
            wildcard_ips.add(ip)
    if wildcard_ips:
        ctx.console.print(
            "[yellow][!] Wildcard DNS detected ({} resolves to {}). "
            "Wordlist hits will be verified against it.[/yellow]".format(domain, ", ".join(sorted(wildcard_ips)))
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
    ctx.console.print("[cyan][*] Checking {} subdomains of {} ...[/cyan]".format(len(words), domain))

    def _resolve(word: str) -> tuple[str, Optional[str]]:
        host = "{}.{}".format(word, domain)
        return host, resolve_host(host)

    with ThreadPoolExecutor(max_workers=ctx.threads) as pool:
        for host, ip in pool.map(_resolve, words):
            if ip and not is_wildcard_ip(ip, wildcard_ips):
                entry = found.setdefault(host, {"subdomain": host, "source": "wordlist", "ip": ip})
                entry["ip"] = ip
                if entry["source"] == "crt.sh":
                    entry["source"] = "crt.sh + wordlist"
    rows = [found[key] for key in sorted(found)]
    for row in rows:
        ctx.console.print("[green][+] FOUND[/green] {}  ->  {}".format(row["subdomain"], row["ip"] or "no IP (crt.sh only)"))
    summary = "Live subdomains: {} (crt.sh + wordlist, duplicates removed).".format(len(rows))
    return ToolResult("subdomain-finder", "Subdomain Finder", domain, rows, summary,
                      {"wildcard": sorted(wildcard_ips)})


def run_ssl_info(ctx: ToolContext) -> Optional[ToolResult]:
    """[12] Fetch a website's SSL certificate details and expiry date."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    host = normalize_domain(raw)
    if not host:
        ctx.console.print("[red][!] No domain entered.[/red]")
        return None
    if not ctx.confirm_authorization(host):
        return None
    ctx.console.print("[cyan][*] Fetching SSL certificate for {} ...[/cyan]".format(host))
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=ctx.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                cert = secure_sock.getpeercert()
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
    try:
        # parsedate_to_datetime understands English month names
        # regardless of the system locale (strptime %b does not).
        expiry = parsedate_to_datetime(cert["notAfter"])
        if expiry.tzinfo is None:
            expiry = expiry.replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
    except (KeyError, ValueError, TypeError):
        days_left = -1
    if days_left < 0:
        validity = "Certificate EXPIRED {} day(s) ago!".format(-days_left)
    elif days_left <= 30:
        validity = "Expires soon: {} day(s) left.".format(days_left)
    else:
        validity = "Valid for {} more day(s).".format(days_left)
    sans = cert.get("subjectAltName", [])
    rows = [
        {"label": "Subject", "value": subject.get("commonName", "N/A")},
        {"label": "Issuer", "value": issuer.get("organizationName", issuer.get("commonName", "N/A"))},
        {"label": "Issued on", "value": str(cert.get("notBefore", "N/A"))},
        {"label": "Expires on", "value": str(cert.get("notAfter", "N/A"))},
        {"label": "Validity", "value": validity},
    ]
    if sans:
        rows.append({"label": "Alt names", "value": ", ".join(v for _, v in sans[:10])})
    return ToolResult("ssl-info", "SSL Certificate Info", host, rows,
                      "SSL certificate for {}: {}.".format(host, validity))


PLUGINS = [
    Plugin("url-scan", "URL Scanner", "Web Utilities",
           "Check if a URL is up or down, with status and response time.",
           run_url_scan, ["-t/--target"], requires_authorization=True),
    Plugin("admin-finder", "Admin Panel Finder", "Web Utilities",
           "Find admin panels with soft-404 filtering (fewer false positives).",
           run_admin_finder, ["-t/--target"], requires_authorization=True),
    Plugin("subdomain-finder", "Subdomain Finder", "Web Utilities",
           "crt.sh + wordlist subdomains, wildcard detection, de-duplicated.",
           run_subdomain_finder, ["-t/--target", "--wordlist"], requires_authorization=True),
    Plugin("ssl-info", "SSL Certificate Info", "Web Utilities",
           "Certificate subject, issuer, expiry date and days left.",
           run_ssl_info, ["-t/--target"], requires_authorization=True),
]
