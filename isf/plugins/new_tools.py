"""ISF new tools: WHOIS, Technology Detector, CORS Checker and
Open Redirect Checker.

Pure helpers — ``parse_whois``, ``detect_tech``, ``check_cors`` and
``is_external_redirect`` — are unit-testable without network access.

These tools only test targets the user owns or is authorized to test.
"""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import Optional
from urllib.parse import parse_qsl, urlparse, urlencode

import requests

from isf.core.report import ToolResult
from isf.core.utils import (
    SSRFBlockedError,
    describe_fetch_error,
    get_session,
    is_public_ip,
    normalize_domain,
    normalize_url,
    resolve_hostname,
    safe_fetch,
)
from isf.plugins import Plugin, ToolContext

EVIL_ORIGIN = "https://evil.example.com"
REDIRECT_PARAMS = ("next", "url", "redirect", "return", "continue", "dest", "target")
REDIRECT_PAYLOADS = (
    "//evil.example.com",
    "https://evil.example.com",
    "/%2Fevil.example.com",
    "https://evil.example.com%2f",
    "//evil.example.com%2f",
)

#: Fallback WHOIS servers by TLD (used when the IANA reply carries no
#: usable referral). whois.verisign-grs.com only answers .com/.net.
WHOIS_TLD_SERVERS = {
    "com": "whois.verisign-grs.com",
    "net": "whois.verisign-grs.com",
    "org": "whois.pir.org",
    "info": "whois.afilias.net",
    "biz": "whois.biz",
    "io": "whois.nic.io",
    "co": "whois.nic.co",
    "ai": "whois.nic.ai",
    "app": "whois.nic.google",
    "dev": "whois.nic.google",
    "me": "whois.nic.me",
    "tv": "whois.nic.tv",
    "cc": "whois.nic.cc",
    "xyz": "whois.nic.xyz",
    "online": "whois.nic.online",
    "site": "whois.nic.site",
    "top": "whois.nic.top",
    "club": "whois.nic.club",
    "us": "whois.nic.us",
    "uk": "whois.nic.uk",
    "de": "whois.denic.de",
    "fr": "whois.nic.fr",
    "in": "whois.registry.in",
    "bd": "whois.nic.bd",
}

_WHOIS_SERVER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*[A-Za-z0-9]$")


def _valid_whois_server(server: str) -> bool:
    """Return True when a WHOIS referral server is safe to connect to.

    The referral comes from an unauthenticated plaintext IANA reply,
    so it must look like a real public hostname: valid characters
    only, no loopback/private address, and it must resolve to a
    public IP.
    """
    if not server or len(server) > 253 or not _WHOIS_SERVER_RE.match(server):
        return False
    if server.lower() in ("localhost",):
        return False
    try:
        ipaddress.ip_address(server)
        return False  # referrals must be hostnames, not literal IPs
    except ValueError:
        pass
    ips = resolve_hostname(server, timeout=5.0)
    if not ips:
        return False
    return all(is_public_ip(ip) for ip in ips)


# ---------------------------------------------------------------------------
# WHOIS (pure parser + stdlib socket query)
# ---------------------------------------------------------------------------

_WHOIS_FIELDS = (
    ("registrar", re.compile(r"^registrar:\s*(.+)$", re.IGNORECASE | re.MULTILINE)),
    ("creation_date", re.compile(r"^(?:creation date|created):\s*(.+)$", re.IGNORECASE | re.MULTILINE)),
    ("expiry_date", re.compile(r"^(?:registry expiry date|expiry date|paid-till):\s*(.+)$", re.IGNORECASE | re.MULTILINE)),
    ("updated_date", re.compile(r"^updated date:\s*(.+)$", re.IGNORECASE | re.MULTILINE)),
    ("registrant_org", re.compile(r"^registrant organization:\s*(.+)$", re.IGNORECASE | re.MULTILINE)),
)


def parse_whois(text: str) -> dict[str, str]:
    """Parse raw WHOIS text into registrar/dates/name-servers (pure)."""
    result: dict[str, str] = {}
    for key, pattern in _WHOIS_FIELDS:
        match = pattern.search(text or "")
        if match:
            result[key] = match.group(1).strip()
    servers = sorted(set(
        m.strip().lower()
        for m in re.findall(r"^name server:\s*(.+)$", text or "", re.IGNORECASE | re.MULTILINE)
    ))
    if servers:
        result["name_servers"] = ", ".join(servers)
    return result


def _whois_query(server: str, query: str, timeout: int = 10) -> str:
    """Send one raw WHOIS query over TCP port 43 and return the reply."""
    with socket.create_connection((server, 43), timeout=timeout) as sock:
        sock.sendall((query + "\r\n").encode("utf-8", errors="ignore"))
        chunks: list[bytes] = []
        while True:
            data = sock.recv(4096)
            if not data:
                break
            chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="ignore")


def run_whois(ctx: ToolContext) -> Optional[ToolResult]:
    """[09] WHOIS lookup: registrar, creation/expiry dates, name servers."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    domain = normalize_domain(raw)
    if not domain:
        ctx.console.print("[red][!] No domain entered.[/red]")
        return None
    if not ctx.confirm_authorization(domain):
        return None
    ctx.console.print("[cyan][*] Querying WHOIS for {} ...[/cyan]".format(domain))
    try:
        iana_reply = _whois_query("whois.iana.org", domain, timeout=ctx.timeout)
    except (socket.timeout, OSError) as exc:
        ctx.console.print("[red][!] WHOIS query failed: {}[/red]".format(exc))
        return None
    referral = re.search(r"^whois:\s*(\S+)", iana_reply, re.IGNORECASE | re.MULTILINE)
    candidate = referral.group(1).strip().lower() if referral else ""
    if candidate and _valid_whois_server(candidate):
        server = candidate
    else:
        tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
        server = WHOIS_TLD_SERVERS.get(tld, "whois.verisign-grs.com")
        if candidate:
            ctx.console.print(
                "[yellow][!] IANA referral {!r} failed validation - "
                "using {} instead.[/yellow]".format(candidate, server)
            )
    try:
        reply = _whois_query(server, domain, timeout=ctx.timeout)
    except (socket.timeout, OSError) as exc:
        ctx.console.print("[red][!] WHOIS query to {} failed: {}[/red]".format(server, exc))
        return None
    parsed = parse_whois(reply)
    rows = [{"label": "Domain", "value": domain}, {"label": "WHOIS server", "value": server}]
    labels = {
        "registrar": "Registrar", "creation_date": "Created",
        "expiry_date": "Expires", "updated_date": "Updated",
        "registrant_org": "Registrant org", "name_servers": "Name servers",
    }
    for key, label in labels.items():
        if parsed.get(key):
            rows.append({"label": label, "value": parsed[key]})
    if not parsed:
        rows.append({"label": "Result", "value": "No standard fields parsed."})
    # NOTE: the raw WHOIS reply is deliberately NOT stored in reports —
    # it can contain registrant names, emails and addresses (PII).
    return ToolResult("whois", "WHOIS Lookup", domain, rows,
                      "WHOIS for {} via {}.".format(domain, server))


# ---------------------------------------------------------------------------
# Technology Detector (pure detection function)
# ---------------------------------------------------------------------------

TECH_PATTERNS: list[tuple[str, str, str]] = [
    # (technology, where to look, regex)
    ("WordPress", "html", r"wp-content|wp-includes|/wp-json/"),
    ("Joomla", "html", r"joomla|/components/com_"),
    ("Drupal", "html", r"drupal|sites/default/files"),
    ("jQuery", "html", r"jquery(\.min)?\.js|jquery-"),
    ("React", "html", r"react(-dom)?(\.min)?\.js|__REACT|data-reactroot"),
    ("Next.js", "html", r"_next/static|__NEXT_DATA__"),
    ("Vue.js", "html", r"vue(\.min)?\.js|__VUE__"),
    ("Angular", "html", r"angular(\.min)?\.js|ng-version"),
    ("Bootstrap", "html", r"bootstrap(\.min)?\.(css|js)"),
    ("Laravel", "html", r"laravel|_token.*csrf|csrf-token"),
    ("Django", "html", r"csrftoken|django"),
    ("ASP.NET", "header", r"ASP\.NET"),
    ("PHP", "header", r"PHP/"),
    ("Nginx", "header", r"nginx"),
    ("Apache", "header", r"Apache"),
    ("Cloudflare", "header", r"cloudflare"),
    ("Google Analytics", "html", r"googletagmanager|google-analytics|gtag\("),
    ("WordPress", "header", r"wp-"),
]


def detect_tech(headers: dict[str, str], html_text: str) -> list[dict[str, str]]:
    """Detect web technologies from headers + HTML (pure function).

    Returns a list of ``{"technology": ..., "evidence": ...}`` dicts,
    de-duplicated by technology name.
    """
    header_blob = " ".join("{}: {}".format(k, v) for k, v in headers.items())
    found: dict[str, str] = {}
    for name, where, pattern in TECH_PATTERNS:
        blob = header_blob if where == "header" else html_text
        match = re.search(pattern, blob or "", re.IGNORECASE)
        if match:
            found.setdefault(name, match.group(0)[:80])
    return [{"technology": name, "evidence": ev} for name, ev in sorted(found.items())]


def run_tech_detect(ctx: ToolContext) -> Optional[ToolResult]:
    """[14] Detect the technologies a website is built with."""
    raw = ctx.target or ctx.ask("\n[?] Enter website URL: ", key="target")
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    if not ctx.confirm_authorization(url):
        return None
    ctx.console.print("[cyan][*] Fetching {} ...[/cyan]".format(url))
    session = get_session(timeout=ctx.timeout)
    try:
        response = safe_fetch(
            session, url, timeout=ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(describe_fetch_error(exc)))
        return ToolResult(
            "tech-detect", "Technology Detector", url,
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
        ctx.console.print("[red][!] Request failed: {}[/red]".format(exc))
        return None
    headers = dict(response.headers)
    detected = detect_tech(headers, response.text or "")
    rows = [{"label": "URL", "value": response.url}]
    if headers.get("Server"):
        rows.append({"label": "Server header", "value": headers["Server"]})
    if headers.get("X-Powered-By"):
        rows.append({"label": "X-Powered-By", "value": headers["X-Powered-By"]})
    for item in detected:
        rows.append({"label": item["technology"], "value": "evidence: " + item["evidence"]})
    summary = "Detected {} technologie(s) on {}.".format(len(detected), response.url)
    return ToolResult("tech-detect", "Technology Detector", url, rows, summary)


# ---------------------------------------------------------------------------
# CORS Misconfiguration Checker (pure verdict function)
# ---------------------------------------------------------------------------

def check_cors(allow_origin: Optional[str], allow_credentials: Optional[str], origin: str) -> tuple[str, str]:
    """Judge a CORS response (pure function).

    Returns ``(verdict, explanation)`` where verdict is one of
    VULNERABLE / RISKY / SAFE.
    """
    acao = (allow_origin or "").strip()
    acac = (allow_credentials or "").strip().lower()
    if not acao:
        return "SAFE", "No Access-Control-Allow-Origin header - browser blocks cross-origin reads."
    acao_lower = acao.lower()
    origin_lower = origin.lower()
    if acao_lower == "null":
        return "RISKY", "Allow-Origin is 'null' - sandboxed/redirected pages can read responses."
    if acao_lower == "*" and acac == "true":
        return "VULNERABLE", "Wildcard origin (*) WITH credentials allowed - any site can read responses with the victim's cookies."
    if acao_lower == origin_lower and acac == "true":
        return "VULNERABLE", "Origin is reflected AND credentials are allowed - any site can read responses with the victim's cookies."
    if acao_lower == origin_lower:
        return "RISKY", "Origin is reflected (no credentials). Data may leak to any site that tricks a user into visiting it."
    if acao_lower == "*":
        return "RISKY", "Wildcard origin (*) without credentials - public data readable cross-origin, but cookies are not sent."
    return "SAFE", "Origin '{}' is not allowed (server returned '{}').".format(origin, acao)


def run_cors_check(ctx: ToolContext) -> Optional[ToolResult]:
    """[15] Check for CORS misconfiguration (reflected origin / wildcard)."""
    raw = ctx.target or ctx.ask("\n[?] Enter target URL (only sites you own or may test): ", key="target")
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    if not ctx.confirm_authorization(url):
        return None
    ctx.console.print(
        "[yellow][!] Only test targets you own or are authorized to test.[/yellow]"
    )
    session = get_session(timeout=ctx.timeout)
    try:
        response = safe_fetch(
            session, url, headers={"Origin": EVIL_ORIGIN}, timeout=ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(describe_fetch_error(exc)))
        return ToolResult(
            "cors-check", "CORS Misconfiguration Checker", url,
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
        ctx.console.print("[red][!] Request failed: {}[/red]".format(exc))
        return None
    acao = response.headers.get("Access-Control-Allow-Origin")
    acac = response.headers.get("Access-Control-Allow-Credentials")
    verdict, explanation = check_cors(acao, acac, EVIL_ORIGIN)
    rows = [
        {"label": "URL", "value": response.url},
        {"label": "Test Origin", "value": EVIL_ORIGIN},
        {"label": "Allow-Origin", "value": acao or "(not present)"},
        {"label": "Allow-Credentials", "value": acac or "(not present)"},
        {"label": "Verdict", "value": verdict},
        {"label": "Explanation", "value": explanation},
    ]
    return ToolResult("cors-check", "CORS Misconfiguration Checker", url, rows,
                      "CORS verdict: {}. {}".format(verdict, explanation))


# ---------------------------------------------------------------------------
# Open Redirect Checker (pure redirect check)
# ---------------------------------------------------------------------------

def is_external_redirect(location: Optional[str], target_host: str) -> bool:
    """Return True when a Location header points to another host (pure).

    Compares hostnames (not raw netlocs), so ``user:pass@evil.com``
    userinfo tricks are caught, and handles scheme-relative (``//``)
    and schemeless (``https:evil.com``) locations.
    """
    if not location:
        return False
    location = location.strip()
    target = (target_host or "").strip().lower()
    # Strip a port from the target host for comparison.
    if ":" in target and not target.startswith("["):
        target = target.split(":", 1)[0]
    parsed = urlparse(location)
    host = (parsed.hostname or "").lower()
    if parsed.scheme in ("http", "https") and host:
        return host != target
    if location.startswith("//"):
        host = (urlparse("https:" + location).hostname or "").lower()
        return bool(host) and host != target
    if parsed.scheme in ("http", "https") and not parsed.netloc:
        # e.g. "https:evil.example.com" — no "//", host sits in the path.
        first = parsed.path.split("/")[0].lower()
        if "." in first and " " not in first:
            return first != target
    return False


def run_open_redirect(ctx: ToolContext) -> Optional[ToolResult]:
    """[16] Test common redirect parameters for open-redirect flaws."""
    raw = ctx.target or ctx.ask("\n[?] Enter target URL (only sites you own or may test): ", key="target")
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    if not ctx.confirm_authorization(url):
        return None
    ctx.console.print(
        "[yellow][!] Only test targets you own or are authorized to test.[/yellow]"
    )
    parsed = urlparse(url)
    target_host = parsed.netloc
    session = get_session(timeout=ctx.timeout)
    allow_private = bool(ctx.options.get("allow_private", False))
    rows: list[dict[str, str]] = []
    vulnerable = 0
    tested = 0
    for param in REDIRECT_PARAMS:
        for payload in REDIRECT_PAYLOADS:
            query = dict(parse_qsl(parsed.query))
            query[param] = payload
            test_url = parsed._replace(query=urlencode(query)).geturl()
            tested += 1
            try:
                response = safe_fetch(
                    session, test_url, timeout=ctx.timeout,
                    allow_private=allow_private, follow_redirects=False,
                )
            except SSRFBlockedError:
                continue
            except requests.RequestException:
                continue
            location = response.headers.get("Location")
            if response.status_code in (301, 302, 303, 307, 308) and is_external_redirect(location, target_host):
                vulnerable += 1
                rows.append({
                    "parameter": param,
                    "payload": payload,
                    "result": "VULNERABLE -> {}".format(location),
                })
                ctx.console.print(
                    "[red][!] VULNERABLE[/red] ?{}={} -> {}".format(param, payload, location)
                )
    summary = "Open redirect: {}/{} payloads redirected to an external host.".format(vulnerable, tested)
    if vulnerable:
        summary += " This site may allow attackers to redirect users to malicious pages."
    else:
        summary += " No open redirect found on the tested parameters."
    return ToolResult("open-redirect", "Open Redirect Checker", url, rows, summary,
                      {"tested": tested, "vulnerable": vulnerable})


PLUGINS = [
    Plugin("whois", "WHOIS Lookup", "OSINT",
           "Registrar, creation/expiry dates and name servers for a domain.",
           run_whois, ["-t/--target"], requires_authorization=True),
    Plugin("tech-detect", "Technology Detector", "Web Utilities",
           "Detect CMS, frameworks and servers from headers and HTML.",
           run_tech_detect, ["-t/--target"], requires_authorization=True),
    Plugin("cors-check", "CORS Misconfiguration Checker", "Web Utilities",
           "Test for reflected-origin / wildcard CORS misconfiguration.",
           run_cors_check, ["-t/--target"], requires_authorization=True),
    Plugin("open-redirect", "Open Redirect Checker", "Web Utilities",
           "Test common redirect parameters for open-redirect flaws.",
           run_open_redirect, ["-t/--target"], requires_authorization=True),
]
