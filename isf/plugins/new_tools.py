"""ISF new tools: WHOIS, Technology Detector, CORS Checker and
Open Redirect Checker.

Pure helpers — ``parse_whois``, ``detect_tech``, ``check_cors`` and
``is_external_redirect`` — are unit-testable without network access.

These tools only test targets the user owns or is authorized to test.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import time
from typing import Optional
from urllib.parse import parse_qsl, urljoin, urlparse, urlencode

import requests

from isf.core.dns_engine import query_dns
from isf.core.report import ToolResult, make_finding
from isf.core.utils import (
    escape_markup,
    is_public_ip,
    SSRFBlockedError,
    describe_fetch_error,
    get_session,
    normalize_url,
    resolve_and_validate_host,
    safe_fetch,
    safe_options,
    validate_domain,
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


class WhoisLookupError(OSError):
    """Classified WHOIS failure.

    ``status`` is one of DNS_FAILURE, CONNECT_TIMEOUT,
    CONNECTION_REFUSED, EMPTY_RESPONSE, NOT_FOUND or
    SERVER_UNAVAILABLE, so a
    DNS problem is never reported as a server problem (or the
    reverse). Subclasses OSError so existing handlers keep working.
    """

    def __init__(self, status, message, server="", attempts=0):
        super().__init__(message)
        self.status = status
        self.server = server
        self.attempts = attempts


#: Validated WHOIS server addresses, filled by _valid_whois_server
#: and consumed by _whois_query so a referral is resolved once.
_WHOIS_IP_CACHE: dict = {}


def _resolve_whois_ips(server: str, timeout: float = 10.0) -> list:
    """Resolve a WHOIS server to validated public IPs (pinned).

    The system resolver is tried first; when it cannot resolve the
    name (NetHunter rootless without /etc/resolv.conf) or a declared
    scope would refuse the fixed WHOIS infrastructure host, the
    shared DNS engine resolves it through the public fallback
    resolvers instead. Every address must be public — a private
    answer blocks the connection exactly as before.
    """
    cached = _WHOIS_IP_CACHE.pop(server, None)
    if cached:
        return list(cached)
    try:
        _host, ips = resolve_and_validate_host(
            server, timeout=min(5.0, max(1.0, float(timeout))))
        return list(ips)
    except SSRFBlockedError as exc:
        code = str(getattr(exc, "code", ""))
        if code not in ("DNS_RESOLUTION_FAILED", "SCOPE_BLOCKED"):
            raise
    ips = []
    for rtype in ("A", "AAAA"):
        result = query_dns(server, rtype, timeout=max(2.0, float(timeout)))
        for value in result.values:
            if value not in ips:
                ips.append(value)
    if not ips:
        raise WhoisLookupError(
            "DNS_FAILURE",
            "Could not resolve WHOIS server {!r}.".format(server),
            server=server)
    bad = [ip for ip in ips if not is_public_ip(ip)]
    if bad:
        raise SSRFBlockedError(
            "WHOIS server {!r} resolves to a non-public address ({})."
            .format(server, ", ".join(bad)))
    return ips


def _valid_whois_server(server: str) -> bool:
    """Return True when a WHOIS referral server is safe to connect to.

    The referral comes from an unauthenticated plaintext IANA reply,
    so it must look like a real public hostname: valid characters
    only, no loopback/private address, and it must resolve to a
    public IP. The validated addresses are cached for the query
    that follows, so the name is resolved exactly once.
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
    try:
        ips = _resolve_whois_ips(server)
    except Exception:
        return False
    if ips:
        _WHOIS_IP_CACHE[server] = list(ips)
    return bool(ips)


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


#: Registry replies that mean "no such registration" (unregistered
#: domain or unknown TLD), as opposed to a registered record or a
#: server failure. Anchored to reply lines so a registered record
#: that merely mentions the words elsewhere is not misread.
_WHOIS_NOT_FOUND_RES = tuple(re.compile(pattern, re.IGNORECASE | re.MULTILINE)
                             for pattern in (
    r"^\s*no match for\b",
    r"^\s*no match\b.*\b(domain|object|record)\b",
    r"^\s*(domain( name)?|object|record)?\s*not found\.?\s*$",
    r"^\s*no entries found\b",
    r"^\s*no data found\b",
    r"^\s*no object found\b",
    r"this query returned 0 objects",
    r"^\s*status:\s*free\s*$",
    r"^\s*domain status:\s*free\s*$",
    r"no whois server is known for this kind of object",
    r"^\s*not registered\.?\s*$",
    r"^\s*domain (is )?not registered\b",
))


def whois_not_found(text: str) -> bool:
    """True when a WHOIS reply says no registration exists (pure).

    A reply carrying real registration fields (registrar or a
    creation date) is a registered record even if some other line
    matches a no-match phrase.
    """
    fields = parse_whois(text or "")
    if fields.get("registrar") or fields.get("creation_date"):
        return False
    return any(pattern.search(text or "")
               for pattern in _WHOIS_NOT_FOUND_RES)


#: WHOIS replies are small text records; anything larger is cut.
WHOIS_MAX_BYTES = 262_144


def _whois_query(server: str, query: str, timeout: int = 10,
                 retries: int = 1) -> str:
    """Send one raw WHOIS query over TCP port 43 and return the reply.

    The server name is validated and resolved exactly once and the
    connection is pinned to a validated public address, so a
    referral (or a changed DNS answer) can never redirect the query
    to a private address. The query must already be a validated
    domain — a CR/LF in it would inject a second query line, so it
    is refused here as well. The reply is capped and the whole
    exchange has a wall-clock deadline, so a slow or endless reply
    cannot hang or exhaust the tool. Failures raise
    ``WhoisLookupError`` with a classified status; a timeout or a
    reset connection is retried once with backoff.
    """
    if not query or any(ch in query for ch in "\r\n \t"):
        raise ValueError("Invalid WHOIS query.")
    ips = _resolve_whois_ips(server, timeout=timeout)
    attempts = 0
    last_error = None
    for round_index in range(max(0, int(retries)) + 1):
        if round_index:
            time.sleep(min(0.3 * (2 ** (round_index - 1)), 1.0))
        deadline = time.monotonic() + max(1, timeout) * 2
        sock = None
        connect_error = None
        for ip in ips:
            attempts += 1
            try:
                sock = socket.create_connection((ip, 43), timeout=timeout)
                break
            except ConnectionRefusedError:
                connect_error = WhoisLookupError(
                    "CONNECTION_REFUSED",
                    "WHOIS server {} refused the connection.".format(server),
                    server=server, attempts=attempts)
                last_error = connect_error
            except (socket.timeout, TimeoutError):
                connect_error = WhoisLookupError(
                    "CONNECT_TIMEOUT",
                    "Connection to WHOIS server {} timed out.".format(server),
                    server=server, attempts=attempts)
                last_error = connect_error
            except OSError as exc:
                connect_error = WhoisLookupError(
                    "SERVER_UNAVAILABLE",
                    "WHOIS server {} unavailable: {}".format(server, exc),
                    server=server, attempts=attempts)
                last_error = connect_error
        if sock is None:
            # Retry only timeouts; a refusal is a clear answer.
            if (connect_error is not None
                    and connect_error.status == "CONNECT_TIMEOUT"
                    and round_index < retries):
                continue
            raise last_error
        try:
            with sock:
                sock.sendall((query + "\r\n").encode("ascii", errors="ignore"))
                chunks: list[bytes] = []
                total = 0
                while total < WHOIS_MAX_BYTES:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    sock.settimeout(max(0.1, min(float(timeout), remaining)))
                    data = sock.recv(min(4096, WHOIS_MAX_BYTES - total))
                    if not data:
                        break
                    chunks.append(data)
                    total += len(data)
        except (socket.timeout, TimeoutError):
            last_error = WhoisLookupError(
                "CONNECT_TIMEOUT",
                "WHOIS server {} timed out while replying.".format(server),
                server=server, attempts=attempts)
            if round_index < retries:
                continue
            raise last_error
        except OSError as exc:
            last_error = WhoisLookupError(
                "SERVER_UNAVAILABLE",
                "WHOIS server {} unavailable: {}".format(server, exc),
                server=server, attempts=attempts)
            if round_index < retries:
                continue
            raise last_error
        reply = b"".join(chunks).decode("utf-8", errors="ignore")
        if not reply.strip():
            raise WhoisLookupError(
                "EMPTY_RESPONSE",
                "WHOIS server {} returned an empty response.".format(server),
                server=server, attempts=attempts)
        return reply
    raise last_error  # pragma: no cover - loop always returns/raises


def _tld_whois_server(domain: str) -> str:
    tld = domain.rsplit(".", 1)[-1].lower() if "." in domain else ""
    return WHOIS_TLD_SERVERS.get(tld, "whois.verisign-grs.com")


def whois_lookup(domain: str, timeout: int = 10) -> dict:
    """Full WHOIS lookup with IANA referral and TLD fallback.

    Returns ``{server, reply, status, servers_tried, error,
    reply_sha256, reply_bytes}``; ``status`` is SUCCESS, NOT_FOUND
    (the registry answered: no such registration) or a classified
    failure. When the IANA bootstrap query
    fails for any reason, the known TLD server is queried directly
    instead of giving up. One validated registrar referral from the
    registry reply is followed when present. The raw reply is
    returned to the caller for parsing only — reports store its
    SHA-256 and byte count, never the reply itself.
    """
    servers_tried = []
    iana_error = ""
    referral_rejected = ""
    server = ""
    try:
        servers_tried.append("whois.iana.org")
        iana_reply = _whois_query("whois.iana.org", domain, timeout=timeout)
        referral = re.search(r"^whois:\s*(\S+)", iana_reply,
                             re.IGNORECASE | re.MULTILINE)
        candidate = referral.group(1).strip().lower() if referral else ""
        if candidate and _valid_whois_server(candidate):
            server = candidate
        elif candidate:
            referral_rejected = candidate
    except (WhoisLookupError, OSError, ValueError) as exc:
        iana_error = "{}: {}".format(
            getattr(exc, "status", type(exc).__name__), exc)
    if not server:
        server = _tld_whois_server(domain)
    reply = None
    last_error = None
    for candidate_server in [server, _tld_whois_server(domain)]:
        if candidate_server in servers_tried and reply is not None:
            continue
        if servers_tried and candidate_server == servers_tried[-1] \
                and last_error is not None:
            continue
        servers_tried.append(candidate_server)
        try:
            reply = _whois_query(candidate_server, domain, timeout=timeout)
            server = candidate_server
            last_error = None
            break
        except (WhoisLookupError, OSError, ValueError) as exc:
            last_error = exc
            reply = None
    if reply is None:
        status = getattr(last_error, "status", "SERVER_UNAVAILABLE")
        return {
            "server": server, "reply": "", "status": status,
            "servers_tried": servers_tried,
            "error": "{}: {}".format(status, last_error),
            "iana_error": iana_error,
            "referral_rejected": referral_rejected,
            "reply_sha256": "", "reply_bytes": 0,
        }
    # Follow one validated registrar referral (thin registries).
    # A no-match reply is a final answer, never a referral source.
    registrar = None if whois_not_found(reply) else re.search(
        r"^registrar whois server:\s*(\S+)", reply,
        re.IGNORECASE | re.MULTILINE)
    if registrar:
        candidate = registrar.group(1).strip().lower().rstrip(".")
        if candidate and candidate != server \
                and _valid_whois_server(candidate):
            servers_tried.append(candidate)
            try:
                registrar_reply = _whois_query(
                    candidate, domain, timeout=timeout)
                if parse_whois(registrar_reply):
                    reply = registrar_reply
                    server = candidate
            except (WhoisLookupError, OSError, ValueError):
                pass  # registry reply already in hand
    encoded = reply.encode("utf-8", errors="ignore")
    not_found = whois_not_found(reply)
    return {
        "server": server, "reply": reply,
        "status": "NOT_FOUND" if not_found else "SUCCESS",
        "servers_tried": servers_tried,
        "error": ("No matching registration found for {}."
                  .format(domain) if not_found else ""),
        "iana_error": iana_error,
        "referral_rejected": referral_rejected,
        "reply_sha256": hashlib.sha256(encoded).hexdigest(),
        "reply_bytes": len(encoded),
    }


def run_whois(ctx: ToolContext) -> Optional[ToolResult]:
    """[09] WHOIS lookup: registrar, creation/expiry dates, name servers."""
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    try:
        domain = validate_domain(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return None
    if not ctx.require_authorization(domain):
        return None
    ctx.console.print("[cyan][*] Querying WHOIS for {} ...[/cyan]".format(escape_markup(domain)))
    outcome = whois_lookup(domain, timeout=ctx.timeout)
    server = outcome["server"]
    if outcome.get("referral_rejected"):
        ctx.console.print(
            "[yellow][!] IANA referral {!r} failed validation - "
            "using {} instead.[/yellow]".format(
                outcome["referral_rejected"], server))
    if outcome["status"] == "NOT_FOUND":
        return ToolResult(
            "whois", "WHOIS Lookup", domain,
            [{"label": "Domain", "value": domain},
             {"label": "WHOIS server", "value": server},
             {"label": "Status", "value": "NOT_FOUND"},
             {"label": "Result",
              "value": "No matching registration found."}],
            "WHOIS for {} via {}: NOT_FOUND - no matching "
            "registration found.".format(domain, server),
            {"server": server, "status": "NOT_FOUND",
             "servers_tried": outcome["servers_tried"],
             "reply_sha256": outcome["reply_sha256"],
             "reply_bytes": outcome["reply_bytes"],
             "fields": {}})
    if outcome["status"] != "SUCCESS":
        ctx.console.print("[red][!] WHOIS query failed ({}): {}[/red]".format(
            escape_markup(outcome["status"]),
            escape_markup(outcome["error"])))
        return ToolResult(
            "whois", "WHOIS Lookup", domain,
            [{"label": "Domain", "value": domain},
             {"label": "WHOIS server", "value": server},
             {"label": "Status", "value": outcome["status"]},
             {"label": "Error", "value": outcome["error"]}],
            "WHOIS for {} failed: {}.".format(domain, outcome["status"]),
            {"server": server, "status": outcome["status"],
             "servers_tried": outcome["servers_tried"],
             "error": outcome["error"]})
    reply = outcome["reply"]
    parsed = parse_whois(reply)
    rows = [{"label": "Domain", "value": domain},
            {"label": "WHOIS server", "value": server},
            {"label": "Status", "value": "SUCCESS"}]
    labels = {
        "registrar": "Registrar", "creation_date": "Created",
        "expiry_date": "Expires", "updated_date": "Updated",
        "registrant_org": "Registrant org", "name_servers": "Name servers",
    }
    for key, label in labels.items():
        if parsed.get(key):
            rows.append({"label": label, "value": parsed[key]})
    if not parsed:
        rows.append({"label": "Result",
                     "value": "No standard fields parsed."})
    # NOTE: the raw WHOIS reply is deliberately NOT stored in reports —
    # it can contain registrant names, emails and addresses (PII).
    # Only its SHA-256 and byte count are kept as evidence.
    return ToolResult(
        "whois", "WHOIS Lookup", domain, rows,
        "WHOIS for {} via {}.".format(domain, server),
        {"server": server, "status": "SUCCESS",
         "servers_tried": outcome["servers_tried"],
         "reply_sha256": outcome["reply_sha256"],
         "reply_bytes": outcome["reply_bytes"],
         "fields": parsed})


# ---------------------------------------------------------------------------
# Technology Detector (evidence-based detection)
# ---------------------------------------------------------------------------
#
# Every technology in TECH_CATALOG is judged only from evidence found
# in the fetched response: response headers, HTML, JavaScript
# resources / inline scripts, cookies and the final URL. Each rule
# is one independent signal with a weight. A single strong signal
# (a Server header, a framework asset path, a tag-manager loader)
# confirms a technology; a single weak signal (a bare technology
# word in page text, a generic cookie) only makes it POSSIBLE with
# "insufficient evidence" recorded, never CONFIRMED. Independent
# signals combine, so two medium signals can confirm together.
# Versions are reported only when reliable metadata carries them
# (a versioned header, a generator meta tag, a versioned asset
# filename); an asset ``?ver=`` value is labelled estimated, and a
# version is never guessed from a fingerprint alone. Google Tag
# Manager and Google Analytics have separate rules: neither one is
# evidence for the other.

def _rule(source, pattern, weight, label, header=None,
          version_type=None):
    """One detection signal (see TECH_CATALOG)."""
    return {"source": source, "pattern": pattern, "weight": weight,
            "label": label, "header": header,
            "version_type": version_type}


_VER = r"(?P<version>\d+\.\d+(?:\.\d+)?)"

#: Ordered catalog: technology -> (category, [signal rules]).
TECH_CATALOG: dict = {
    # --- Web servers -------------------------------------------------
    "Nginx": ("Web Server", [
        _rule("header", r"\bnginx(?:/" + _VER + r")?", 85,
              "Server header signature", header="Server",
              version_type="exact"),
        _rule("HTML", r"nginx/" + _VER, 70,
              "Versioned nginx signature in page", version_type="exact"),
        _rule("HTML", r"Welcome to nginx", 70, "nginx default page"),
    ]),
    "Apache": ("Web Server", [
        _rule("header", r"\bApache(?:/" + _VER + r")?", 85,
              "Server header signature", header="Server",
              version_type="exact"),
        _rule("HTML", r"Apache(?:/" + _VER + r")? Server at", 70,
              "Apache server signature in page", version_type="exact"),
    ]),
    "LiteSpeed": ("Web Server", [
        _rule("header", r"LiteSpeed(?:/" + _VER + r")?", 85,
              "Server header signature", header="Server",
              version_type="exact"),
        _rule("header", r"litespeed", 80, "LiteSpeed header",
              header="X-LiteSpeed-Cache"),
        _rule("HTML", r"\bLiteSpeed\b", 45, "LiteSpeed mentioned in page"),
    ]),
    "IIS": ("Web Server", [
        _rule("header", r"Microsoft-IIS(?:/" + _VER + r")?", 85,
              "Server header signature", header="Server",
              version_type="exact"),
        _rule("HTML", r"iisstart\.htm|Internet Information Services", 70,
              "IIS default page signature"),
    ]),
    "Caddy": ("Web Server", [
        _rule("header", r"\bCaddy\b", 85, "Server header signature",
              header="Server"),
        _rule("header", r"\bCaddy\b", 75, "Caddy Via header",
              header="Via"),
    ]),
    # --- CDN / WAF ---------------------------------------------------
    "Cloudflare": ("CDN / WAF", [
        _rule("header", r".+", 90, "CF-Ray header present",
              header="CF-Ray"),
        _rule("header", r"cloudflare", 85, "Server header signature",
              header="Server"),
        _rule("header", r".+", 85, "CF-Cache-Status header present",
              header="CF-Cache-Status"),
        _rule("cookie", r"__cf_bm|_cfuvid|cf_clearance", 80,
              "Cloudflare cookie"),
        _rule("HTML", r"/cdn-cgi/", 75, "Cloudflare /cdn-cgi/ path"),
        _rule("JS", r"challenges\.cloudflare\.com", 80,
              "Cloudflare challenge script"),
    ]),
    "CloudFront": ("CDN / WAF", [
        _rule("header", r".+", 90, "X-Amz-Cf-Id header present",
              header="X-Amz-Cf-Id"),
        _rule("header", r"cloudfront", 85, "CloudFront Via/Server header"),
        _rule("HTML", r"[a-z0-9]+\.cloudfront\.net", 70,
              "CloudFront distribution host in page"),
    ]),
    "Fastly": ("CDN / WAF", [
        _rule("header", r"fastly", 85, "Fastly header"),
        _rule("header", r"cache-[a-z0-9-]+", 60,
              "Fastly-style cache node header", header="X-Served-By"),
        _rule("HTML", r"[a-z0-9.-]+\.fastly\.net", 70,
              "Fastly host in page"),
    ]),
    "Akamai": ("CDN / WAF", [
        _rule("header", r"AkamaiGHost|akamai", 85, "Akamai header"),
        _rule("cookie", r"ak_bmsc|bm_sz|_abck", 75, "Akamai cookie"),
        _rule("HTML", r"akamaized\.net|akamaihd\.net", 75,
              "Akamai host in page"),
    ]),
    "BunnyCDN": ("CDN / WAF", [
        _rule("header", r"BunnyCDN|bunny", 90, "BunnyCDN header"),
        _rule("header", r".+", 85, "CDN-PullZone header present",
              header="CDN-PullZone"),
        _rule("HTML", r"[a-z0-9.-]+\.b-cdn\.net", 75,
              "BunnyCDN host in page"),
    ]),
    "Sucuri": ("CDN / WAF", [
        _rule("header", r"sucuri", 90, "Sucuri header"),
        _rule("HTML", r"[a-z0-9.-]+\.sucuri\.net", 70,
              "Sucuri host in page"),
        _rule("HTML", r"\bSucuri\b", 45, "Sucuri mentioned in page"),
    ]),
    # --- Frontend frameworks -----------------------------------------
    "Next.js": ("Frontend Framework", [
        _rule("HTML", r"/_next/static/", 85, "Next.js static asset path"),
        _rule("HTML", r"__NEXT_DATA__", 85, "Next.js data script"),
        _rule("header", r"Next\.js", 85, "Next.js powered-by header",
              header="X-Powered-By"),
        _rule("header", r".+", 80, "X-Nextjs-Cache header present",
              header="X-Nextjs-Cache"),
    ]),
    "React": ("Frontend Framework", [
        _rule("JS", r"react(?:-dom)?@" + _VER, 85,
              "Versioned React package URL", version_type="exact"),
        _rule("JS", r"react(?:-dom)?(?:\.production|\.development)?"
                    r"(?:\.min)?\.js", 75, "React script file"),
        _rule("HTML", r"data-reactroot|data-reactid", 80,
              "React root attribute"),
        _rule("JS", r"__REACT_DEVTOOLS_GLOBAL_HOOK__", 70,
              "React DevTools hook"),
    ]),
    "Vue.js": ("Frontend Framework", [
        _rule("JS", r"vue@" + _VER, 85, "Versioned Vue package URL",
              version_type="exact"),
        _rule("JS", r"vue(?:\.global|\.runtime(?:\.esm-browser)?)?"
                    r"(?:\.min)?\.js", 75, "Vue script file"),
        _rule("JS", r"__VUE__", 80, "Vue global marker"),
        _rule("HTML", r"\sdata-v-[0-9a-f]{8}\b", 65,
              "Vue scoped-style attribute"),
    ]),
    "Angular": ("Frontend Framework", [
        _rule("HTML", r'ng-version="' + _VER + r'"', 90,
              "Angular ng-version attribute", version_type="exact"),
        _rule("JS", r"angular@" + _VER, 85,
              "Versioned Angular package URL", version_type="exact"),
        _rule("JS", r"angular(?:\.min)?\.js", 75, "Angular script file"),
        _rule("HTML", r"\bng-app\b|\bng-controller\b", 65,
              "Angular directive attribute"),
    ]),
    "Nuxt": ("Frontend Framework", [
        _rule("HTML", r"/_nuxt/", 85, "Nuxt asset path"),
        _rule("HTML", r"__NUXT__", 85, "Nuxt data script"),
        _rule("header", r"Nuxt", 80, "Nuxt powered-by header",
              header="X-Powered-By"),
    ]),
    "Svelte": ("Frontend Framework", [
        _rule("JS", r"svelte@" + _VER, 85,
              "Versioned Svelte package URL", version_type="exact"),
        _rule("HTML", r"__SVELTEKIT|/_app/immutable/", 80,
              "SvelteKit asset/data marker"),
        _rule("HTML", r'class="[^"]*\bsvelte-[0-9a-z]{6,}\b', 60,
              "Svelte scoped class"),
    ]),
    "Astro": ("Frontend Framework", [
        _rule("HTML", r'content="Astro v' + _VER + r'"', 90,
              "Astro generator meta tag", version_type="exact"),
        _rule("HTML", r"/_astro/", 85, "Astro asset path"),
        _rule("HTML", r"<astro-island\b", 85, "Astro island element"),
    ]),
    # --- Backend ------------------------------------------------------
    "Node.js": ("Backend", [
        _rule("header", r"\bNode(?:\.js)?(?:/" + _VER + r")?", 80,
              "Node.js header signature", version_type="exact"),
        _rule("cookie", r"connect\.sid", 60, "Node session cookie"),
    ]),
    "PHP": ("Backend", [
        _rule("header", r"PHP/" + _VER, 90, "PHP version header",
              version_type="exact"),
        _rule("header", r"\bPHP\b", 80, "PHP powered-by header",
              header="X-Powered-By"),
        _rule("cookie", r"PHPSESSID", 80, "PHP session cookie"),
        _rule("URL", r"\.php(?:[/?#]|$)", 55, ".php URL"),
        _rule("HTML", r'href="[^"]*\.php(?:[?#"]|$)', 55,
              ".php link in page"),
    ]),
    "Django": ("Backend", [
        _rule("HTML", r"csrfmiddlewaretoken", 75,
              "Django CSRF form field"),
        _rule("cookie", r"csrftoken", 60, "CSRF token cookie"),
        _rule("header", r"WSGIServer", 65, "Python WSGI server header",
              header="Server"),
        _rule("HTML", r"/static/admin/(?:css|js)/", 60,
              "Django admin static path"),
        _rule("HTML", r"\bDjango\b", 45, "Django mentioned in page"),
    ]),
    "Flask": ("Backend", [
        _rule("header", r"Werkzeug", 85,
              "Werkzeug server header (Flask stack)", header="Server"),
        _rule("HTML", r"\bFlask\b", 45, "Flask mentioned in page"),
    ]),
    "Laravel": ("Backend", [
        _rule("cookie", r"laravel_session", 85, "Laravel session cookie"),
        _rule("HTML", r"/livewire/", 70, "Livewire asset path"),
        _rule("cookie", r"XSRF-TOKEN", 60, "XSRF token cookie"),
        _rule("HTML", r'name="csrf-token"', 55, "CSRF token meta tag"),
        _rule("HTML", r"\bLaravel\b", 45, "Laravel mentioned in page"),
    ]),
    "Express": ("Backend", [
        _rule("header", r"\bExpress\b", 90, "Express powered-by header",
              header="X-Powered-By"),
        _rule("cookie", r"connect\.sid", 65, "Express session cookie"),
    ]),
    "ASP.NET": ("Backend", [
        _rule("header", r"ASP\.NET", 85, "ASP.NET powered-by header",
              header="X-Powered-By"),
        _rule("header", _VER, 90, "X-AspNet-Version header",
              header="X-AspNet-Version", version_type="exact"),
        _rule("cookie", r"ASP\.NET_SessionId|\.AspNetCore\.", 85,
              "ASP.NET session cookie"),
        _rule("HTML", r"__VIEWSTATE", 80, "ASP.NET view-state field"),
        _rule("URL", r"\.aspx(?:[/?#]|$)", 65, ".aspx URL"),
    ]),
    # --- CMS / commerce ----------------------------------------------
    "WordPress": ("CMS", [
        _rule("HTML", r'content="WordPress ' + _VER + r'"', 90,
              "WordPress generator meta tag", version_type="exact"),
        _rule("header", r"api\.w\.org", 85, "WordPress REST API link",
              header="Link"),
        _rule("HTML", r"wp-content\b", 80, "wp-content asset path"),
        _rule("HTML", r"wp-includes\b[^\"' ?]*(?:\?ver=" + _VER + r")?",
              80, "wp-includes asset path", version_type="estimated"),
        _rule("HTML", r"/wp-json/", 80, "WordPress REST API path"),
        _rule("cookie", r"wordpress_logged_in|wp-settings-", 85,
              "WordPress cookie"),
    ]),
    "Drupal": ("CMS", [
        _rule("HTML", r'content="Drupal ' + _VER + r'"', 90,
              "Drupal generator meta tag", version_type="exact"),
        _rule("header", r"Drupal", 90, "Drupal generator header",
              header="X-Generator"),
        _rule("HTML", r"drupalSettings|/core/misc/drupal\.js", 85,
              "Drupal settings/script marker"),
        _rule("HTML", r"sites/default/files", 80,
              "Drupal files path"),
        _rule("HTML", r"\bDrupal\b", 45, "Drupal mentioned in page"),
    ]),
    "Joomla": ("CMS", [
        _rule("HTML", r'content="Joomla!?(?: - Open Source Content'
                      r' Management)? ' + _VER + r'"', 90,
              "Joomla generator meta tag", version_type="exact"),
        _rule("HTML", r"/components/com_", 75, "Joomla component path"),
        _rule("HTML", r"/media/(?:jui|system)/", 70,
              "Joomla media path"),
        _rule("HTML", r"\bJoomla\b", 45, "Joomla mentioned in page"),
    ]),
    "Ghost": ("CMS", [
        _rule("HTML", r'content="Ghost ' + _VER + r'"', 90,
              "Ghost generator meta tag", version_type="exact"),
        _rule("HTML", r"/ghost/api/", 80, "Ghost API path"),
        _rule("header", r"ghost", 80, "Ghost header"),
        _rule("HTML", r"\bGhost\b", 45, "Ghost mentioned in page"),
    ]),
    "Shopify": ("CMS", [
        _rule("header", r"shopify", 90, "Shopify header"),
        _rule("HTML", r"cdn\.shopify\.com", 85, "Shopify CDN host"),
        _rule("JS", r"Shopify\.theme|Shopify\.shop", 85,
              "Shopify theme object"),
        _rule("cookie", r"_shopify_[a-z]+", 80, "Shopify cookie"),
        _rule("HTML", r"[a-z0-9-]+\.myshopify\.com", 75,
              "myshopify.com host in page"),
    ]),
    # --- Analytics (each judged on its own evidence only) ------------
    "Google Tag Manager": ("Analytics", [
        _rule("JS", r"googletagmanager\.com/gtm\.js\?id=GTM-[A-Z0-9]+",
              95, "GTM loader script"),
        _rule("HTML", r"googletagmanager\.com/ns\.html\?id=GTM-[A-Z0-9]+",
              90, "GTM noscript iframe"),
        _rule("HTML", r"\bGTM-[A-Z0-9]{4,}\b", 65,
              "GTM container ID in page"),
    ]),
    "Google Analytics": ("Analytics", [
        _rule("JS", r"googletagmanager\.com/gtag/js\?id=(?:G|UA)-"
                    r"[A-Z0-9-]+", 95, "GA gtag.js loader"),
        _rule("JS", r"google-analytics\.com/(?:analytics|ga)\.js", 90,
              "GA analytics script"),
        _rule("JS", r"gtag\(\s*['\"]config['\"]\s*,\s*['\"](?:G|UA)-"
                    r"[A-Z0-9-]+['\"]", 90, "GA gtag config call"),
        _rule("cookie", r"_ga\b|_gid\b|_gat\b", 75, "GA cookie"),
        _rule("JS", r"\bgtag\(", 55, "gtag() call"),
    ]),
    "Matomo": ("Analytics", [
        _rule("JS", r"(?:matomo|piwik)\.js", 85, "Matomo script file"),
        _rule("JS", r"_paq\.push", 80, "Matomo _paq queue"),
        _rule("HTML", r"(?:matomo|piwik)\.php", 85,
              "Matomo tracker endpoint"),
        _rule("cookie", r"_pk_id|_pk_ses", 75, "Matomo cookie"),
    ]),
    "Plausible": ("Analytics", [
        _rule("JS", r"plausible\.io/js/[a-z0-9.-]*\.js", 90,
              "Plausible script"),
        _rule("HTML", r'data-domain="[^"]+"[^>]*plausible|plausible'
                      r'[^>]*data-domain=', 80,
              "Plausible data-domain tag"),
        _rule("JS", r"\bplausible\(", 60, "plausible() call"),
    ]),
    "Microsoft Clarity": ("Analytics", [
        _rule("JS", r"clarity\.ms/tag/[a-z0-9]+", 95,
              "Clarity tag script"),
        _rule("cookie", r"_clck|_clsk", 80, "Clarity cookie"),
        _rule("JS", r"\bclarity\(", 60, "clarity() call"),
    ]),
    # --- Libraries (kept from the original detector) ------------------
    "jQuery": ("JavaScript Library", [
        _rule("JS", r"jquery-" + _VER + r"(?:\.min)?\.js", 85,
              "Versioned jQuery file", version_type="exact"),
        _rule("JS", r"jquery(?:\.min)?\.js", 75, "jQuery script file"),
        _rule("JS", r"jquery@" + _VER, 85,
              "Versioned jQuery package URL", version_type="exact"),
    ]),
    "Bootstrap": ("CSS Framework", [
        _rule("HTML", r"bootstrap@" + _VER, 85,
              "Versioned Bootstrap package URL", version_type="exact"),
        _rule("HTML", r"bootstrap(?:\.bundle)?(?:\.min)?\.(?:css|js)",
              75, "Bootstrap asset file"),
    ]),
}

#: Legacy flat view of the catalog, kept for existing importers:
#: (technology, where to look, regex) tuples.
TECH_PATTERNS: list = [
    (name, "header" if rule["source"] == "header" else "html",
     rule["pattern"])
    for name, (_category, rules) in TECH_CATALOG.items()
    for rule in rules
]

#: Categories where two confirmed technologies are worth flagging as
#: conflicting evidence (a proxy in front of an origin server can
#: explain both, so both stay reported with the conflict noted).
_EXCLUSIVE_CATEGORIES = ("Web Server", "CMS")

_RESOURCE_ATTR_RE = re.compile(
    r"<(script|link|img|iframe|a|form)\b[^>]*?"
    r"(?:src|href|action)\s*=\s*[\"']([^\"']+)[\"']",
    re.IGNORECASE)
_INLINE_SCRIPT_RE = re.compile(
    r"<script\b(?![^>]*\bsrc=)[^>]*>(.*?)</script>",
    re.IGNORECASE | re.DOTALL)


def _confidence_band(confidence: int) -> str:
    if confidence >= 80:
        return "High"
    if confidence >= 55:
        return "Medium"
    return "Low"


def _resource_path(value: str) -> str:
    """Path part of a resource URL (query dropped for display)."""
    try:
        parsed = urlparse(value or "")
    except ValueError:
        return (value or "")[:120]
    return (parsed.path or value or "")[:160]


def _tech_contexts(headers, html_text, url, cookies):
    """Split a response into searchable evidence contexts.

    Returns a dict source -> [(resource, text)] where source is one
    of header / HTML / JS / cookie / URL. Script resources and
    inline scripts are JS; other tags are HTML; the full page is
    also searched as HTML so markers outside attributes are found.
    """
    headers = headers or {}
    html_text = html_text or ""
    header_items = [(str(k), "{}: {}".format(k, v))
                    for k, v in headers.items()]
    cookie_texts = []
    for name, value in headers.items():
        if str(name).lower() == "set-cookie":
            cookie_texts.append(("Set-Cookie", str(value)))
    if isinstance(cookies, dict):
        cookie_texts.extend(
            (str(k), "{}={}".format(k, v)) for k, v in cookies.items())
    elif isinstance(cookies, (list, tuple)):
        cookie_texts.extend(("cookie", str(c)) for c in cookies)
    elif cookies:
        cookie_texts.append(("cookie", str(cookies)))
    js_items = []
    html_items = []
    for tag, value in _RESOURCE_ATTR_RE.findall(html_text):
        if tag.lower() == "script":
            js_items.append((_resource_path(value), value))
        else:
            html_items.append((_resource_path(value), value))
    for body in _INLINE_SCRIPT_RE.findall(html_text):
        js_items.append(("inline script", body))
    final_path = _resource_path(url) if url else "/"
    html_items.append((final_path or "/", html_text))
    return {
        "header": header_items,
        "HTML": html_items,
        "JS": js_items,
        "cookie": cookie_texts,
        "URL": [(_resource_path(url) or "/", url or "")] if url else [],
    }


def _match_rule(rule, contexts):
    """Best evidence item for one rule, or None (may raise on a
    broken rule; the caller isolates that failure)."""
    pattern = re.compile(rule["pattern"], re.IGNORECASE)
    source = rule["source"]
    items = contexts.get(source, [])
    if source == "header" and rule.get("header"):
        wanted = rule["header"].lower()
        items = [(r, t) for r, t in items if r.lower() == wanted]
    for resource, text in items:
        if not text:
            continue
        match = pattern.search(text)
        if not match:
            continue
        evidence = match.group(0).strip()
        if source == "header":
            # Exact header evidence, e.g. "Server: nginx/1.24.0".
            evidence = text.strip()[:160]
        elif source == "cookie":
            # Cookie name only: values are session material and are
            # never copied into reports.
            name = text.split("=", 1)[0].strip().split(";")[0].strip()
            evidence = "{} cookie present".format(name or evidence)
        else:
            evidence = evidence[:160]
        version = ""
        if rule.get("version_type") and "version" in pattern.groupindex:
            version = (match.group("version") or "").strip()
        return {
            "source": source,
            "evidence": evidence,
            "resource": resource,
            "signal": rule["label"],
            "weight": int(rule["weight"]),
            "version": version,
            "version_type": rule.get("version_type") or "",
        }
    return None


def _judge_technology(name, category, evidence_items, rule_errors):
    """Turn collected evidence into one structured technology row."""
    # De-duplicate identical evidence; repeated fingerprints of the
    # same kind never inflate confidence.
    seen = set()
    unique = []
    for item in evidence_items:
        key = (item["source"], item["evidence"].lower(),
               item["resource"])
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda item: -item["weight"])
    # Overlapping evidence is one signal, not two: a GTM loader URL
    # also contains the bare GTM container ID, and a script URL in
    # the page also appears in the full HTML. Keep the strongest.
    kept = []
    for item in unique:
        text = item["evidence"].lower()
        if any(text in other["evidence"].lower()
               or other["evidence"].lower() in text for other in kept):
            continue
        kept.append(item)
    unique = kept
    conflicts = []
    if not unique:
        status = "ERROR" if rule_errors else "NOT DETECTED"
        return {
            "technology": name, "category": category, "status": status,
            "confidence": 0, "confidence_band": "Low",
            "version": "", "version_type": "none",
            "version_evidence": "", "evidence": [],
            "evidence_summary": ("Detection rule error: {}"
                                 .format(rule_errors[0])
                                 if rule_errors else
                                 "No matching evidence found."),
            "conflicts": conflicts, "errors": list(rule_errors),
            "reason": ("A detection rule failed; this technology "
                       "could not be checked." if rule_errors else
                       "No evidence in headers, HTML, JS, cookies "
                       "or URL."),
        }
    # Independent signals combine (noisy-or), capped at 98.
    miss = 1.0
    for item in unique:
        miss *= 1.0 - min(item["weight"], 98) / 100.0
    confidence = int(round(100 * (1.0 - miss)))
    confidence = min(confidence, 98)
    strongest = unique[0]["weight"]
    # Version: exact metadata wins over an estimated asset version;
    # conflicting exact versions are reported, never silently merged.
    exact = [(i["version"], i) for i in unique
             if i["version"] and i["version_type"] == "exact"]
    estimated = [(i["version"], i) for i in unique
                 if i["version"] and i["version_type"] == "estimated"]
    version, version_type, version_evidence = "", "none", ""
    if exact:
        version, item = exact[0]
        version_type = "exact"
        version_evidence = item["evidence"]
        others = sorted({v for v, _i in exact if v != version})
        if others:
            conflicts.append(
                "Conflicting exact versions in evidence: {} vs {}."
                .format(version, ", ".join(others)))
            confidence = max(0, confidence - 10)
    elif estimated:
        version, item = estimated[0]
        version_type = "estimated"
        version_evidence = item["evidence"]
    if confidence >= 70 and strongest >= 60:
        status = "CONFIRMED"
        reason = "{} independent signal(s); strongest weight {}.".format(
            len(unique), strongest)
    else:
        status = "POSSIBLE"
        reason = ("Insufficient evidence to confirm: {} signal(s), "
                  "strongest weight {}.".format(len(unique), strongest))
    summary = "; ".join(
        "{} [{}: {}]".format(i["evidence"], i["source"], i["resource"])
        for i in unique)
    return {
        "technology": name, "category": category, "status": status,
        "confidence": confidence,
        "confidence_band": _confidence_band(confidence),
        "version": version, "version_type": version_type,
        "version_evidence": version_evidence,
        "evidence": unique, "evidence_summary": summary,
        "conflicts": conflicts, "errors": list(rule_errors),
        "reason": reason,
    }


def analyze_technologies(headers=None, html_text="", url="",
                         cookies=None, fetch_error="") -> dict:
    """Evidence-based technology analysis of one response (pure).

    Returns ``{"technologies": [...], "counts": {...},
    "unknown_signals": [...], "rule_errors": [...]}`` with one entry
    per catalog technology: category, status (CONFIRMED / POSSIBLE /
    NOT DETECTED / ERROR), confidence 0-100 with a High/Medium/Low
    band, exact evidence with its source and resource path, and a
    version only when reliable metadata carries one (``version_type``
    exact vs estimated). With ``fetch_error`` set every technology is
    ERROR, because nothing could be checked. One broken rule never
    stops the rest of the catalog.
    """
    if fetch_error:
        technologies = [
            _judge_technology(name, category, [], [fetch_error])
            for name, (category, _rules) in TECH_CATALOG.items()
        ]
        return {"technologies": technologies,
                "counts": _tech_counts(technologies),
                "unknown_signals": [], "rule_errors": []}
    contexts = _tech_contexts(headers, html_text, url, cookies)
    technologies = []
    rule_errors = []
    for name, (category, rules) in TECH_CATALOG.items():
        evidence_items = []
        errors = []
        for rule in rules:
            try:
                item = _match_rule(rule, contexts)
            except Exception as exc:  # one bad rule must not crash us
                message = "{} rule {!r} failed: {}".format(
                    name, rule.get("label", "?"), exc)
                errors.append(message)
                rule_errors.append(message)
                continue
            if item:
                evidence_items.append(item)
        technologies.append(
            _judge_technology(name, category, evidence_items, errors))
    # Conflicting evidence inside exclusive categories: report both,
    # note the conflict on each, and trim confidence a little.
    for category in _EXCLUSIVE_CATEGORIES:
        confirmed = [t for t in technologies
                     if t["category"] == category
                     and t["status"] == "CONFIRMED"]
        if len(confirmed) > 1:
            names = [t["technology"] for t in confirmed]
            for tech in confirmed:
                others = [n for n in names if n != tech["technology"]]
                tech["conflicts"].append(
                    "Also confirmed in {}: {} (for example a proxy in "
                    "front of an origin server).".format(
                        category, ", ".join(others)))
                tech["confidence"] = max(0, tech["confidence"] - 5)
                tech["confidence_band"] = _confidence_band(
                    tech["confidence"])
    return {"technologies": technologies,
            "counts": _tech_counts(technologies),
            "unknown_signals": _unknown_signals(headers, html_text,
                                                technologies),
            "rule_errors": rule_errors}


def _tech_counts(technologies) -> dict:
    counts = {"confirmed": 0, "possible": 0, "not_detected": 0,
              "error": 0, "total_checked": len(technologies)}
    for tech in technologies:
        key = {"CONFIRMED": "confirmed", "POSSIBLE": "possible",
               "NOT DETECTED": "not_detected",
               "ERROR": "error"}[tech["status"]]
        counts[key] += 1
    return counts


def _unknown_signals(headers, html_text, technologies) -> list:
    """Server/generator values no catalog technology explains."""
    unknown = []
    detected = {t["technology"] for t in technologies
                if t["status"] in ("CONFIRMED", "POSSIBLE")}
    headers = headers or {}
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    for header in ("server", "x-powered-by"):
        value = lowered.get(header, "").strip()
        if not value:
            continue
        explained = any(
            value.lower() in item["evidence"].lower()
            or item["evidence"].lower().split(": ", 1)[-1]
            in value.lower()
            for tech in technologies if tech["technology"] in detected
            for item in tech["evidence"] if item["source"] == "header")
        if not explained:
            unknown.append({
                "source": "header",
                "evidence": "{}: {}".format(
                    header.title() if header == "server"
                    else "X-Powered-By", value[:120]),
                "resource": header,
                "note": "No catalog technology matches this value.",
            })
    generator = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']'
        r'([^"\']+)["\']', html_text or "", re.IGNORECASE)
    if generator:
        value = generator.group(1).strip()
        if not any(value.lower() in item["evidence"].lower()
                   for tech in technologies
                   for item in tech["evidence"]):
            unknown.append({
                "source": "HTML",
                "evidence": "meta generator: {}".format(value[:120]),
                "resource": "meta[name=generator]",
                "note": "No catalog technology matches this value.",
            })
    return unknown


def detect_tech(headers: dict, html_text: str, url: str = "",
                cookies=None) -> list:
    """Detect web technologies from headers + HTML (pure function).

    Back-compatible view of :func:`analyze_technologies`: only
    CONFIRMED and POSSIBLE technologies are returned (an empty
    response returns ``[]``), each as ``{"technology", "evidence",
    "confidence", ...}`` with category, status, confidence band,
    version detail and the full evidence list attached. Confidence
    reflects evidence strength: a header signature scores 85, a bare
    technology word in page text scores 45 and stays POSSIBLE.
    """
    analysis = analyze_technologies(headers, html_text, url=url,
                                    cookies=cookies)
    found = []
    for tech in analysis["technologies"]:
        if tech["status"] not in ("CONFIRMED", "POSSIBLE"):
            continue
        entry = dict(tech)
        entry["evidence_items"] = tech["evidence"]
        entry["evidence"] = (tech["evidence"][0]["evidence"]
                             if tech["evidence"] else "")
        found.append(entry)
    found.sort(key=lambda item: item["technology"])
    return found


#: Passive configuration observations are reported separately from
#: any vulnerability claim: a disclosed version or a missing header
#: is a configuration observation, not proof of a vulnerability.
_SECURITY_HEADERS = (
    "Content-Security-Policy", "Strict-Transport-Security",
    "X-Content-Type-Options", "Referrer-Policy", "X-Frame-Options",
)
_DEBUG_MARKERS = (
    (r"DEBUG\s*=\s*True", "Django DEBUG setting in page"),
    (r"Werkzeug Debugger|werkzeug\.debug", "Werkzeug debugger page"),
    (r"Ignition|Whoops, looks like something went wrong",
     "Laravel error/debug page"),
    (r"X-Debug|Symfony Profiler|_profiler/", "Debug profiler marker"),
)


def _security_observations(headers, html_text, url="") -> list:
    """Passive observations (findings) for one response."""
    headers = headers or {}
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    findings = []
    for header in ("Server", "X-Powered-By", "X-AspNet-Version"):
        value = lowered.get(header.lower(), "")
        if re.search(r"\d+\.\d+", value):
            findings.append(make_finding(
                "Version disclosure in {} header "
                "(configuration observation)".format(header),
                severity="info", confidence=95,
                evidence="{}: {}".format(header, value[:160]),
                remediation="Consider removing version numbers from "
                            "response headers.",
                status="configuration"))
    is_https = (url or "").lower().startswith("https://")
    for header in _SECURITY_HEADERS:
        if header == "Strict-Transport-Security" and not is_https:
            continue
        if header.lower() not in lowered:
            if header == "X-Frame-Options" and "frame-ancestors" in \
                    lowered.get("content-security-policy", "").lower():
                continue
            findings.append(make_finding(
                "Missing {} header (configuration observation)"
                .format(header),
                severity="info", confidence=95,
                evidence="The response carries no {} header.".format(
                    header),
                remediation="Add a {} header suited to the site."
                            .format(header),
                status="configuration"))
    for pattern, label in _DEBUG_MARKERS:
        match = re.search(pattern, html_text or "", re.IGNORECASE)
        if match:
            findings.append(make_finding(
                "Debug metadata in response "
                "(configuration observation)",
                severity="low", confidence=80,
                evidence="{}: {}".format(label, match.group(0)[:120]),
                remediation="Disable debug output on the public site.",
                status="configuration"))
    generator = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']'
        r'([^"\']+)["\']', html_text or "", re.IGNORECASE)
    if generator and re.search(r"\d+\.\d+", generator.group(1)):
        findings.append(make_finding(
            "Version disclosure in generator meta tag "
            "(configuration observation)",
            severity="info", confidence=95,
            evidence="meta generator: {}".format(
                generator.group(1).strip()[:160]),
            remediation="Consider removing the generator meta tag.",
            status="configuration"))
    return findings


def _classify_fetch_error(exc) -> tuple:
    """(error_class, message) for a tech-detect fetch failure."""
    code = str(getattr(exc, "code", "") or "")
    if code == "DNS_RESOLUTION_FAILED":
        return "DNS_FAILURE", describe_fetch_error(exc)
    if code == "MALFORMED_URL":
        return "INVALID_URL", describe_fetch_error(exc)
    if code == "REDIRECT_BLOCKED":
        return "REDIRECT_BLOCKED", describe_fetch_error(exc)
    if isinstance(exc, SSRFBlockedError):
        return "BLOCKED", describe_fetch_error(exc)
    if isinstance(exc, requests.exceptions.SSLError):
        return "TLS_FAILURE", "TLS/SSL failure: {}".format(exc)
    if isinstance(exc, requests.exceptions.Timeout):
        return "TIMEOUT", "Request timed out: {}".format(exc)
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "REDIRECT_BLOCKED", "Too many redirects: {}".format(exc)
    if isinstance(exc, requests.exceptions.InvalidURL):
        return "INVALID_URL", "Invalid URL: {}".format(exc)
    if isinstance(exc, requests.exceptions.ConnectionError):
        text = str(exc).lower()
        if "getaddrinfo" in text or "name or service" in text \
                or "nodename" in text or "temporary failure" in text:
            return "DNS_FAILURE", "DNS resolution failed: {}".format(exc)
        return "CONNECTION_FAILURE", "Connection failed: {}".format(exc)
    return "FETCH_ERROR", "Request failed: {}".format(exc)


def _tech_error_result(url, error_class, message) -> ToolResult:
    analysis = analyze_technologies(fetch_error=message)
    rows = [{"label": "URL", "value": url},
            {"label": "Result",
             "value": "ERROR ({}) - {}".format(error_class, message)}]
    return ToolResult(
        "tech-detect", "Technology Detector", url, rows,
        "Technology detection on {} failed ({}): {}. No technology "
        "could be checked; this is not a clean result.".format(
            url, error_class, message),
        {"status": "ERROR", "error_class": error_class,
         "error": message, "technologies": analysis["technologies"],
         "counts": analysis["counts"], "unknown_signals": [],
         "security_observations": []})


def run_tech_detect(ctx: ToolContext) -> Optional[ToolResult]:
    """[20] Detect the technologies a website is built with.

    Evidence-based: every reported technology carries its category,
    CONFIRMED/POSSIBLE status, confidence with band, exact evidence
    with source and resource path, and a version only when reliable
    metadata provides one. The full catalog (including NOT DETECTED
    entries), summary counts, unknown signals and passive security
    observations ride in ``extra`` so JSON/HTML/TXT/PDF/SARIF/
    evidence reports all carry the same structured data.
    """
    raw = ctx.target or ctx.ask("\n[?] Enter website URL: ", key="target")
    url = normalize_url(raw)
    if not url:
        if raw and str(raw).strip():
            message = "Invalid URL: {!r} could not be parsed.".format(raw)
            ctx.console.print("[red][!] {}[/red]".format(
                escape_markup(message)))
            return _tech_error_result(str(raw).strip(),
                                      "INVALID_URL", message)
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https") \
            or not parsed.hostname:
        message = "Invalid URL: {!r} is not an http(s) URL with a " \
                  "hostname.".format(raw)
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(message)))
        return _tech_error_result(url, "INVALID_URL", message)
    if not ctx.require_authorization(url):
        return None
    ctx.console.print("[cyan][*] Fetching {} ...[/cyan]".format(escape_markup(url)))
    session = get_session(timeout=ctx.timeout)
    response = None
    last_error = None
    # safe_fetch (with the session retry policy) handles timeout,
    # redirect re-validation and IP pinning; one extra attempt here
    # covers a transient timeout/connection failure. TLS, DNS,
    # redirect-block and policy failures are final answers.
    for attempt in range(2):
        try:
            response = safe_fetch(
                session, url, timeout=ctx.timeout,
                allow_private=bool(ctx.options.get("allow_private",
                                                   False)),
            )
            break
        except Exception as exc:  # classified below, never a crash
            last_error = exc
            error_class, _message = _classify_fetch_error(exc)
            if error_class in ("TIMEOUT", "CONNECTION_FAILURE") \
                    and attempt == 0:
                continue
            break
    try:
        session.close()
    except Exception:
        pass
    if response is None:
        error_class, message = _classify_fetch_error(last_error)
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(message)))
        return _tech_error_result(url, error_class, message)
    headers = dict(response.headers)
    final_url = getattr(response, "url", "") or url
    analysis = analyze_technologies(headers, response.text or "",
                                    url=final_url)
    technologies = analysis["technologies"]
    counts = analysis["counts"]
    observations = _security_observations(headers, response.text or "",
                                          url=final_url)
    detected = [t for t in technologies
                if t["status"] in ("CONFIRMED", "POSSIBLE")]
    detected.sort(key=lambda t: (-t["confidence"], t["technology"]))
    rows = []
    for tech in detected:
        version = tech["version"] or "-"
        if tech["version"] and tech["version_type"] == "estimated":
            version = "{} (estimated)".format(version)
        rows.append({
            "Technology": tech["technology"],
            "Category": tech["category"],
            "Status": tech["status"],
            "Version": version,
            "Confidence": "{}/100 ({})".format(
                tech["confidence"], tech["confidence_band"]),
            "Evidence": tech["evidence_summary"],
        })
        ctx.console.print(
            "[green][+] {}[/green] [{}] {} confidence {}/100 ({})"
            " - {}".format(
                escape_markup(tech["technology"]),
                escape_markup(tech["category"]),
                tech["status"], tech["confidence"],
                tech["confidence_band"],
                escape_markup(tech["evidence_summary"][:160])))
    if not rows:
        rows.append({
            "Technology": "Unknown", "Category": "Unknown",
            "Status": "NOT DETECTED", "Version": "-",
            "Confidence": "0/100 (Low)",
            "Evidence": "No catalog fingerprint matched the response; "
                        "insufficient evidence to name a technology.",
        })
    summary = (
        "Technology detection on {}: {} confirmed, {} possible, "
        "{} not detected, {} error ({} technologies checked)."
        .format(final_url, counts["confirmed"], counts["possible"],
                counts["not_detected"], counts["error"],
                counts["total_checked"]))
    extra = {
        "status": "SUCCESS",
        "requested_url": url,
        "final_url": final_url,
        "redirected": final_url != url,
        "status_code": getattr(response, "status_code", None),
        "technologies": technologies,
        "counts": counts,
        "unknown_signals": analysis["unknown_signals"],
        "rule_errors": analysis["rule_errors"],
        "security_observations": [
            {"title": f["title"], "severity": f["severity"],
             "status": f["status"], "confidence": f["confidence"],
             "evidence": f["evidence"]} for f in observations],
    }
    return ToolResult("tech-detect", "Technology Detector", url, rows,
                      summary, extra, findings=observations)


# ---------------------------------------------------------------------------
# Professional CORS Security Analyzer (tool 21, cors-check)
# ---------------------------------------------------------------------------
#
# Evidence-based configuration analysis. Controlled Origin values
# (an unrelated origin, the serialized "null" origin, the target's
# own origin and, when supplied, an expected/trusted origin) are
# sent on plain GET requests, plus one safe OPTIONS preflight for
# the unrelated origin. No credentials, cookies or Authorization
# headers are ever sent, and nothing state-changing is requested.
# A configuration observation is reported as exactly that: it is
# never presented as a confirmed vulnerability or as demonstrated
# data exposure.

#: Verdict vocabulary for the CORS analyzer. Every verdict is an
#: evidence-based configuration statement about the responses that
#: were actually observed.
CORS_VERDICTS = (
    "POTENTIAL MISCONFIGURATION",
    "REFLECTED ORIGIN DETECTED",
    "WILDCARD ORIGIN DETECTED",
    "CREDENTIALS CONFIGURATION RISK",
    "NO CORS PERMISSION OBSERVED",
    "CONFIGURATION APPEARS RESTRICTIVE",
    "INCONCLUSIVE",
    "ERROR",
)

_CORS_TOKEN_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_CORS_MAX_REDIRECTS = 5
_CORS_RETRY_DELAY = 0.25
_CORS_REDIRECT_STATUSES = (301, 302, 303, 307, 308)


def _cors_header_values(headers, name: str) -> list:
    """All values for one header, case-insensitive, duplicates kept.

    ``requests`` merges repeated response headers into one
    comma-joined value; test doubles and other mappings may carry
    the name under several cases or as a list. Every raw value is
    returned so multiple/conflicting headers stay visible instead
    of collapsing into whichever value a dict lookup finds first.
    """
    values = []
    if not headers:
        return values
    try:
        items = list(headers.items())
    except AttributeError:
        return values
    for key, value in items:
        if str(key).strip().lower() != name.lower():
            continue
        if isinstance(value, (list, tuple)):
            values.extend(str(item) for item in value)
        elif value is not None:
            values.append(str(value))
    return values


def _normalize_origin(value) -> Optional[str]:
    """Normalise a serialized origin, or None when it is malformed.

    Accepts ``*``, ``null`` and ``scheme://host[:port]`` with no
    path, query, fragment or userinfo. Scheme and host are
    lower-cased and a default port is dropped, so comparisons are
    exact-origin comparisons rather than string accidents.
    """
    text = str(value or "").strip()
    if text == "*":
        return "*"
    if text.lower() == "null":
        return "null"
    if not text or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    parsed = urlparse(text)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    if parsed.path not in ("", "/"):
        return None
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host_text = "[{}]".format(host) if ":" in host else host
    default_port = 443 if scheme == "https" else 80
    if port and port != default_port:
        return "{}://{}:{}".format(scheme, host_text, port)
    return "{}://{}".format(scheme, host_text)


def parse_cors_headers(headers) -> dict:
    """Parse every CORS response header into structured evidence.

    Pure function. Reports missing / wildcard / exact / null /
    multiple-or-malformed ``Access-Control-Allow-Origin`` values,
    ``Access-Control-Allow-Credentials`` as true / false / missing /
    invalid, allow-methods and allow-headers (including wildcard
    and invalid tokens), ``Access-Control-Max-Age``,
    ``Access-Control-Expose-Headers`` and ``Vary``.
    """
    problems = []

    acao_raw = _cors_header_values(headers, "Access-Control-Allow-Origin")
    # requests joins repeated headers with ", "; a serialized
    # origin never contains a comma, so splitting recovers the
    # individual values a server actually sent.
    acao_parts = []
    for value in acao_raw:
        acao_parts.extend(part.strip() for part in value.split(","))
    acao_parts = [part for part in acao_parts if part]
    if not acao_parts:
        acao_kind, acao_value = "missing", None
    elif len(acao_parts) > 1:
        acao_kind, acao_value = "multiple", None
        problems.append(
            "Multiple Access-Control-Allow-Origin values were sent "
            "({}); browsers reject a response that carries more "
            "than one.".format(", ".join(acao_parts)))
    else:
        acao_value = _normalize_origin(acao_parts[0])
        if acao_value is None:
            acao_kind = "malformed"
            problems.append(
                "Access-Control-Allow-Origin value {!r} is not a "
                "valid serialized origin, '*' or 'null'.".format(
                    acao_parts[0]))
        elif acao_value == "*":
            acao_kind = "wildcard"
        elif acao_value == "null":
            acao_kind = "null"
        else:
            acao_kind = "exact"

    acac_raw = _cors_header_values(
        headers, "Access-Control-Allow-Credentials")
    acac_parts = []
    for value in acac_raw:
        acac_parts.extend(part.strip().lower()
                          for part in value.split(",") if part.strip())
    if not acac_parts:
        credentials = "missing"
    elif len(acac_parts) == 1 and acac_parts[0] in ("true", "false"):
        credentials = acac_parts[0]
    else:
        credentials = "invalid"
        problems.append(
            "Access-Control-Allow-Credentials value {!r} is not "
            "'true' or 'false'; browsers ignore an invalid value."
            .format(", ".join(acac_raw)))

    def _token_list(header_name, label, uppercase=False):
        raw_values = _cors_header_values(headers, header_name)
        tokens, invalid = [], []
        for value in raw_values:
            for part in value.split(","):
                token = part.strip()
                if not token:
                    invalid.append("(empty entry)")
                    continue
                if token == "*":
                    tokens.append("*")
                elif _CORS_TOKEN_RE.match(token):
                    tokens.append(token.upper() if uppercase else token)
                else:
                    invalid.append(token)
        # De-duplicate, order preserved.
        seen, unique = set(), []
        for token in tokens:
            key = token.upper()
            if key not in seen:
                seen.add(key)
                unique.append(token)
        if invalid:
            problems.append(
                "{} contains invalid entr{}: {}.".format(
                    label, "y" if len(invalid) == 1 else "ies",
                    ", ".join(invalid)))
        return {
            "present": bool(raw_values),
            "raw": ", ".join(raw_values) if raw_values else None,
            "values": unique,
            "wildcard": "*" in unique,
            "invalid": invalid,
        }

    methods = _token_list("Access-Control-Allow-Methods",
                          "Access-Control-Allow-Methods", uppercase=True)
    allow_headers = _token_list("Access-Control-Allow-Headers",
                                "Access-Control-Allow-Headers")
    expose_headers = _token_list("Access-Control-Expose-Headers",
                                 "Access-Control-Expose-Headers")

    max_age_raw = _cors_header_values(headers, "Access-Control-Max-Age")
    max_age, max_age_invalid = None, False
    if max_age_raw:
        text = ", ".join(max_age_raw).strip()
        if re.fullmatch(r"\d+", text):
            max_age = int(text)
        else:
            max_age_invalid = True
            problems.append(
                "Access-Control-Max-Age value {!r} is not a "
                "non-negative integer number of seconds.".format(text))

    vary_raw = _cors_header_values(headers, "Vary")
    vary_values = []
    for value in vary_raw:
        vary_values.extend(part.strip() for part in value.split(",")
                           if part.strip())
    vary_lower = [value.lower() for value in vary_values]

    return {
        "allow_origin_raw": ", ".join(acao_raw) if acao_raw else None,
        "allow_origin_values": acao_parts,
        "allow_origin_kind": acao_kind,
        "allow_origin": acao_value,
        "allow_credentials_raw": (", ".join(acac_raw)
                                  if acac_raw else None),
        "allow_credentials": credentials,
        "allow_methods": methods,
        "allow_headers": allow_headers,
        "expose_headers": expose_headers,
        "max_age_raw": ", ".join(max_age_raw) if max_age_raw else None,
        "max_age": max_age,
        "max_age_invalid": max_age_invalid,
        "vary_raw": ", ".join(vary_raw) if vary_raw else None,
        "vary": vary_values,
        "vary_origin": "origin" in vary_lower or "*" in vary_lower,
        "problems": problems,
    }


def analyze_cors_response(headers, test_origin: str, *,
                          probe_kind: str = "unrelated",
                          method: str = "GET",
                          status_code=None,
                          expected_origin: Optional[str] = None) -> dict:
    """Judge one CORS response (pure function).

    ``probe_kind`` is unrelated / null / same-origin / expected /
    preflight. Returns the parsed headers plus an evidence-based
    verdict, confidence, evidence text and the reason ("why") for
    the verdict. A wildcard on its own is a configuration
    observation, never a vulnerability claim.
    """
    parsed = parse_cors_headers(headers)
    kind = parsed["allow_origin_kind"]
    acao = parsed["allow_origin"]
    credentials = parsed["allow_credentials"]
    origin = _normalize_origin(test_origin) or str(test_origin or "")
    expected = _normalize_origin(expected_origin) if expected_origin else None
    observations = list(parsed["problems"])
    status = status_code if isinstance(status_code, int) else None
    error_status = status is not None and (status in (401, 403, 429)
                                           or status >= 500)

    # Vary appropriateness: a response whose allow-origin depends
    # on the request Origin must say so, or a shared cache can
    # replay one origin's permission to another.
    if kind == "exact" and not parsed["vary_origin"]:
        observations.append(
            "The allow-origin varies by request origin but the "
            "response carries no 'Vary: Origin' header, so a "
            "shared cache could replay this permission for a "
            "different origin.")
    if parsed["allow_methods"]["wildcard"] and credentials == "true":
        observations.append(
            "Access-Control-Allow-Methods is '*' while credentials "
            "are allowed; for credentialed requests browsers treat "
            "'*' as a literal method name, so the intended method "
            "list should be named explicitly.")
    if parsed["allow_headers"]["wildcard"] and credentials == "true":
        observations.append(
            "Access-Control-Allow-Headers is '*' while credentials "
            "are allowed; for credentialed requests browsers treat "
            "'*' as a literal header name (Authorization is never "
            "covered), so the intended headers should be named "
            "explicitly.")
    if parsed["expose_headers"]["wildcard"] and credentials == "true":
        observations.append(
            "Access-Control-Expose-Headers is '*' while credentials "
            "are allowed; for credentialed requests browsers treat "
            "'*' as a literal header name.")
    if parsed["max_age"] is not None and parsed["max_age"] > 86400:
        observations.append(
            "Access-Control-Max-Age is {} seconds; browsers cap "
            "the preflight cache lifetime well below that, so the "
            "effective value is the browser cap.".format(
                parsed["max_age"]))

    verdict, confidence, why = None, 80, ""
    if kind in ("multiple", "malformed") or credentials == "invalid" \
            or parsed["allow_methods"]["invalid"] \
            or parsed["allow_headers"]["invalid"] \
            or parsed["expose_headers"]["invalid"] \
            or parsed["max_age_invalid"]:
        verdict, confidence = "POTENTIAL MISCONFIGURATION", 90
        why = ("One or more CORS headers are malformed or "
               "conflicting, so browser behaviour is rejection or "
               "an ignored header rather than the permission the "
               "configuration appears to intend.")
    elif kind == "missing":
        if error_status:
            verdict, confidence = "INCONCLUSIVE", 60
            why = ("The response was HTTP {} with no "
                   "Access-Control-Allow-Origin header; an error or "
                   "blocking layer may have answered instead of "
                   "the application, so its CORS configuration "
                   "could not be observed.".format(status))
        else:
            verdict, confidence = "NO CORS PERMISSION OBSERVED", 85
            why = ("No Access-Control-Allow-Origin header was "
                   "returned for Origin {}, so a browser would not "
                   "expose this response to that origin. This "
                   "describes this response only.".format(origin))
    elif kind == "wildcard":
        if credentials == "true":
            verdict, confidence = "CREDENTIALS CONFIGURATION RISK", 90
            why = ("Access-Control-Allow-Origin is '*' while "
                   "Access-Control-Allow-Credentials is 'true'. "
                   "Browsers refuse credentialed reads under a "
                   "wildcard origin, so the pair is an inconsistent "
                   "configuration to correct; non-credentialed "
                   "cross-origin reads are permitted to any site.")
        else:
            verdict, confidence = "WILDCARD ORIGIN DETECTED", 95
            why = ("Access-Control-Allow-Origin is '*', so any "
                   "website may read this response without "
                   "credentials. A wildcard alone is a "
                   "configuration observation; whether it matters "
                   "depends on what this response contains.")
    elif kind == "null":
        if credentials == "true":
            verdict, confidence = "CREDENTIALS CONFIGURATION RISK", 90
            why = ("Access-Control-Allow-Origin is 'null' while "
                   "credentials are allowed. Sandboxed frames, "
                   "redirected requests and local files all send "
                   "Origin: null, so that whole class of callers "
                   "is trusted with credentialed reads.")
        else:
            verdict, confidence = "POTENTIAL MISCONFIGURATION", 85
            why = ("Access-Control-Allow-Origin is 'null' without "
                   "credentials. Sandboxed frames, redirected "
                   "requests and local files all send Origin: "
                   "null, so that whole class of callers may read "
                   "this response.")
    elif acao == origin:
        if probe_kind in ("expected", "same-origin"):
            verdict, confidence = "CONFIGURATION APPEARS RESTRICTIVE", 85
            why = ("The {} origin {} is allowed exactly, which is "
                   "the expected allowlist behaviour for this "
                   "probe.".format(probe_kind, origin))
        elif credentials == "true":
            verdict, confidence = "CREDENTIALS CONFIGURATION RISK", 90
            why = ("The controlled unrelated Origin {} was "
                   "reflected in Access-Control-Allow-Origin while "
                   "credentials are allowed, so a browser would "
                   "expose credentialed responses to that origin. "
                   "No credentials were sent by this analyzer, so "
                   "no data exposure was demonstrated.".format(origin))
        else:
            verdict, confidence = "REFLECTED ORIGIN DETECTED", 85
            why = ("The controlled unrelated Origin {} was "
                   "reflected in Access-Control-Allow-Origin "
                   "without credentials, so a browser would expose "
                   "this response to that origin.".format(origin))
    else:
        # A fixed origin that is not the one we sent: an allowlist
        # answering with its own entry.
        if probe_kind == "expected":
            verdict, confidence = "NO CORS PERMISSION OBSERVED", 80
            why = ("The expected origin {} was not allowed; the "
                   "server answered with the fixed origin {} "
                   "instead.".format(origin, acao))
        else:
            verdict, confidence = "CONFIGURATION APPEARS RESTRICTIVE", 85
            why = ("Origin {} was not allowed; the server answered "
                   "with the fixed origin {}, which is allowlist "
                   "behaviour rather than reflection.".format(
                       origin, acao))
        if expected and acao == expected:
            why += (" That fixed origin is the expected origin, "
                    "which confirms the allowlist entry.")

    if method.upper() == "OPTIONS" and verdict not in (
            "INCONCLUSIVE", "ERROR"):
        observations.append(
            "This is a preflight (OPTIONS) answer; a preflight on "
            "its own does not prove a browser can read the actual "
            "response, which is judged from the GET probes.")
    if error_status and kind != "missing":
        observations.append(
            "The CORS headers above arrived on an HTTP {} error "
            "response; they describe that error response, and a "
            "blocking layer may have produced them.".format(status))
        confidence = min(confidence, 70)

    evidence = (
        "{} with Origin {} -> HTTP {}; Access-Control-Allow-Origin: "
        "{}; Access-Control-Allow-Credentials: {}; "
        "Access-Control-Allow-Methods: {}; "
        "Access-Control-Allow-Headers: {}; "
        "Access-Control-Expose-Headers: {}; "
        "Access-Control-Max-Age: {}; Vary: {}.".format(
            method.upper(), origin,
            status if status is not None else "unknown",
            parsed["allow_origin_raw"] or "(not present)",
            parsed["allow_credentials_raw"] or "(not present)",
            parsed["allow_methods"]["raw"] or "(not present)",
            parsed["allow_headers"]["raw"] or "(not present)",
            parsed["expose_headers"]["raw"] or "(not present)",
            parsed["max_age_raw"] or "(not present)",
            parsed["vary_raw"] or "(not present)"))
    result = dict(parsed)
    result.update({
        "test_origin": origin,
        "probe_kind": probe_kind,
        "method": method.upper(),
        "status_code": status,
        "verdict": verdict,
        "confidence": confidence,
        "evidence": evidence,
        "why": why,
        "observations": observations,
    })
    return result


def check_cors(allow_origin: Optional[str],
               allow_credentials: Optional[str],
               origin: str) -> tuple[str, str]:
    """Judge a CORS response (pure function, back-compatible API).

    Returns ``(verdict, explanation)`` where verdict is one of
    :data:`CORS_VERDICTS`. This is the single-response view of
    :func:`analyze_cors_response`.
    """
    headers = {}
    if allow_origin is not None:
        headers["Access-Control-Allow-Origin"] = allow_origin
    if allow_credentials is not None:
        headers["Access-Control-Allow-Credentials"] = allow_credentials
    analysis = analyze_cors_response(headers, origin)
    return analysis["verdict"], analysis["why"]


def _cors_error_class(exc) -> tuple:
    """(error_class, message) for a CORS probe failure."""
    code = str(getattr(exc, "code", "") or "")
    if code == "DNS_RESOLUTION_FAILED":
        return "DNS_FAILURE", describe_fetch_error(exc)
    if code == "MALFORMED_URL":
        return "INVALID_URL", describe_fetch_error(exc)
    if code == "REDIRECT_BLOCKED":
        return "REDIRECT_BLOCKED", describe_fetch_error(exc)
    if isinstance(exc, SSRFBlockedError):
        return "BLOCKED", describe_fetch_error(exc)
    if isinstance(exc, requests.exceptions.SSLError):
        return "TLS_FAILURE", "TLS/SSL failure: {}".format(exc)
    if isinstance(exc, requests.exceptions.Timeout):
        return "TIMEOUT", "Request timed out: {}".format(exc)
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "REDIRECT_BLOCKED", "Too many redirects: {}".format(exc)
    if isinstance(exc, requests.exceptions.InvalidURL):
        return "INVALID_URL", "Invalid URL: {}".format(exc)
    if isinstance(exc, requests.exceptions.ConnectionError):
        text = str(exc).lower()
        if "getaddrinfo" in text or "name or service" in text \
                or "nodename" in text or "temporary failure" in text:
            return "DNS_FAILURE", "DNS resolution failed: {}".format(exc)
        return "CONNECTION_FAILURE", "Connection failed: {}".format(exc)
    return "FETCH_ERROR", "Request failed: {}".format(exc)


def _cors_probe(session, url, *, method, origin, probe_kind, timeout,
                allow_private, expected_origin=None) -> dict:
    """Run one controlled CORS probe; never raises.

    GET probes follow redirects hop by hop through ``safe_fetch``
    (each hop re-validated and re-pinned by the SSRF guard) so the
    CORS headers of every hop are recorded; an https-to-http
    downgrade or a redirect loop stops the chain and is reported.
    The OPTIONS preflight is not followed, matching browser
    behaviour. One limited retry with backoff covers a transient
    timeout/connection failure. No credentials are ever sent: the
    session cookie jar is cleared before every request and only
    the controlled Origin (plus preflight request headers) is set.
    """
    headers = {"Origin": origin}
    if method == "OPTIONS":
        headers["Access-Control-Request-Method"] = "GET"
        headers["Access-Control-Request-Headers"] = "x-isf-cors-test"
    fetch = safe_options if method == "OPTIONS" else safe_fetch
    attempts = 0
    last_error = None
    response = None
    current_url = url
    redirect_hops = []
    redirect_note = ""
    while True:
        # --- one request, with one limited retry -------------------
        response = None
        while True:
            attempts += 1
            try:
                session.cookies.clear()
            except Exception:
                pass
            for header_name in list(getattr(session, "headers", {}) or {}):
                if str(header_name).lower() in ("cookie", "authorization"):
                    try:
                        del session.headers[header_name]
                    except Exception:
                        pass
            try:
                response = fetch(
                    session, current_url, headers=dict(headers),
                    timeout=timeout, allow_private=allow_private,
                    follow_redirects=False)
                break
            except Exception as exc:  # classified, never a crash
                last_error = exc
                error_class, _msg = _cors_error_class(exc)
                if error_class in ("TIMEOUT", "CONNECTION_FAILURE") \
                        and attempts < 2 and not redirect_hops:
                    if _CORS_RETRY_DELAY:
                        time.sleep(_CORS_RETRY_DELAY)
                    continue
                break
        if response is None:
            break
        status = getattr(response, "status_code", None)
        hop_headers = dict(getattr(response, "headers", {}) or {})
        hop = {
            "url": getattr(response, "url", "") or current_url,
            "status_code": status,
            "allow_origin": (", ".join(_cors_header_values(
                hop_headers, "Access-Control-Allow-Origin"))
                or None),
            "allow_credentials": (", ".join(_cors_header_values(
                hop_headers, "Access-Control-Allow-Credentials"))
                or None),
            "location": (", ".join(_cors_header_values(
                hop_headers, "Location")) or None),
        }
        redirect_hops.append(hop)
        if method != "GET" or status not in _CORS_REDIRECT_STATUSES \
                or not hop["location"]:
            break
        if len(redirect_hops) > _CORS_MAX_REDIRECTS:
            redirect_note = ("Redirect chain stopped after {} hops."
                             .format(_CORS_MAX_REDIRECTS))
            break
        next_url = urljoin(current_url, hop["location"].strip())
        parsed_next = urlparse(next_url)
        if parsed_next.scheme.lower() not in ("http", "https") \
                or not parsed_next.hostname:
            redirect_note = ("Redirect to {!r} was not followed: not "
                             "an http(s) URL with a hostname."
                             .format(hop["location"]))
            break
        if urlparse(current_url).scheme.lower() == "https" \
                and parsed_next.scheme.lower() == "http":
            redirect_note = ("Redirect from https to http was not "
                             "followed (downgrade).")
            break
        if any(next_url == seen["url"] for seen in redirect_hops):
            redirect_note = "Redirect loop detected; chain stopped."
            break
        current_url = next_url

    base = {
        "probe_kind": probe_kind,
        "method": method,
        "target": url,
        "final_url": current_url,
        "test_origin": origin,
        "attempts": attempts,
        "redirect_hops": redirect_hops,
        "redirect_note": redirect_note,
    }
    if response is None:
        error_class, message = _cors_error_class(last_error)
        base.update({
            "status": "ERROR",
            "status_code": None,
            "error_class": error_class,
            "error": message,
            "verdict": "ERROR",
            "confidence": 0,
            "evidence": "{} with Origin {} failed ({}): {}".format(
                method, origin, error_class, message),
            "why": ("This probe could not be completed, so it "
                    "provides no evidence about the CORS "
                    "configuration."),
            "observations": [],
            "allow_origin_raw": None, "allow_origin_kind": "missing",
            "allow_origin": None, "allow_origin_values": [],
            "allow_credentials_raw": None, "allow_credentials": "missing",
            "allow_methods": {"present": False, "raw": None,
                              "values": [], "wildcard": False,
                              "invalid": []},
            "allow_headers": {"present": False, "raw": None,
                              "values": [], "wildcard": False,
                              "invalid": []},
            "expose_headers": {"present": False, "raw": None,
                               "values": [], "wildcard": False,
                               "invalid": []},
            "max_age_raw": None, "max_age": None,
            "max_age_invalid": False, "vary_raw": None, "vary": [],
            "vary_origin": False, "problems": [],
        })
        return base
    analysis = analyze_cors_response(
        dict(getattr(response, "headers", {}) or {}), origin,
        probe_kind=probe_kind, method=method,
        status_code=getattr(response, "status_code", None),
        expected_origin=expected_origin)
    base.update(analysis)
    base["status"] = "SUCCESS"
    base["error_class"] = None
    base["error"] = None
    if redirect_note:
        base["observations"] = list(base["observations"]) + [redirect_note]
    if len(redirect_hops) > 1:
        hop_origins = "; ".join(
            "HTTP {} {} -> Allow-Origin: {}".format(
                hop["status_code"], hop["url"],
                hop["allow_origin"] or "(not present)")
            for hop in redirect_hops)
        base["observations"] = list(base["observations"]) + [
            "Redirect chain CORS headers: {}. The verdict is judged "
            "on the final response, which is the response a browser "
            "would expose.".format(hop_origins)]
    return base


def _cors_overall(probes: list) -> tuple:
    """(overall verdict, confidence, why) from every probe."""
    completed = [p for p in probes if p.get("status") == "SUCCESS"]
    if not completed:
        classes = sorted({p.get("error_class") or "FETCH_ERROR"
                          for p in probes})
        return ("ERROR", 0,
                "No probe could be completed ({}), so the CORS "
                "configuration could not be observed. This is not "
                "a clean result.".format(", ".join(classes)))
    actual = [p for p in completed if p["method"] == "GET"]
    preflights = [p for p in completed if p["method"] == "OPTIONS"]
    notes = []

    # Reflection vs fixed allowlist, across probes: an allow-origin
    # that tracks each controlled origin is reflection; one fixed
    # value answering every probe is an allowlist entry.
    tracked = [p for p in actual
               if p["allow_origin_kind"] == "exact"
               and p["allow_origin"] == p["test_origin"]
               and p["probe_kind"] == "unrelated"]
    fixed = {p["allow_origin"] for p in actual
             if p["allow_origin_kind"] == "exact"}
    if tracked and len(fixed) > 1:
        notes.append(
            "The allow-origin changed to match each controlled "
            "origin, which is origin reflection rather than a "
            "fixed allowlist.")
    elif len(fixed) == 1 and len(actual) > 1:
        notes.append(
            "Every probe was answered with the same fixed "
            "allow-origin {}, which is allowlist behaviour."
            .format(next(iter(fixed))))

    # Preflight vs actual: the actual response decides readability.
    for preflight in preflights:
        matching = [p for p in actual
                    if p["test_origin"] == preflight["test_origin"]]
        if not matching:
            continue
        actual_probe = matching[0]
        preflight_grants = preflight["allow_origin_kind"] in (
            "wildcard", "exact", "null")
        actual_grants = actual_probe["allow_origin_kind"] in (
            "wildcard", "exact", "null")
        if preflight_grants and not actual_grants:
            notes.append(
                "The preflight granted Origin {} but the actual GET "
                "response carried no matching permission, so a "
                "browser would still block reading the actual "
                "response; the preflight alone proves no "
                "readability.".format(preflight["test_origin"]))
        elif actual_grants and not preflight_grants:
            notes.append(
                "The actual GET response grants Origin {} but the "
                "preflight did not, so simple cross-origin reads "
                "are permitted while preflighted requests are "
                "blocked.".format(preflight["test_origin"]))

    precedence = (
        "CREDENTIALS CONFIGURATION RISK",
        "REFLECTED ORIGIN DETECTED",
        "POTENTIAL MISCONFIGURATION",
        "WILDCARD ORIGIN DETECTED",
    )
    for verdict in precedence:
        hits = [p for p in actual if p["verdict"] == verdict]
        if hits:
            why = hits[0]["why"]
            if notes:
                why = why + " " + " ".join(notes)
            return verdict, max(p["confidence"] for p in hits), why
    if any(p["verdict"] == "INCONCLUSIVE" for p in actual) \
            and not any(p["verdict"] in (
                "CONFIGURATION APPEARS RESTRICTIVE",
                "NO CORS PERMISSION OBSERVED") for p in actual):
        hit = [p for p in actual if p["verdict"] == "INCONCLUSIVE"][0]
        return "INCONCLUSIVE", hit["confidence"], hit["why"]
    if any(p["verdict"] == "CONFIGURATION APPEARS RESTRICTIVE"
           for p in actual):
        hit = [p for p in actual
               if p["verdict"] == "CONFIGURATION APPEARS RESTRICTIVE"][0]
        why = hit["why"]
        if notes:
            why = why + " " + " ".join(notes)
        return ("CONFIGURATION APPEARS RESTRICTIVE",
                hit["confidence"], why)
    if actual:
        hit = actual[0]
        why = ("No Access-Control-Allow-Origin permission was "
               "observed for the controlled origins on the "
               "responses checked. That describes those responses "
               "only; other paths or methods may answer "
               "differently.")
        if notes:
            why = why + " " + " ".join(notes)
        return "NO CORS PERMISSION OBSERVED", hit["confidence"], why
    # Only a preflight completed: it cannot prove readability.
    return ("INCONCLUSIVE", 50,
            "Only the OPTIONS preflight completed; a preflight on "
            "its own does not prove a browser can read the actual "
            "response, so the configuration is inconclusive.")


def _cors_findings(probes: list, overall: str) -> list:
    """Configuration/potential findings; never confirmed vulns."""
    findings = []
    severity = {
        "CREDENTIALS CONFIGURATION RISK": ("high", "potential_candidate"),
        "REFLECTED ORIGIN DETECTED": ("medium", "potential_candidate"),
        "POTENTIAL MISCONFIGURATION": ("medium", "configuration"),
        "WILDCARD ORIGIN DETECTED": ("low", "configuration"),
    }
    seen = set()
    for probe in probes:
        verdict = probe.get("verdict")
        if verdict not in severity or probe.get("status") != "SUCCESS":
            continue
        if probe["method"] != "GET":
            continue  # preflight evidence rides in extra, not findings
        key = (verdict, probe["test_origin"])
        if key in seen:
            continue
        seen.add(key)
        level, status = severity[verdict]
        findings.append(make_finding(
            "CORS configuration observation: {} ({} probe, Origin {})"
            .format(verdict, probe["probe_kind"], probe["test_origin"]),
            severity=level,
            confidence=probe["confidence"],
            evidence="{} {}".format(probe["evidence"], probe["why"]),
            remediation="Allow only trusted origins by exact "
                        "allowlist, never reflect arbitrary origins "
                        "or combine 'null' / '*' with credentials, "
                        "and send 'Vary: Origin' when the answer "
                        "depends on the request origin.",
            cwe="CWE-942",
            status=status,
            verdict=verdict,
            probe_kind=probe["probe_kind"],
            test_origin=probe["test_origin"],
        ))
    return findings


def _cors_rows(url: str, probes: list, overall: str, confidence: int,
               why: str) -> list:
    """Field|Value rows: overall verdict, then every probe."""
    rows = [
        {"Field": "Target", "Value": url},
        {"Field": "Overall Verdict", "Value": overall},
        {"Field": "Overall Confidence",
         "Value": "{}/100".format(confidence)},
        {"Field": "Why", "Value": why},
    ]
    for probe in probes:
        label = "[{} {}] ".format(probe["method"], probe["probe_kind"])
        rows.extend([
            {"Field": label + "Target",
             "Value": probe.get("final_url") or url},
            {"Field": label + "Test Origin",
             "Value": probe["test_origin"]},
            {"Field": label + "Method", "Value": probe["method"]},
            {"Field": label + "Status",
             "Value": ("HTTP {}".format(probe["status_code"])
                       if probe.get("status_code") is not None
                       else "ERROR ({})".format(
                           probe.get("error_class") or "FETCH_ERROR"))},
            {"Field": label + "Allow-Origin",
             "Value": probe.get("allow_origin_raw") or "(not present)"},
            {"Field": label + "Allow-Credentials",
             "Value": probe.get("allow_credentials_raw")
             or "(not present)"},
            {"Field": label + "Allow-Methods",
             "Value": probe["allow_methods"]["raw"] or "(not present)"},
            {"Field": label + "Allow-Headers",
             "Value": probe["allow_headers"]["raw"] or "(not present)"},
            {"Field": label + "Expose-Headers",
             "Value": probe["expose_headers"]["raw"]
             or "(not present)"},
            {"Field": label + "Max-Age",
             "Value": probe.get("max_age_raw") or "(not present)"},
            {"Field": label + "Vary",
             "Value": probe.get("vary_raw") or "(not present)"},
            {"Field": label + "Verdict", "Value": probe["verdict"]},
            {"Field": label + "Confidence",
             "Value": "{}/100".format(probe["confidence"])},
            {"Field": label + "Evidence", "Value": probe["evidence"]},
            {"Field": label + "Why", "Value": probe["why"]},
        ])
        for observation in probe.get("observations") or []:
            rows.append({"Field": label + "Observation",
                         "Value": observation})
    return rows


def run_cors_check(ctx: ToolContext) -> Optional[ToolResult]:
    """[21] Professional CORS Security Analyzer.

    Sends controlled Origin values (unrelated, null, same-origin
    and an optional expected origin) on GET requests plus one safe
    OPTIONS preflight, behind the authorization gate and the
    ``safe_fetch`` / ``safe_options`` SSRF guard with IP pinning
    and TLS verification on. No credentials are ever sent.
    """
    raw = ctx.target or ctx.ask(
        "\n[?] Enter target URL (only sites you own or may test): ",
        key="target")
    url = normalize_url(raw)
    if not url:
        if raw and str(raw).strip():
            message = "Invalid URL: {!r} could not be parsed.".format(raw)
            ctx.console.print("[red][!] {}[/red]".format(
                escape_markup(message)))
            probes = [{
                "probe_kind": "unrelated", "method": "GET",
                "target": str(raw).strip(), "final_url": str(raw).strip(),
                "test_origin": EVIL_ORIGIN, "attempts": 0,
                "redirect_hops": [], "redirect_note": "",
                "status": "ERROR", "status_code": None,
                "error_class": "INVALID_URL", "error": message,
                "verdict": "ERROR", "confidence": 0,
                "evidence": message,
                "why": "The target URL is malformed, so no probe "
                       "was sent.",
                "observations": [],
                "allow_origin_raw": None, "allow_origin_kind": "missing",
                "allow_origin": None, "allow_origin_values": [],
                "allow_credentials_raw": None,
                "allow_credentials": "missing",
                "allow_methods": {"present": False, "raw": None,
                                  "values": [], "wildcard": False,
                                  "invalid": []},
                "allow_headers": {"present": False, "raw": None,
                                  "values": [], "wildcard": False,
                                  "invalid": []},
                "expose_headers": {"present": False, "raw": None,
                                   "values": [], "wildcard": False,
                                   "invalid": []},
                "max_age_raw": None, "max_age": None,
                "max_age_invalid": False, "vary_raw": None, "vary": [],
                "vary_origin": False, "problems": [],
            }]
            overall, confidence, why = _cors_overall(probes)
            return ToolResult(
                "cors-check", "CORS Misconfiguration Checker",
                str(raw).strip(),
                _cors_rows(str(raw).strip(), probes, overall,
                           confidence, why),
                "CORS verdict: {}. {}".format(overall, why),
                {"status": "ERROR", "verdict": overall,
                 "confidence": confidence, "why": why,
                 "error_class": "INVALID_URL", "probes": probes,
                 "counts": {"probes": 1, "completed": 0, "errors": 1}},
                findings=[])
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    parsed_target = urlparse(url)
    if parsed_target.scheme.lower() not in ("http", "https") \
            or not parsed_target.hostname:
        message = ("Invalid URL: {!r} is not an http(s) URL with a "
                   "hostname.".format(raw))
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(message)))
        return ToolResult(
            "cors-check", "CORS Misconfiguration Checker", url,
            [{"Field": "Target", "Value": url},
             {"Field": "Overall Verdict", "Value": "ERROR"},
             {"Field": "Why", "Value": message}],
            "CORS verdict: ERROR. {}".format(message),
            {"status": "ERROR", "verdict": "ERROR", "confidence": 0,
             "why": message, "error_class": "INVALID_URL",
             "probes": [],
             "counts": {"probes": 0, "completed": 0, "errors": 0}},
            findings=[])
    if not ctx.require_authorization(url):
        return None

    expected_raw = ctx.options.get("expected_origin")
    if expected_raw is None and ctx.interactive:
        expected_raw = ctx.ask(
            "[?] Expected/trusted origin to verify "
            "(optional, Enter to skip): ", key="expected_origin")
    expected_origin = None
    expected_note = ""
    if expected_raw and str(expected_raw).strip():
        expected_origin = _normalize_origin(str(expected_raw).strip())
        if expected_origin in (None, "*", "null"):
            expected_note = (
                "Expected origin {!r} is not a valid exact origin "
                "and was not probed.".format(str(expected_raw).strip()))
            ctx.console.print("[yellow][!] {}[/yellow]".format(
                escape_markup(expected_note)))
            expected_origin = None

    same_origin = _normalize_origin(
        "{}://{}".format(parsed_target.scheme, parsed_target.netloc))
    plan = [("GET", EVIL_ORIGIN, "unrelated"),
            ("GET", "null", "null")]
    if same_origin:
        plan.append(("GET", same_origin, "same-origin"))
    if expected_origin and expected_origin not in (
            EVIL_ORIGIN, same_origin):
        plan.append(("GET", expected_origin, "expected"))
    plan.append(("OPTIONS", EVIL_ORIGIN, "preflight"))

    ctx.console.print(
        "[cyan][*] CORS analysis of {} ({} controlled probes, no "
        "credentials sent) ...[/cyan]".format(escape_markup(url),
                                              len(plan)))
    session = get_session(timeout=ctx.timeout, retries=1)
    probes = []
    try:
        for method, origin, probe_kind in plan:
            probe = _cors_probe(
                session, url, method=method, origin=origin,
                probe_kind=probe_kind, timeout=ctx.timeout,
                allow_private=bool(ctx.options.get("allow_private",
                                                   False)),
                expected_origin=expected_origin)
            probes.append(probe)
            ctx.console.print(
                "[*] {} {} Origin {} -> {} ({})".format(
                    method, probe_kind, escape_markup(origin),
                    probe["verdict"],
                    "HTTP {}".format(probe["status_code"])
                    if probe.get("status_code") is not None
                    else probe.get("error_class") or "ERROR"))
    finally:
        try:
            session.close()
        except Exception:
            pass

    overall, confidence, why = _cors_overall(probes)
    if expected_note:
        why = why + " " + expected_note
    completed = sum(1 for p in probes if p["status"] == "SUCCESS")
    errors = len(probes) - completed
    if errors and completed:
        why += (" {} of {} probe(s) failed and provided no "
                "evidence; the verdict rests on the completed "
                "probes.".format(errors, len(probes)))
    findings = _cors_findings(probes, overall)
    summary = "CORS verdict: {}. {}".format(overall, why)
    extra = {
        "status": "ERROR" if overall == "ERROR" else "SUCCESS",
        "verdict": overall,
        "confidence": confidence,
        "why": why,
        "target": url,
        "expected_origin": expected_origin,
        "probes": probes,
        "counts": {"probes": len(probes), "completed": completed,
                   "errors": errors},
        "observations": [
            {"probe_kind": p["probe_kind"], "method": p["method"],
             "test_origin": p["test_origin"], "verdict": p["verdict"],
             "confidence": p["confidence"], "evidence": p["evidence"],
             "why": p["why"], "observations": p["observations"]}
            for p in probes],
    }
    return ToolResult("cors-check", "CORS Misconfiguration Checker",
                      url, _cors_rows(url, probes, overall, confidence,
                                      why),
                      summary, extra, findings=findings)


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
    # Browsers treat backslashes as slashes in special-scheme URLs,
    # so \\evil.com and /\evil.com are scheme-relative external
    # redirects, and ///evil.com collapses to //evil.com.
    normalized = location.replace("\\", "/")
    if normalized.startswith("///"):
        normalized = "//" + normalized.lstrip("/")
    if normalized != location:
        return is_external_redirect(normalized, target_host)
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
    if not ctx.require_authorization(url):
        return None
    ctx.console.print(
        "[yellow][!] Only test targets you own or are authorized to test.[/yellow]"
    )
    parsed = urlparse(url)
    if not parsed.hostname:
        ctx.console.print("[red][!] No valid URL entered.[/red]")
        return None
    target_host = parsed.netloc
    session = get_session(timeout=ctx.timeout, retries=1)
    allow_private = bool(ctx.options.get("allow_private", False))
    # Baseline first: an unreachable/invalid target must fail fast
    # with a clean error, not pay retry cost on all 35 payloads and
    # then report a false-clean "no open redirect".
    try:
        safe_fetch(session, url, timeout=ctx.timeout,
                   allow_private=allow_private, follow_redirects=False)
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] {}[/red]".format(
            escape_markup(describe_fetch_error(exc))))
        return None
    except requests.RequestException:
        ctx.console.print(
            "[red][!] Could not reach the target site. "
            "Scan incomplete - this is not a clean result.[/red]")
        return None
    rows: list[dict[str, str]] = []
    vulnerable = 0
    tested = 0
    completed = 0
    failed = 0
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
                failed += 1
                continue
            except requests.RequestException:
                failed += 1
                continue
            completed += 1
            location = response.headers.get("Location")
            if response.status_code in (301, 302, 303, 307, 308) and is_external_redirect(location, target_host):
                vulnerable += 1
                rows.append({
                    "parameter": param,
                    "payload": payload,
                    "result": "VULNERABLE -> {}".format(location),
                })
                ctx.console.print(
                    "[red][!] VULNERABLE[/red] ?{}={} -> {}".format(escape_markup(param), escape_markup(payload), escape_markup(location))
                )
    findings = [make_finding(
        "Open redirect via ?{}=".format(row["parameter"]),
        severity="medium", confidence=85,
        evidence="Payload {!r} answered with an external redirect: {}".format(
            row["payload"], row["result"]),
        remediation="Allow only relative paths or an allow-list of "
                    "trusted redirect destinations.",
        cwe="CWE-601", status="potential_candidate",
        parameter=row["parameter"], payload=row["payload"],
    ) for row in rows]
    inconclusive = completed == 0
    if inconclusive:
        # Every payload request failed: that proves nothing about
        # the parameters, so it is never reported as clean.
        summary = ("Open redirect: inconclusive - all {} payload "
                   "request(s) failed, so no parameter could be "
                   "checked. This is not a clean result.").format(tested)
        rows.append({"parameter": "-", "payload": "-",
                     "result": "INCONCLUSIVE - all payload requests failed"})
    else:
        summary = "Open redirect: {}/{} payloads redirected to an external host.".format(vulnerable, tested)
        if vulnerable:
            summary += " This site may allow attackers to redirect users to malicious pages."
        elif failed:
            summary += (" No open redirect found on the {} completed "
                        "check(s); {} request(s) failed and were not "
                        "checked.").format(completed, failed)
        else:
            summary += " No open redirect found on the tested parameters."
    try:
        session.close()
    except Exception:
        pass
    return ToolResult("open-redirect", "Open Redirect Checker", url, rows, summary,
                      {"tested": tested, "vulnerable": vulnerable,
                       "completed": completed, "failed": failed,
                       "inconclusive": inconclusive},
                      findings=findings)


PLUGINS = [
    Plugin("whois", "WHOIS Lookup", "OSINT",
           "Registrar, creation/expiry dates and name servers for a domain.",
           run_whois, ["-t/--target"], requires_authorization=True),
    Plugin("tech-detect", "Technology Detector", "Web Utilities",
           "Detect CMS, frameworks and servers from headers and HTML.",
           run_tech_detect, ["-t/--target"], requires_authorization=True),
    Plugin("cors-check", "CORS Misconfiguration Checker", "Web Utilities",
           "Professional CORS analysis: controlled origins, preflight, "
           "credentials and Vary checks with evidence-based verdicts.",
           run_cors_check, ["-t/--target", "--expected-origin"],
           requires_authorization=True),
    Plugin("open-redirect", "Open Redirect Checker", "Web Utilities",
           "Test common redirect parameters for open-redirect flaws.",
           run_open_redirect, ["-t/--target"], requires_authorization=True),
]
