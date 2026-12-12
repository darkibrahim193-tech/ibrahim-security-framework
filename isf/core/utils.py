"""ISF shared utilities.

This module is the single place for the helpers every plugin needs:
one public-IP lookup, one HTTP session factory, host validation,
URL normalisation and port-range parsing. Plugins must import from
here instead of re-implementing any of these.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from contextlib import contextmanager
from concurrent.futures import ThreadPoolExecutor
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

USER_AGENT = "DARK-IBRAHIM-ISF/8.0.0 (+https://github.com/darkibrahim193-tech)"

# Characters that must never appear in a host passed to a shell command
# (ping) or to a resolver. A leading "-" is also rejected so a target
# can never be mistaken for a command-line flag (argument injection).
SHELL_CHARS = set(";|&$`\\\"'<> (){}\n\r\t")
_HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
_IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

IP_LOOKUP_SERVICES = (
    "https://api.ipify.org",
    "https://ifconfig.me/ip",
    "https://icanhazip.com",
)


def get_session(timeout: int = 10, retries: int = 3) -> requests.Session:
    """Build a shared ``requests`` session with retries and User-Agent.

    Retries apply to connection errors and to HTTP 429 / 5xx
    responses, for idempotent methods only (GET/HEAD): a POST is
    never retried automatically, because it may already have
    taken effect on the server. Every request made through the
    session still needs its own timeout.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    retry = Retry(
        total=retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "HEAD"}),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def get_public_ip(timeout: int = 8) -> Optional[str]:
    """Return the public IPv4 address, or None when it cannot be found.

    Tries several plain-text IP services in turn, then falls back to
    ip-api.com. Every candidate answer — including the plain-HTTP
    fallback, whose reply anyone on the path could spoof — is
    validated as a genuinely public address before it is reported:
    a private/local address is never returned as the public IP.
    This is the ONLY public-IP implementation in ISF.
    """
    session = get_session(timeout=timeout, retries=1)
    try:
        for url in IP_LOOKUP_SERVICES:
            try:
                # Fixed service URLs still go through the SSRF guard:
                # validated DNS, pinned connection, capped body, and a
                # redirect to a non-public address is refused.
                ip = safe_fetch(session, url, timeout=timeout).text.strip()
                if ip and is_valid_ipv4(ip) and is_public_ip(ip):
                    return ip
            except (requests.RequestException, SSRFBlockedError):
                continue
        try:
            # NOTE: plain http — the ip-api.com free tier returns HTTP 403
            # for HTTPS (see IP_API_URL above).
            data = safe_fetch(
                session, "http://ip-api.com/json/", timeout=timeout).json()
            if isinstance(data, dict) and data.get("status") == "success":
                candidate = str(data.get("query") or "").strip()
                if is_valid_ipv4(candidate) and is_public_ip(candidate):
                    return candidate
        except (requests.RequestException, SSRFBlockedError, ValueError):
            pass
        return None
    finally:
        try:
            session.close()
        except Exception:
            pass


#: PRIMARY provider — ipwho.is, free, no API key, HTTPS works on the
#: free tier (1,000 requests/day per client IP; over the limit it
#: answers HTTP 429 with a Retry-After header). Commercial use is
#: allowed on the free tier. Errors such as invalid / reserved IPs
#: come back with HTTP 200 and ``success: false`` in the body.
IPWHOIS_URL = "https://ipwho.is/{}"
#: FALLBACK provider — ip-api.com, free, no API key. The free tier is
#: HTTP-ONLY: HTTPS is a paid Pro feature and answers HTTP 403 ("SSL
#: unavailable for this endpoint"), so the fallback tries HTTPS first
#: (the URL as documented) and, only on HTTP 403, retries once over
#: plain HTTP. Free limit: 45 requests/minute per source IP
#: (non-commercial use only); over the limit it answers 429, and
#: repeatedly going over it gets the source IP banned for 1 hour.
#: The queried IP and its geolocation are not credentials, so plain
#: HTTP is acceptable for that one retry.
IP_API_URL_HTTPS = "https://ip-api.com/json/{}"
IP_API_URL_HTTP = "http://ip-api.com/json/{}"
#: Kept for callers that only need the working free-tier URL.
IP_API_URL = IP_API_URL_HTTP


def _non_public_kind(address: ipaddress.IPv4Address) -> str:
    """Name the category that makes an IPv4 address non-public.

    Order matters: ``is_private`` is True for several of the other
    categories too (link-local, unspecified, reserved), so the
    specific categories are checked first.
    """
    if address.is_loopback:
        return "loopback"
    if address.is_link_local:
        return "link-local"
    if address.is_unspecified:
        return "unspecified"
    if address.is_multicast:
        return "multicast"
    if address in ipaddress.ip_network("100.64.0.0/10"):
        return "shared (CGNAT)"
    if address.is_reserved:
        return "reserved"
    if address.is_private:
        return "private"
    return "not public"


def _is_public_ipv4(address: ipaddress.IPv4Address) -> bool:
    """True only for a public IPv4 address.

    Rejects private, loopback, link-local, CGNAT/shared (100.64/10),
    reserved, multicast and unspecified addresses — geolocating one
    of those as if it were a public IP would be a wrong result.
    ``is_global`` already excludes most of these; the extra checks
    (and the explicit CGNAT range) cover ipaddress versions that
    differ on the shared address space.
    """
    if not address.is_global:
        return False
    if (address.is_private or address.is_loopback or address.is_link_local
            or address.is_multicast or address.is_reserved
            or address.is_unspecified):
        return False
    if address in ipaddress.ip_network("100.64.0.0/10"):
        return False
    return True


def _normalize_ip_api(data: dict) -> dict:
    """Normalize an ip-api.com success reply to the shared output shape.

    Only keys the service actually returned are kept — in particular
    ``hosting`` / ``proxy`` are included ONLY when present, because the
    VPN check distinguishes "field present and false" (clean IP) from
    "field absent" (free-tier reply, verdict unavailable).
    """
    normalized = {
        "query": data.get("query"),
        "country": data.get("country"),
        "countryCode": data.get("countryCode"),
        "regionName": data.get("regionName"),
        "city": data.get("city"),
        "zip": data.get("zip"),
        "timezone": data.get("timezone"),
        "isp": data.get("isp"),
        "org": data.get("org"),
        "as": data.get("as"),
        "lat": data.get("lat"),
        "lon": data.get("lon"),
        "source": "ip-api.com",
    }
    for key in ("hosting", "proxy"):
        if key in data:
            normalized[key] = data.get(key)
    return normalized


def _normalize_ipwhois(data: dict) -> dict:
    """Normalize an ipwho.is success reply to the same output shape.

    ipwho.is returns ``success`` (bool), ``ip``, ``country``,
    ``country_code``, ``region``, ``city``, ``postal``, ``latitude`` /
    ``longitude``, ``timezone`` as an object with ``id``, and ISP / org /
    ASN under ``connection``. It has no hosting/proxy fields, so those
    keys are omitted (same meaning as the free-tier ip-api reply).
    """
    connection = data.get("connection") if isinstance(data.get("connection"), dict) else {}
    timezone = data.get("timezone")
    timezone_id = timezone.get("id") if isinstance(timezone, dict) else timezone
    asn = connection.get("asn")
    as_text = None
    if isinstance(asn, dict):
        as_text = "AS{} {}".format(asn.get("asn"), asn.get("name") or "").strip()
    elif asn is not None:
        as_text = "AS{}".format(asn)
    return {
        "query": data.get("ip"),
        "country": data.get("country"),
        "countryCode": data.get("country_code"),
        "regionName": data.get("region"),
        "city": data.get("city"),
        "zip": data.get("postal"),
        "timezone": timezone_id,
        "isp": data.get("isp") or connection.get("isp"),
        "org": data.get("org") or connection.get("org"),
        "as": as_text,
        "lat": data.get("latitude"),
        "lon": data.get("longitude"),
        "source": "ipwho.is",
    }


def _is_dns_error(exc: BaseException) -> bool:
    """True when an exception chain contains a DNS resolution failure."""
    seen: Optional[BaseException] = exc
    visited: set[int] = set()
    while seen is not None and id(seen) not in visited:
        visited.add(id(seen))
        if isinstance(seen, socket.gaierror):
            return True
        seen = getattr(seen, "__cause__", None) or getattr(seen, "__context__", None)
    message = str(exc)
    return "Name or service not known" in message or "getaddrinfo" in message


def _fetch_ip_json(
    session: requests.Session, url: str, timeout: int, service: str,
) -> tuple[Optional[dict], Optional[dict]]:
    """GET one IP-lookup URL. Returns ``(data, error)`` — exactly one is set.

    ``data`` is the normalized lookup dict on success. ``error`` is a
    structured diagnostic ``{"reason", "detail"}`` with reason one of:
    ``dns`` (name resolution failed), ``connection`` (could not connect),
    ``timeout``, ``rejected`` (HTTP 403), ``rate_limited`` (HTTP 429),
    ``http`` (other non-200 status), ``invalid_json``, ``api_fail``
    (the service answered but refused the lookup, with its message) or
    ``invalid_reply`` (a JSON object was not returned). Failures are
    never silently swallowed — the caller gets the reason.
    """
    try:
        response = safe_fetch(session, url, timeout=timeout)
    except SSRFBlockedError as exc:
        reason = "dns" if isinstance(exc, DNSResolutionError) else "blocked"
        return None, {
            "reason": reason,
            "detail": "Request to {} was not sent: {}.".format(
                service, describe_fetch_error(exc)),
        }
    except requests.exceptions.Timeout:
        return None, {
            "reason": "timeout",
            "detail": "Request to {} timed out after {}s.".format(service, timeout),
        }
    except requests.exceptions.ConnectionError as exc:
        if _is_dns_error(exc):
            return None, {
                "reason": "dns",
                "detail": "Could not resolve {} (DNS failure). "
                          "Check the DNS settings and try again.".format(service),
            }
        return None, {
            "reason": "connection",
            "detail": "Could not connect to {} (no route / connection refused). "
                      "Check the internet connection.".format(service),
        }
    except requests.RequestException as exc:
        return None, {
            "reason": "connection",
            "detail": "Request to {} failed: {}.".format(service, exc),
        }
    if response.status_code == 403:
        return None, {
            "reason": "rejected",
            "detail": "{} rejected the request (HTTP 403). The service refused "
                      "this request — it is not a connection problem.".format(service),
        }
    if response.status_code == 429:
        retry_after = None
        try:
            retry_after = response.headers.get("Retry-After")
        except Exception:
            retry_after = None
        detail = "{} rate-limited the request (HTTP 429).".format(service)
        if retry_after:
            detail += " Retry after {}s.".format(retry_after)
        detail += " Wait and try again."
        return None, {"reason": "rate_limited", "detail": detail}
    if response.status_code != 200:
        return None, {
            "reason": "http",
            "detail": "{} returned HTTP {}.".format(service, response.status_code),
        }
    try:
        payload = response.json()
    except ValueError:
        return None, {
            "reason": "invalid_json",
            "detail": "{} returned a response that is not valid JSON.".format(service),
        }
    if not isinstance(payload, dict):
        return None, {
            "reason": "invalid_reply",
            "detail": "{} returned an unexpected response (not a JSON object).".format(service),
        }
    if service == "ip-api.com":
        if payload.get("status") != "success":
            return None, {
                "reason": "api_fail",
                "detail": "ip-api.com refused the lookup: {}.".format(
                    payload.get("message") or "status={}".format(payload.get("status"))),
            }
        return _normalize_ip_api(payload), None
    # ipwho.is
    if payload.get("success") is not True:
        return None, {
            "reason": "api_fail",
            "detail": "ipwho.is refused the lookup: {}.".format(
                payload.get("message") or "success=false"),
        }
    return _normalize_ipwhois(payload), None


def ip_api_lookup_detailed(ip: str, timeout: int = 10) -> dict:
    """Look up one IPv4 address and return a structured result::

        {"data": <normalized dict> | None,
         "source": "ipwho.is" | "ip-api.com" | None,
         "error": {"reason": ..., "detail": ...} | None}

    Provider order (MD's specification):
    1. PRIMARY: ipwho.is over HTTPS (free, no key, 1,000 req/day).
    2. FALLBACK: ip-api.com — HTTPS first; on HTTP 403 retry ONCE over
       plain HTTP, because the ip-api.com free tier is HTTP-only
       (HTTPS is a paid Pro feature). No provider is hammered: on a
       429 the other provider is tried once, then the lookup stops
       and reports the Retry-After value when the provider sent one.

    The input must be a PUBLIC IPv4 address — private, loopback,
    link-local, CGNAT, reserved, multicast and unspecified addresses
    are rejected before any request (reason ``not_public``), so a
    local IP is never reported as a public geolocation result.
    ``data`` is None only when both providers failed; ``error`` then
    explains why (not-public, DNS, connection, timeout, HTTP 403,
    rate limit, bad JSON or the provider's own refusal) instead of
    the old misleading "no internet?". No API keys are used.
    """
    if not is_valid_ipv4(ip):
        return {
            "data": None, "source": None,
            "error": {"reason": "invalid_ip",
                      "detail": "Not a valid IPv4 address: {}".format(ip)},
        }
    address = ipaddress.ip_address(ip)
    if not _is_public_ipv4(address):
        return {
            "data": None, "source": None,
            "error": {"reason": "not_public",
                      "detail": "{} is not a public IP address ({}). "
                                "Geolocation only works for public IPs.".format(
                                    ip, _non_public_kind(address))},
        }
    session = get_session(timeout=timeout, retries=1)
    try:
        data, error = _fetch_ip_json(
            session, IPWHOIS_URL.format(ip), timeout, "ipwho.is")
        if data is not None:
            return {"data": data, "source": "ipwho.is", "error": None}
        primary_error = error
        fb_data, fb_error = _fetch_ip_json(
            session, IP_API_URL_HTTPS.format(ip), timeout, "ip-api.com")
        if fb_data is None and fb_error and fb_error.get("reason") == "rejected":
            # Free tier is HTTP-only: HTTPS answered 403, retry once over HTTP.
            fb_data, fb_error = _fetch_ip_json(
                session, IP_API_URL_HTTP.format(ip), timeout, "ip-api.com")
        if fb_data is not None:
            return {"data": fb_data, "source": "ip-api.com", "error": None}
        detail = (primary_error or {}).get("detail") or "Lookup failed."
        if fb_error:
            detail += " Fallback (ip-api.com) also failed: {}".format(fb_error["detail"])
        return {
            "data": None, "source": None,
            "error": {"reason": (primary_error or {}).get("reason", "lookup_failed"),
                      "detail": detail},
        }
    finally:
        try:
            session.close()
        except Exception:
            pass


def ip_api_lookup(ip: str, timeout: int = 10) -> Optional[dict]:
    """Look up one public IPv4 address; returns the normalized dict or None.

    This is the ONLY IP-geolocation implementation in ISF — the IP
    tracker, My IP and VPN check all share it instead of
    re-implementing the same call. PRIMARY provider is ipwho.is over
    HTTPS (free, no key); FALLBACK is ip-api.com — HTTPS first, and
    on HTTP 403 retried once over plain HTTP, because the ip-api.com
    free tier is HTTP-only (HTTPS is a paid Pro feature and answers
    403). The dict's ``source`` key says which service answered.
    Non-public IPs are rejected before any request. Use
    ``ip_api_lookup_detailed`` when the caller needs to know WHY a
    lookup failed.

    The IP is validated here (defense in depth — callers validate
    too) because it is interpolated into the request path: an
    unvalidated value could change the API path (``/``, ``?`` or
    ``..`` in the string would reach a different endpoint).
    """
    return ip_api_lookup_detailed(ip, timeout=timeout)["data"]


# ---------------------------------------------------------------------------
# SSRF protection (introduced in v5.0.2)
#
# Every tool that fetches a user-supplied URL must go through
# ``safe_fetch()``. It validates the scheme and hostname, resolves the
# host with a real timeout, refuses any address that is not a public
# Internet address, re-validates after every redirect hop, caps the
# number of hops and the response body, and never silently weakens
# security when validation fails (it raises ``SSRFBlockedError``).
#
# Connection pinning: the addresses returned by that one validated
# resolution are the only addresses the TCP connection may use. The
# transport is pinned to a validated IP while the Host header, TLS
# SNI and certificate hostname check keep using the original
# hostname, so a DNS answer that changes after validation cannot
# move the connection to a different address.
# ---------------------------------------------------------------------------

#: Networks that must never be fetched by ISF tools: loopback, private
#: (RFC 1918), link-local, CGNAT/shared, documentation, benchmarking,
#: reserved, multicast and cloud-metadata ranges (IPv4 and IPv6).
BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),        # "this network"
    ipaddress.ip_network("10.0.0.0/8"),       # RFC 1918 private
    ipaddress.ip_network("100.64.0.0/10"),    # CGNAT / shared (incl. Alibaba metadata 100.100.100.200)
    ipaddress.ip_network("127.0.0.0/8"),      # loopback
    ipaddress.ip_network("169.254.0.0/16"),   # link-local (incl. cloud metadata 169.254.169.254)
    ipaddress.ip_network("172.16.0.0/12"),    # RFC 1918 private
    ipaddress.ip_network("192.0.0.0/24"),     # IETF protocol assignments
    ipaddress.ip_network("192.0.2.0/24"),     # TEST-NET-1 (documentation)
    ipaddress.ip_network("192.168.0.0/16"),   # RFC 1918 private
    ipaddress.ip_network("198.18.0.0/15"),    # benchmarking
    ipaddress.ip_network("198.51.100.0/24"),  # TEST-NET-2 (documentation)
    ipaddress.ip_network("203.0.113.0/24"),   # TEST-NET-3 (documentation)
    ipaddress.ip_network("224.0.0.0/4"),      # multicast
    ipaddress.ip_network("240.0.0.0/4"),      # reserved
    ipaddress.ip_network("255.255.255.255/32"),
    ipaddress.ip_network("::1/128"),          # IPv6 loopback
    ipaddress.ip_network("::/128"),           # IPv6 unspecified
    ipaddress.ip_network("64:ff9b::/96"),     # IPv4-embedded (well-known prefix)
    ipaddress.ip_network("100::/64"),         # IPv6 discard-only
    ipaddress.ip_network("2001::/32"),        # Teredo
    ipaddress.ip_network("2001:db8::/32"),    # documentation
    ipaddress.ip_network("fc00::/7"),         # unique local
    ipaddress.ip_network("fe80::/10"),        # link-local
    ipaddress.ip_network("ff00::/8"),         # multicast
)

#: Hostnames that are never fetched, even if they resolve to a public IP.
BLOCKED_HOSTNAMES = frozenset({"localhost", "metadata", "metadata.google.internal"})

#: Maximum redirect hops followed by ``safe_fetch``.
MAX_REDIRECTS = 5

#: Maximum response body kept in memory (1 MB). Larger bodies are cut.
MAX_RESPONSE_BYTES = 1_000_000

#: Longest URL the guard will fetch. Anything longer is malformed input,
#: not a real target (scanner payloads stay far below this).
MAX_URL_LENGTH = 8192

#: Headers that must never travel to a different origin on a redirect.
SENSITIVE_HEADERS = frozenset({
    "authorization", "proxy-authorization", "cookie", "x-api-key",
    "x-auth-token", "api-key",
})

#: Non-canonical numeric host forms (decimal / hex / octal / short IPv4)
#: that some resolvers still read as an IP address: 2130706433,
#: 0x7f000001, 0177.0.0.1, 127.1. Only a canonical dotted quad or a
#: real hostname may pass.
_NUMERIC_HOST_RE = re.compile(
    r"^(0[xX][0-9a-fA-F]+|\d+)(\.(0[xX][0-9a-fA-F]+|\d+))*$")

#: One DNS label in ASCII (after IDNA encoding): letters/digits, inner
#: hyphens only, never starting or ending with a hyphen.
_HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")

#: Redirect status codes that carry a Location header.
_REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})


class SSRFBlockedError(ValueError):
    """Raised when a URL is refused by the SSRF guard.

    A ``ValueError`` subclass so callers can treat a blocked fetch as
    invalid input; distinct from ``requests`` errors so tools can print
    a clear "blocked" message instead of a generic connection error.

    ``code`` is the stable machine-readable error classification:
    ``SSRF_POLICY_BLOCKED`` for a policy refusal. Subclasses carry
    their own codes for failures that are NOT policy blocks, so a DNS
    failure is never reported as an SSRF block again.
    """

    code = "SSRF_POLICY_BLOCKED"


class DNSResolutionError(SSRFBlockedError):
    """The hostname could not be resolved (NXDOMAIN, SERVFAIL, timeout).

    This is a DNS failure, not an SSRF policy block. It subclasses
    ``SSRFBlockedError`` only so existing ``except SSRFBlockedError``
    handlers keep failing closed; check ``code`` (or the class) to
    tell it apart from a policy refusal.
    """

    code = "DNS_RESOLUTION_FAILED"


class RedirectBlockedError(SSRFBlockedError):
    """A redirect was refused: private target, loop, or too many hops."""

    code = "REDIRECT_BLOCKED"


class MalformedURLError(SSRFBlockedError):
    """The URL itself is malformed and was refused before any fetch.

    Embedded credentials, spaces or control characters, backslashes,
    a bad port, a non-canonical numeric host, or an invalid hostname
    all land here — the request never reaches DNS or the network.
    """

    code = "MALFORMED_URL"


class ScopeBlockedError(SSRFBlockedError):
    """The scope manager refused this fetch before any contact.

    Phase 5: a user-declared scope (allowed hosts/paths, exclusions,
    request budget, rate limit) is enforced here in the shared fetch
    layer. Subclasses ``SSRFBlockedError`` so every existing handler
    fails closed; ``code`` tells it apart from an SSRF policy block.
    """

    code = "SCOPE_BLOCKED"


# --- Active scope (Phase 5) -------------------------------------------------
# Process-wide on purpose: threaded tools must not bypass the scope.
# The CLI runs one tool at a time and API mode serialises jobs.
_active_scope = None
_active_scope_lock = threading.Lock()


def set_active_scope(scope):
    """Install the scope enforced by safe_fetch/safe_post; returns old."""
    global _active_scope
    with _active_scope_lock:
        previous = _active_scope
        _active_scope = scope
        return previous


def get_active_scope():
    """The currently enforced scope, or None."""
    with _active_scope_lock:
        return _active_scope


@contextmanager
def active_scope(scope):
    """Enforce ``scope`` for the duration of the block (restores after)."""
    previous = set_active_scope(scope)
    try:
        yield scope
    finally:
        set_active_scope(previous)


def _enforce_scope_url(url, scope=None):
    """Scope-check one URL before DNS/network; raise ScopeBlockedError."""
    effective = scope if scope is not None else get_active_scope()
    if effective is None:
        return
    try:
        effective.acquire_url(url)
    except ValueError as exc:
        if str(getattr(exc, "code", "")).startswith("SCOPE"):
            error = ScopeBlockedError(str(exc))
            error.code = exc.code
            raise error from exc
        raise


def _enforce_scope_host(host, scope=None):
    """Scope-check one bare host before DNS/network."""
    effective = scope if scope is not None else get_active_scope()
    if effective is None:
        return
    try:
        effective.acquire_host(host)
    except ValueError as exc:
        if str(getattr(exc, "code", "")).startswith("SCOPE"):
            error = ScopeBlockedError(str(exc))
            error.code = exc.code
            raise error from exc
        raise


def enforce_scope_host(host, scope=None, count=True):
    """Scope-check one bare host before DNS/network contact (Phase 6).

    Public entry point for DNS and direct-socket tools, which do not
    go through ``safe_fetch``: the subdomain finder's per-name DNS
    validation, DNS lookup/timing queries and IP-version resolution
    all call this first, so a name outside the declared scope is
    refused before the resolver is touched. With ``count=True``
    (default) the lookup also spends one unit of the scope request
    budget and obeys the rate limit, exactly like one fetch;
    ``count=False`` is a host-restriction check only, for connection
    tools whose target was already accounted for.
    Raises ScopeBlockedError when refused; no-op without a scope.
    """
    effective = scope if scope is not None else get_active_scope()
    if effective is None:
        return
    if count:
        _enforce_scope_host(host, scope=effective)
        return
    reason = effective.check_host(host)
    if reason:
        raise ScopeBlockedError(
            "Scope blocked: {}. The lookup was not made.".format(reason))


def enforce_scope_url(url, scope=None):
    """Scope-check one URL before DNS/network contact (Phase 6)."""
    _enforce_scope_url(url, scope=scope)


def describe_fetch_error(exc: BaseException) -> str:
    """Human label for a fetch-guard error, with the correct category.

    A DNS failure reads "DNS resolution failed: ...", never
    "Blocked by SSRF protection".
    """
    if isinstance(exc, ScopeBlockedError):
        return str(exc)
    if isinstance(exc, DNSResolutionError):
        return "DNS resolution failed: {}".format(exc)
    if isinstance(exc, RedirectBlockedError):
        return "Redirect blocked: {}".format(exc)
    if isinstance(exc, MalformedURLError):
        return "Invalid URL: {}".format(exc)
    return "Blocked by SSRF protection: {}".format(exc)


def is_public_ip(ip_text: str) -> bool:
    """Return True only when the text is a routable public IP address.

    Rejects loopback, private, link-local, reserved, multicast and
    unspecified addresses, plus every range in ``BLOCKED_NETWORKS``.
    """
    try:
        ip = ipaddress.ip_address((ip_text or "").strip())
    except ValueError:
        return False
    # IPv4-mapped IPv6 addresses (::ffff:8.8.8.8) are judged differently by
    # different Python patch versions (is_reserved changed in 3.12.4), so
    # unwrap them and judge the mapped IPv4 address itself. The verdict is
    # then identical everywhere: mapped public stays public, mapped private
    # stays blocked.
    if ip.version == 6 and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_reserved
        or ip.is_multicast
        or ip.is_unspecified
    ):
        return False
    for network in BLOCKED_NETWORKS:
        if ip.version == network.version and ip in network:
            return False
    return True


def resolve_hostname_detailed(
    host: str, timeout: float = 5.0
) -> tuple[list[str], str]:
    """Resolve a hostname, returning ``(ips, error_detail)``.

    ``error_detail`` is "" on success; on failure it names the real
    reason (the ``gaierror`` message, or a timeout) instead of being
    swallowed, so callers can report DNS_RESOLUTION_FAILED accurately
    instead of mislabelling it as an SSRF block.
    """
    def _lookup() -> tuple[list[str], str]:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, OSError, UnicodeError) as exc:
            return [], "{}: {}".format(type(exc).__name__, exc)
        seen: list[str] = []
        for info in infos:
            ip = info[4][0]
            if ip not in seen:
                seen.append(ip)
        if not seen:
            return [], "resolver returned no addresses"
        return seen, ""

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(_lookup)
        try:
            return future.result(timeout=max(0.1, timeout))
        except Exception:
            return [], "DNS lookup timed out after {}s".format(timeout)
    finally:
        # Do not wait for a stalled lookup; the worker thread is a
        # daemon thread and finishes on its own.
        pool.shutdown(wait=False, cancel_futures=True)


def resolve_hostname(host: str, timeout: float = 5.0) -> list[str]:
    """Resolve a hostname to its IP addresses, with a real timeout.

    Returns a de-duplicated list of IP strings, or an empty list when
    resolution fails or times out. ``socket.getaddrinfo`` has no timeout
    of its own, so the lookup runs in a worker thread and the call
    gives up after ``timeout`` seconds. Use
    ``resolve_hostname_detailed`` when the failure reason matters.
    """
    ips, _detail = resolve_hostname_detailed(host, timeout=timeout)
    return ips


def _idna_host(host: str) -> str:
    """ASCII (IDNA) form of a hostname; MalformedURLError if unencodable."""
    try:
        return host.encode("idna").decode("ascii")
    except (UnicodeError, ValueError) as exc:
        raise MalformedURLError("Host {!r} is not a valid hostname.".format(host)) from exc


def _resolve_and_validate(url: str, allow_private: bool = False,
                          dns_timeout: float = 5.0):
    """Validate one URL and resolve its host exactly once.

    Returns ``(url, scheme, host, port, ips)`` where ``host`` is the
    ASCII hostname (or literal IP text) used for the Host header, TLS
    SNI and certificate checks, and ``ips`` is the validated address
    list the connection must be pinned to. Raises
    ``SSRFBlockedError`` for a non-HTTP(S) scheme, a missing/blocked
    hostname, an invalid port, or any resolved address that is not
    public (unless ``allow_private``); ``DNSResolutionError`` when
    the name does not resolve.
    """
    if not url or not isinstance(url, str) or not url.strip():
        raise MalformedURLError("Empty URL.")
    cleaned = url.strip()
    if len(cleaned) > MAX_URL_LENGTH:
        raise MalformedURLError(
            "URL is longer than {} characters.".format(MAX_URL_LENGTH))
    # Spaces, control characters and backslashes are parser-confusion
    # material: different parsers read the same text as different
    # hosts. A real URL percent-encodes them.
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise MalformedURLError(
            "URL contains spaces or control characters.")
    if "\\" in cleaned:
        raise MalformedURLError("URL contains a backslash.")
    # A fragment is never sent to a server; drop it so it cannot
    # disguise the real target or fake a redirect loop.
    cleaned = cleaned.split("#", 1)[0]
    try:
        parsed = urlparse(cleaned)
        host = parsed.hostname
    except ValueError as exc:
        raise MalformedURLError(
            "URL could not be parsed: {}".format(exc)) from exc
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SSRFBlockedError(
            "Only http:// and https:// URLs are allowed (got {!r}).".format(
                parsed.scheme or "no scheme"
            )
        )
    if not parsed.netloc or not host:
        raise MalformedURLError("URL has no host.")
    if parsed.username is not None or parsed.password is not None:
        raise MalformedURLError(
            "URLs with embedded credentials (user:pass@host) are not "
            "allowed.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise MalformedURLError(
            "URL has an invalid port: {}".format(exc)) from exc
    if parsed.netloc.endswith(":"):
        raise MalformedURLError("URL has an empty port.")
    if port is not None and not 1 <= port <= 65535:
        raise MalformedURLError(
            "URL port {} is out of range.".format(port))
    if port is None:
        port = 443 if scheme == "https" else 80
    lowered = host.lower().rstrip(".")
    if lowered in BLOCKED_HOSTNAMES or lowered.endswith(".localhost"):
        raise SSRFBlockedError("Host {!r} is blocked.".format(host))
    if "%" in host:
        # Percent-encoded hosts and IPv6 zone ids (%25eth0) are read
        # differently by different resolvers.
        raise MalformedURLError(
            "Host {!r} contains a percent sign.".format(host))
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if literal.version == 4 and str(literal) != host:
            raise MalformedURLError(
                "IP address {!r} is not in canonical form.".format(host))
        if not allow_private and not is_public_ip(host):
            raise SSRFBlockedError(
                "IP address {} is not a public address.".format(host)
            )
        # Connect to the unwrapped address for IPv4-mapped IPv6, the
        # same address is_public_ip judged.
        connect_ip = host
        if literal.version == 6 and literal.ipv4_mapped is not None:
            connect_ip = str(literal.ipv4_mapped)
        return cleaned, scheme, host, port, [connect_ip]
    if ":" in host:
        raise MalformedURLError(
            "Host {!r} is not a valid IP address.".format(host))
    if _NUMERIC_HOST_RE.match(host.rstrip(".")):
        raise MalformedURLError(
            "Host {!r} is a non-canonical numeric address form.".format(
                host))
    ascii_host = _idna_host(host.rstrip(".")).lower()
    if not ascii_host or len(ascii_host) > 253 or any(
            not _HOST_LABEL_RE.match(label)
            for label in ascii_host.split(".")):
        raise MalformedURLError(
            "Host {!r} is not a valid hostname.".format(host))
    ips, dns_error = resolve_hostname_detailed(
        ascii_host, timeout=max(0.1, dns_timeout))
    if not ips:
        raise DNSResolutionError(
            "Could not resolve host {!r} ({}).".format(
                host, dns_error or "DNS resolution failed"))
    # De-duplicate, keep resolver order, unwrap IPv4-mapped forms.
    pinned: list[str] = []
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise SSRFBlockedError(
                "Host {!r} resolved to an invalid address ({!r}).".format(host, ip))
        if addr.version == 6 and addr.ipv4_mapped is not None:
            ip = str(addr.ipv4_mapped)
        if ip not in pinned:
            pinned.append(ip)
    if not allow_private:
        bad = [ip for ip in pinned if not is_public_ip(ip)]
        if bad:
            raise SSRFBlockedError(
                "Host {!r} resolves to a non-public address ({}).".format(
                    host, ", ".join(bad)
                )
            )
    return cleaned, scheme, ascii_host, port, pinned


def _validate_fetch_url(url: str, allow_private: bool = False) -> str:
    """Validate one URL before it is fetched. Returns the URL.

    Kept for callers that only need the check; ``safe_fetch`` and
    ``safe_post`` use ``_resolve_and_validate`` so the validated
    addresses are also the pinned connection addresses.
    """
    cleaned, _scheme, _host, _port, _ips = _resolve_and_validate(
        url, allow_private=allow_private)
    return cleaned


def resolve_and_validate_host(
    host: str, allow_private: bool = False, timeout: float = 5.0
) -> tuple[str, list[str]]:
    """Validate a bare host and resolve it exactly once, for pinning.

    The socket-level counterpart of ``safe_fetch`` for tools that do
    not speak HTTP (SSL certificate fetch, WHOIS): returns
    ``(ascii_host, ips)`` where ``ips`` is the validated address list
    the caller must connect to directly — the name is never resolved
    a second time for the connection, so a DNS answer that changes
    after validation cannot move the connection elsewhere. Any
    non-public resolved address blocks the connection unless
    ``allow_private``. Raises ``MalformedURLError`` for a bad host,
    ``SSRFBlockedError`` for a blocked/non-public target and
    ``DNSResolutionError`` when the name does not resolve.
    """
    cleaned = (host or "").strip().rstrip(".")
    if not cleaned:
        raise MalformedURLError("Empty host.")
    _enforce_scope_host(cleaned)
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned) or "\\" in cleaned:
        raise MalformedURLError(
            "Host {!r} contains spaces or control characters.".format(host))
    lowered = cleaned.lower()
    if lowered in BLOCKED_HOSTNAMES or lowered.endswith(".localhost"):
        raise SSRFBlockedError("Host {!r} is blocked.".format(host))
    if "%" in cleaned:
        raise MalformedURLError(
            "Host {!r} contains a percent sign.".format(host))
    try:
        literal = ipaddress.ip_address(cleaned)
    except ValueError:
        literal = None
    if literal is not None:
        if literal.version == 4 and str(literal) != cleaned:
            raise MalformedURLError(
                "IP address {!r} is not in canonical form.".format(host))
        if not allow_private and not is_public_ip(cleaned):
            raise SSRFBlockedError(
                "IP address {} is not a public address.".format(cleaned))
        connect_ip = cleaned
        if literal.version == 6 and literal.ipv4_mapped is not None:
            connect_ip = str(literal.ipv4_mapped)
        return cleaned, [connect_ip]
    if ":" in cleaned:
        raise MalformedURLError(
            "Host {!r} is not a valid IP address.".format(host))
    if _NUMERIC_HOST_RE.match(cleaned):
        raise MalformedURLError(
            "Host {!r} is a non-canonical numeric address form.".format(host))
    ascii_host = _idna_host(cleaned).lower()
    if not ascii_host or len(ascii_host) > 253 or any(
            not _HOST_LABEL_RE.match(label)
            for label in ascii_host.split(".")):
        raise MalformedURLError(
            "Host {!r} is not a valid hostname.".format(host))
    ips, dns_error = resolve_hostname_detailed(ascii_host, timeout=timeout)
    if not ips:
        raise DNSResolutionError(
            "Could not resolve host {!r} ({}).".format(
                host, dns_error or "DNS resolution failed"))
    pinned: list[str] = []
    for ip in ips:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            raise SSRFBlockedError(
                "Host {!r} resolved to an invalid address ({!r}).".format(host, ip))
        if addr.version == 6 and addr.ipv4_mapped is not None:
            ip = str(addr.ipv4_mapped)
        if ip not in pinned:
            pinned.append(ip)
    if not allow_private:
        bad = [ip for ip in pinned if not is_public_ip(ip)]
        if bad:
            raise SSRFBlockedError(
                "Host {!r} resolves to a non-public address ({}).".format(
                    host, ", ".join(bad)))
    return ascii_host, pinned


def escape_markup(text: object) -> str:
    """Escape untrusted text for safe interpolation into Rich markup.

    A target, banner, header value or error message containing
    ``[/foo]`` would otherwise raise Rich's ``MarkupError`` (crashing
    the error path itself) and ``[red]`` would silently restyle or
    swallow output. Every user/server-controlled value printed inside
    a markup string goes through here first.
    """
    return str(text).replace("[", "\\[")


class _PinnedHTTPAdapter(HTTPAdapter):
    """HTTP adapter whose connection pool can only reach one IP.

    The request URL keeps the original hostname, so requests builds
    the Host header and path from it; the pool host is replaced with
    the validated IP, and for HTTPS the TLS SNI
    (``server_hostname``) and certificate hostname check
    (``assert_hostname``) are pinned to the original hostname.
    Certificate verification itself is untouched.
    """

    def __init__(self, pinned_ip: str, server_hostname: str, scheme: str,
                 max_retries=None):
        if max_retries is None:
            super().__init__()
        else:
            super().__init__(max_retries=max_retries)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname
        self._scheme = scheme

    def _pool_kwargs(self, pool_kwargs: dict) -> dict:
        if self._scheme == "https":
            pool_kwargs = dict(pool_kwargs)
            pool_kwargs["assert_hostname"] = self._server_hostname
            pool_kwargs["server_hostname"] = self._server_hostname
        return pool_kwargs

    def build_connection_pool_key_attributes(self, request, verify, cert=None):
        # requests >= 2.32 path.
        host_params, pool_kwargs = super().build_connection_pool_key_attributes(
            request, verify, cert)
        host_params = dict(host_params)
        host_params["host"] = self._pinned_ip
        return host_params, self._pool_kwargs(pool_kwargs)

    def get_connection(self, url, proxies=None):
        # requests < 2.32 path (send() calls this instead).
        parsed = urlparse(url)
        port = parsed.port or (443 if self._scheme == "https" else 80)
        return self.poolmanager.connection_from_host(
            self._scheme, host=self._pinned_ip, port=port,
            pool_kwargs=self._pool_kwargs({}))


def _clone_session_for_pinned(session, scheme: str, pinned_ip: str,
                              server_hostname: str,
                              strip_sensitive: bool = False,
                              method: str = "GET"):
    """A per-request session clone carrying the pinned adapter.

    Cloning (instead of mounting on the caller's session) keeps
    threaded tools safe: two fetches for different hosts never share
    an adapter. Headers, cookies, auth, verify/cert settings and the
    original adapter's retry policy carry over; environment proxies
    are disabled so a proxy can never resolve the name instead.
    """
    clone = requests.Session()
    clone.headers.update(session.headers)
    if strip_sensitive:
        for name in list(clone.headers):
            if name.lower() in SENSITIVE_HEADERS:
                del clone.headers[name]
    try:
        clone.cookies.update(session.cookies)
    except Exception:
        pass
    clone.auth = None if strip_sensitive else session.auth
    clone.params = dict(getattr(session, "params", {}) or {})
    clone.verify = session.verify
    clone.cert = session.cert
    clone.trust_env = False
    max_retries = None
    try:
        original = session.get_adapter(scheme + "://")
        max_retries = getattr(original, "max_retries", None)
    except Exception:
        max_retries = None
    if str(method).upper() not in ("GET", "HEAD", "OPTIONS", "PUT",
                                    "DELETE"):
        # Non-idempotent requests are never retried automatically,
        # whatever retry policy the caller's session carries.
        max_retries = 0
    adapter = _PinnedHTTPAdapter(
        pinned_ip, server_hostname, scheme, max_retries=max_retries)
    clone.mount(scheme + "://", adapter)
    return clone


def _is_connect_failure(exc: BaseException) -> bool:
    """True when the failure happened while connecting (nothing sent)."""
    if isinstance(exc, requests.exceptions.ConnectTimeout):
        return True
    seen: Optional[BaseException] = exc
    visited: set[int] = set()
    while seen is not None and id(seen) not in visited:
        visited.add(id(seen))
        if type(seen).__name__ in ("NewConnectionError", "ConnectTimeoutError"):
            return True
        seen = getattr(seen, "__cause__", None) or getattr(seen, "__context__", None)
    return "Failed to establish a new connection" in str(exc)


def _pinned_request(session, method: str, url: str, scheme: str, host: str,
                    port: int, ips: list[str], *, timeout: int,
                    headers: Optional[dict], data=None, json_body=None,
                    params=None, strip_sensitive: bool = False,
                    deadline: Optional[float] = None):
    """One HTTP request pinned to a validated IP.

    Tries each validated address in resolver order when the connect
    itself fails; any other failure (TLS, timeout, protocol) stops
    at once. Non-``requests.Session`` objects (test doubles in the
    test suite) keep their own transport — every session ISF itself
    creates goes through the pinned clone.
    """
    request_headers = dict(headers or {})
    if strip_sensitive:
        request_headers = {
            k: v for k, v in request_headers.items()
            if k.lower() not in SENSITIVE_HEADERS
        }
    if not any(k.lower() == "host" for k in request_headers):
        host_header = "[{}]".format(host) if ":" in host else host
        default_port = 443 if scheme == "https" else 80
        if port != default_port:
            host_header = "{}:{}".format(host_header, port)
        request_headers["Host"] = host_header
    kwargs: dict = {
        "timeout": timeout,
        "allow_redirects": False,
        "stream": True,
        "headers": request_headers,
        # A proxy would resolve the hostname itself and defeat pinning.
        "proxies": {"http": None, "https": None},
    }
    if data is not None:
        kwargs["data"] = data
    if json_body is not None:
        kwargs["json"] = json_body
    if params is not None:
        kwargs["params"] = params
    if not isinstance(session, requests.Session):
        return session.request(method, url, **kwargs) \
            if hasattr(session, "request") else session.get(url, **kwargs)
    last_error: Optional[BaseException] = None
    # Cap the addresses tried and share ONE deadline across all of
    # them: many resolved IPs must not multiply the total wait.
    for pinned_ip in ips[:8]:
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise requests.exceptions.Timeout(
                    "Fetch deadline exceeded while connecting.")
            kwargs["timeout"] = max(0.1, min(float(timeout), remaining))
        clone = _clone_session_for_pinned(
            session, scheme, pinned_ip, host,
            strip_sensitive=strip_sensitive, method=method)
        try:
            response = clone.request(method, url, **kwargs)
        except requests.exceptions.SSLError:
            clone.close()
            raise
        except requests.exceptions.ConnectionError as exc:
            clone.close()
            last_error = exc
            if _is_connect_failure(exc):
                continue
            raise
        except BaseException:
            clone.close()
            raise
        # Carry any cookies the response set back to the caller's
        # session, then keep the clone alive only through the
        # streamed body read in _read_capped (response.close()).
        try:
            session.cookies.update(clone.cookies)
        except Exception:
            pass
        response.isf_pinned_ip = pinned_ip
        response.isf_pinned_clone = clone
        return response
    assert last_error is not None
    raise last_error


def _read_capped(response: requests.Response, max_bytes: int,
                 deadline: Optional[float] = None) -> None:
    """Read at most ``max_bytes`` of a streamed body into the response.

    After this call ``response.content`` / ``response.text`` return the
    capped body, and ``response.isf_body_truncated`` says whether the
    server sent more. The body is read in chunks against the shared
    fetch ``deadline``: a slow-drip server (one byte just inside the
    socket timeout, forever) hits the deadline and raises
    ``requests.exceptions.Timeout`` instead of holding the tool.
    Falls back to slicing ``response.content`` for test-double
    responses that have no ``raw`` stream.
    """
    truncated = False
    raw = getattr(response, "raw", None)
    if raw is not None:
        chunks = []
        total = 0
        try:
            while total <= max_bytes:
                if deadline is not None and \
                        time.monotonic() >= deadline:
                    raise requests.exceptions.Timeout(
                        "Fetch deadline exceeded while reading "
                        "the response body.")
                want = min(65536, max_bytes + 1 - total)
                chunk = raw.read(want, decode_content=True) or b""
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            data = b"".join(chunks)
            truncated = len(data) > max_bytes
            response._content = data[:max_bytes]
        except requests.exceptions.Timeout:
            try:
                response.close()
            except Exception:
                pass
            raise
        except Exception:
            truncated = False
            try:
                data = response.content or b""
                truncated = len(data) > max_bytes
                response._content = data[:max_bytes]
            except Exception:
                response._content = b""
    else:
        try:
            data = response.content or b""
        except Exception:
            data = b""
        truncated = len(data) > max_bytes
        response._content = data[:max_bytes]
    response.isf_body_truncated = truncated
    try:
        response.close()
    except Exception:
        pass


def _close_pinned_clone(response) -> None:
    clone = getattr(response, "isf_pinned_clone", None)
    if clone is not None:
        try:
            clone.close()
        except Exception:
            pass


def _close_pinned_response(response) -> None:
    try:
        response.close()
    except Exception:
        pass
    _close_pinned_clone(response)


def _safe_request(session, method: str, url: str, *, timeout: int,
                  max_redirects: int, max_bytes: int,
                  headers: Optional[dict], allow_private: bool,
                  follow_redirects: bool, data=None, json_body=None,
                  params=None, scope=None) -> requests.Response:
    """Shared pinned transport behind ``safe_fetch`` / ``safe_post``.

    One total deadline (``2 * timeout``) covers DNS, every
    redirect hop, every pinned address tried and the body read,
    so no combination of slow DNS, many IPs, redirect chains or
    a slow-drip body can hold the caller beyond it (beyond one
    in-flight socket operation, itself capped by the remaining
    time).
    """
    budget = max(1.0, float(timeout)) * 2
    deadline = time.monotonic() + budget
    _enforce_scope_url(url, scope)
    current, scheme, host, port, ips = _resolve_and_validate(
        url, allow_private=allow_private,
        dns_timeout=max(0.1, min(5.0, deadline - time.monotonic())))
    max_redirects = max(0, max_redirects)
    hops = 0
    chain: list[dict[str, object]] = []  # one {"url", "status"} per hop
    visited = {current}
    strip_sensitive = False
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise requests.exceptions.Timeout(
                "Fetch deadline exceeded ({}s total).".format(timeout * 2)
            )
        hop_timeout = max(0.1, min(float(timeout), remaining))
        response = _pinned_request(
            session, method, current, scheme, host, port, ips,
            timeout=hop_timeout, headers=headers,
            data=data if hops == 0 else None,
            json_body=json_body if hops == 0 else None,
            params=params if hops == 0 else None,
            strip_sensitive=strip_sensitive,
            deadline=deadline,
        )
        chain.append({"url": current, "status": response.status_code})
        location = response.headers.get("Location") if response.headers else None
        if isinstance(location, str):
            location = location.strip()
        if (
            follow_redirects
            and response.status_code in _REDIRECT_STATUSES
            and location
        ):
            hops += 1
            if hops > max_redirects:
                _close_pinned_response(response)
                raise RedirectBlockedError(
                    "Too many redirects (more than {} hops).".format(max_redirects)
                )
            previous_origin = (scheme, host.lower(), port)
            # Scope is re-checked for the redirect target BEFORE it
            # is resolved: a redirect leaving scope is never fetched.
            try:
                _enforce_scope_url(urljoin(current, location), scope)
            except ScopeBlockedError:
                _close_pinned_response(response)
                raise
            try:
                # Re-resolve, re-validate AND re-pin for the next hop.
                # A malformed Location (credentials, backslash, bad
                # port, numeric host form) is refused here, exactly
                # like a malformed starting URL.
                next_url, next_scheme, next_host, next_port, next_ips = (
                    _resolve_and_validate(
                        urljoin(current, location),
                        allow_private=allow_private,
                        dns_timeout=max(
                            0.1, min(5.0,
                                     deadline - time.monotonic()))))
            except DNSResolutionError:
                _close_pinned_response(response)
                raise
            except SSRFBlockedError as exc:
                _close_pinned_response(response)
                raise RedirectBlockedError(
                    "Redirect blocked: {}".format(exc)) from exc
            if scheme == "https" and next_scheme == "http":
                _close_pinned_response(response)
                raise RedirectBlockedError(
                    "Redirect blocked: https to http downgrade to "
                    "{!r}.".format(next_host))
            if next_url in visited:
                _close_pinned_response(response)
                raise RedirectBlockedError(
                    "Redirect loop detected at {!r}.".format(next_url))
            visited.add(next_url)
            if (next_scheme, next_host.lower(), next_port) != previous_origin:
                # A different origin never receives the caller's
                # Authorization / Cookie / API-key headers.
                strip_sensitive = True
            current, scheme, host, port, ips = (
                next_url, next_scheme, next_host, next_port, next_ips)
            if response.status_code == 303:
                method = "GET"
            _close_pinned_response(response)
            continue
        try:
            _read_capped(response, max_bytes, deadline=deadline)
        except requests.exceptions.Timeout:
            _close_pinned_clone(response)
            raise
        _close_pinned_clone(response)
        response.isf_redirect_chain = chain
        return response


def safe_fetch(
    session: requests.Session,
    url: str,
    *,
    timeout: int = 10,
    max_redirects: int = MAX_REDIRECTS,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: Optional[dict] = None,
    allow_private: bool = False,
    follow_redirects: bool = True,
    params=None,
    scope=None,
) -> requests.Response:
    """Fetch a URL with SSRF protection. Returns the final response.

    * Only ``http://`` and ``https://`` are allowed. Malformed URLs —
      embedded credentials, spaces or control characters, backslashes,
      bad ports, non-canonical numeric hosts, invalid hostnames — are
      refused as ``MalformedURLError`` before any DNS or network use.
    * The hostname is resolved once per hop; any non-public resolved
      address blocks the fetch (unless ``allow_private``), and the
      TCP connection is pinned to a validated address — the name is
      never resolved a second time for the connection. The Host
      header, TLS SNI and certificate hostname check use the
      original hostname.
    * Redirects are followed manually, one hop at a time, and every
      hop is re-validated and re-pinned the same way — a redirect to
      an internal address, a malformed Location, an https-to-http
      downgrade, or a redirect loop is blocked instead of followed.
      Crossing to a different origin strips Authorization, Cookie and
      API-key headers so they never leak to the next host.
    * At most ``max_redirects`` hops; the total wall time is bounded
      by ``2 * timeout`` seconds (a per-hop deadline across the chain).
    * The response body is capped at ``max_bytes`` (default 1 MB).
    * The redirect chain is recorded on the returned response as
      ``response.isf_redirect_chain`` — a list of ``{"url", "status"}``
      entries, one per hop, final hop included.
    * Raises ``SSRFBlockedError`` when a URL is refused, and lets
      ``requests`` exceptions propagate for connection/timeout errors.
    """
    return _safe_request(
        session, "GET", url, timeout=timeout, max_redirects=max_redirects,
        max_bytes=max_bytes, headers=headers, allow_private=allow_private,
        follow_redirects=follow_redirects, params=params, scope=scope)


def safe_post(
    session: requests.Session,
    url: str,
    *,
    data=None,
    json_body=None,
    timeout: int = 10,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: Optional[dict] = None,
    allow_private: bool = False,
    scope=None,
) -> requests.Response:
    """POST with the same SSRF validation and connection pinning.

    Redirects are never followed for POSTs. The response body is
    capped at ``max_bytes`` and the redirect chain attribute holds
    the single hop, matching ``safe_fetch``.
    """
    return _safe_request(
        session, "POST", url, timeout=timeout, max_redirects=0,
        max_bytes=max_bytes, headers=headers, allow_private=allow_private,
        follow_redirects=False, data=data, json_body=json_body, scope=scope)


def safe_options(
    session: requests.Session,
    url: str,
    *,
    timeout: int = 10,
    max_bytes: int = MAX_RESPONSE_BYTES,
    headers: Optional[dict] = None,
    allow_private: bool = False,
    follow_redirects: bool = False,
    scope=None,
) -> requests.Response:
    """OPTIONS with the same SSRF validation and connection pinning.

    Used for CORS preflight probes. Redirects are not followed by
    default: a browser treats a redirect answer to a preflight as a
    failed preflight, so the redirect response itself is the
    evidence. TLS verification stays on, exactly as in
    ``safe_fetch``.
    """
    return _safe_request(
        session, "OPTIONS", url, timeout=timeout,
        max_redirects=MAX_REDIRECTS if follow_redirects else 0,
        max_bytes=max_bytes, headers=headers, allow_private=allow_private,
        follow_redirects=follow_redirects, scope=scope)


def is_valid_ipv4(ip: str) -> bool:
    """Return True only for a dotted-quad IPv4 address (octets 0-255).

    Rejects leading-zero octets (``01.2.3.4`` — octal confusion) and
    impossible values such as ``999.999.999.999`` that the plain
    ``^\\d{1,3}(\\.\\d{1,3}){3}$`` pattern would accept.
    """
    parts = (ip or "").strip().split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part or not part.isdigit():
            return False
        if len(part) > 1 and part.startswith("0"):
            return False
        if not 0 <= int(part) <= 255:
            return False
    return True


def is_valid_host(host: str) -> bool:
    """Return True when ``host`` is safe to use as a ping / lookup target.

    Accepts a hostname (labels of letters/digits/hyphens/underscores,
    1-63 chars each, no empty label, no leading/trailing hyphen or
    dot), a canonical IPv4 address, or an IPv6 address in plain or
    bracketed form. Rejects empty input, a leading "-" (flag
    injection), shell characters, spaces/newlines, over-long names
    and non-canonical numeric forms such as ``999.999.999.999`` or
    ``127.1`` that different resolvers read differently.
    """
    if not host or not isinstance(host, str):
        return False
    host = host.strip()
    if not host or host.startswith("-"):
        return False
    if host.startswith("[") or host.endswith("]"):
        # Brackets are only for IPv6 literals: [::1], never [example.com].
        if not (host.startswith("[") and host.endswith("]")):
            return False
        host = host[1:-1]
        try:
            return ipaddress.ip_address(host).version == 6
        except ValueError:
            return False
    if any(ch in SHELL_CHARS for ch in host):
        return False
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        return literal.version == 6 or str(literal) == host
    if ":" in host or "%" in host:
        return False
    if _NUMERIC_HOST_RE.match(host.rstrip(".")):
        return False
    ascii_host = host.rstrip(".")
    try:
        ascii_host = ascii_host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return False
    if not ascii_host or len(ascii_host) > 253:
        return False
    for label in ascii_host.split("."):
        if not 1 <= len(label) <= 63:
            return False
        if label.startswith("-") or label.endswith("-"):
            return False
        if not re.match(r"^[a-z0-9_-]+$", label):
            return False
    return True


def validate_host(host: str) -> str:
    """Return a stripped, validated host or raise ValueError.

    Use this before any host is handed to ``ping`` or a resolver.
    A bracketed IPv6 literal (``[::1]``) is returned unbracketed, the
    form socket and ping calls expect.
    """
    if not isinstance(host, str):
        raise ValueError("Host must be text.")
    cleaned = host.strip()
    if not is_valid_host(cleaned):
        raise ValueError(
            "Invalid host '{}'. Use a hostname or IP address without "
            "spaces or shell characters, e.g. 'example.com' or "
            "'192.168.1.1'.".format(host)
        )
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".") if ":" not in cleaned else cleaned


def validate_domain(domain: str) -> str:
    """Return the validated ASCII form of a public domain or raise.

    The shared gate for every domain-target tool (DNS lookup/timing,
    subdomain finder, WHOIS, dorking): the input is first reduced
    with ``normalize_domain`` (scheme/path/port/trailing dot removed),
    then each label must be a real DNS label (letters/digits, inner
    hyphens, 1-63 chars, IDNA-encoded) and the final label must not
    be all-numeric, so an IP address or a malformed string such as
    ``example.com\r\nEVIL`` can never reach a resolver or a WHOIS
    query line. Raises ValueError with a user-readable message.
    """
    cleaned = normalize_domain(domain or "")
    if not cleaned:
        raise ValueError("No domain entered. Enter a domain like 'example.com'.")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(
            "Invalid domain '{}'. Domains may not contain spaces or "
            "control characters.".format(domain))
    try:
        ascii_domain = cleaned.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise ValueError(
            "Invalid domain '{}'. Enter a domain like 'example.com'.".format(domain)
        ) from None
    labels = ascii_domain.split(".")
    if len(ascii_domain) > 253 or any(
            not _HOST_LABEL_RE.match(label) for label in labels):
        raise ValueError(
            "Invalid domain '{}'. Enter a domain like 'example.com'.".format(domain))
    if labels[-1].isdigit():
        raise ValueError(
            "Invalid domain '{}'. Enter a domain like 'example.com', "
            "not an IP address.".format(domain))
    return ascii_domain


def normalize_url(url: str) -> Optional[str]:
    """Add ``https://`` when no scheme is present; None for empty input.

    An existing scheme is kept exactly as typed (any case), so
    ``HTTPS://`` never becomes a double scheme and a non-HTTP scheme
    such as ``ftp://`` reaches the URL guard, which refuses it with a
    clear message instead of hiding it behind ``https://``.
    """
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    if not url:
        return None
    if url.startswith("//"):
        url = "https:" + url
    elif not re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", url):
        url = "https://" + url
    # Reject malformed URLs (bad IPv6 literal, invalid port) here so
    # callers get the same clean "no valid URL" path as empty input
    # instead of a ValueError from a later urlparse().
    try:
        parsed = urlparse(url)
        _ = parsed.hostname
        _ = parsed.port
    except ValueError:
        return None
    return url


def normalize_domain(domain: str) -> str:
    """Strip scheme, userinfo, path, port and trailing dot from a domain.

    A pasted URL such as ``https://user:pass@example.com:443/x``
    reduces to ``example.com`` — never to the username. This only
    normalises; callers that contact the network must still run the
    result through ``validate_domain``.
    """
    domain = (domain or "").strip()
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*://", domain):
        host = urlparse(domain).hostname or ""
        return host.rstrip(".").lower()
    domain = domain.split("/")[0].split("?")[0].split("#")[0]
    if "@" in domain:
        domain = domain.rsplit("@", 1)[1]
    if domain.startswith("["):  # bracketed IPv6 literal: keep whole
        return domain.rstrip(".").lower()
    return domain.split(":")[0].rstrip(".").lower()


def parse_port_range(spec: str) -> list[int]:
    """Parse a port specification into a sorted, de-duplicated list.

    Accepted forms: ``"80"`` (one port), ``"22,80,443"`` (a list),
    ``"1-1000"`` (a range) and any combination such as
    ``"22,80,443,8000-8010"``. Note: ``"1000"`` means only port 1000;
    use ``"1-1000"`` for ports 1 to 1000. Raises ValueError with a
    message that names the bad input and shows the correct format.
    """
    if not spec or not isinstance(spec, str) or not spec.strip():
        raise ValueError(
            "No ports given. Enter ports like '443' (one port), "
            "'1-1000' (ports 1 to 1000), '22,80,443' (a list) or "
            "'top100'."
        )
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(
                "Empty port in '{}'. Use commas between ports, e.g. "
                "'22,80,443' (not '80,,443').".format(spec)
            )
        if "-" in part:
            start_s, _, end_s = part.partition("-")
            start_s, end_s = start_s.strip(), end_s.strip()
            if not start_s:
                raise ValueError(
                    "Invalid port range '{}': the start port is missing. "
                    "Use 'start-end', e.g. '1-1000'.".format(part)
                )
            if not end_s:
                raise ValueError(
                    "Invalid port range '{}': the end port is missing. "
                    "Use 'start-end', e.g. '1-1000'.".format(part)
                )
            try:
                start, end = int(start_s), int(end_s)
            except ValueError:
                raise ValueError(
                    "Invalid port range '{}'. Use 'start-end' with numbers "
                    "1-65535, e.g. '1-1000'.".format(part)
                ) from None
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError(
                    "Port range '{}' is out of range. Ports must be "
                    "1-65535, e.g. '1-1000'.".format(part)
                )
            if start > end:
                raise ValueError(
                    "Port range '{}' is reversed (start {} is greater than "
                    "end {}). Use '{}-{}' for ports {} to {}.".format(
                        part, start, end, end, start, end, start
                    )
                )
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise ValueError(
                    "Invalid port '{}'. Enter a number 1-65535, e.g. "
                    "'443'.".format(part)
                ) from None
            if not 1 <= port <= 65535:
                raise ValueError(
                    "Port {} is out of range. Ports must be 1-65535, "
                    "e.g. '443'.".format(port)
                )
            ports.add(port)
    if not ports:
        raise ValueError(
            "No valid ports found in '{}'. Enter ports like '443', "
            "'1-1000' or '22,80,443'.".format(spec)
        )
    return sorted(ports)


# ---------------------------------------------------------------------------
# Service / port tables
# ---------------------------------------------------------------------------

SERVICE_NAMES: dict[int, str] = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 26: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 80: "HTTP",
    88: "Kerberos", 110: "POP3", 111: "RPCbind", 119: "NNTP",
    123: "NTP", 135: "MS-RPC", 137: "NetBIOS-NS", 138: "NetBIOS-DGM",
    139: "NetBIOS-SSN", 143: "IMAP", 161: "SNMP", 162: "SNMP-Trap",
    179: "BGP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog", 515: "Printer", 548: "AFP", 587: "SMTP-Submission",
    593: "RPC-HTTP", 636: "LDAPS", 873: "rsync", 902: "VMware",
    993: "IMAPS", 995: "POP3S", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1521: "Oracle-DB", 1723: "PPTP", 1883: "MQTT",
    1900: "UPnP", 1935: "RTMP", 2049: "NFS", 2082: "cPanel",
    2083: "cPanel-SSL", 2086: "WHM", 2087: "WHM-SSL", 2181: "Zookeeper",
    2222: "SSH-Alt", 2375: "Docker", 2376: "Docker-TLS", 2483: "Oracle-SSL",
    2484: "Oracle-SSL", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
    5900: "VNC", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS", 6379: "Redis",
    8080: "HTTP-Proxy", 8081: "HTTP-Alt", 8443: "HTTPS-Alt", 8888: "HTTP-Alt",
    9000: "PHP-FPM", 9090: "HTTP-Alt", 9200: "Elasticsearch",
    9300: "Elasticsearch", 10000: "Webmin", 11211: "Memcached",
    27017: "MongoDB", 50000: "SAP",
}

#: The 100 most commonly open ports (nmap top-ports style selection).
TOP_100_PORTS: list[int] = [
    21, 22, 23, 25, 53, 80, 88, 110, 111, 119, 123, 135, 137, 138, 139,
    143, 161, 179, 389, 443, 445, 465, 514, 515, 548, 587, 593, 636, 691,
    860, 873, 902, 993, 995, 1025, 1080, 1194, 1241, 1311, 1433, 1434,
    1521, 1723, 1755, 1830, 1883, 1900, 1935, 2049, 2082, 2083, 2086,
    2087, 2095, 2096, 2100, 2181, 2222, 2302, 2375, 2376, 2383, 2483,
    2484, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 8081, 8443,
    8888, 9000, 9090, 9200, 9300, 10000, 11211, 27017, 27018, 27019,
    28017, 50000, 50070, 50075, 50030, 47808, 49152, 49153, 49154, 49155,
    49156, 49157, 49158, 49159, 49160, 49161,
]

#: "Top-1000" preset: the 1000 lowest well-known ports (1-1000).
#: The name is kept for CLI compatibility (``--top1000``); it is the
#: well-known range, not a frequency-ranked list of the 1000 most
#: commonly open ports.
TOP_1000_PORTS: list[int] = sorted(
    set(TOP_100_PORTS) | set(range(1, 1025))
)[:1000]


def service_name(port: int) -> str:
    """Return the known service name for a port, or "unknown"."""
    return SERVICE_NAMES.get(port, "unknown")


def resolve_host(host: str, timeout: float = 5.0) -> Optional[str]:
    """Resolve a hostname to an IPv4 address, or None on failure.

    The timeout is real: resolution runs in a worker thread (see
    ``resolve_hostname``) and gives up after ``timeout`` seconds,
    instead of blocking on a stalled system resolver.
    """
    # Phase 6: direct-socket tools resolve through here, so the
    # declared scope host restriction applies before DNS contact.
    # Check-only: the connection itself is the accounted request.
    enforce_scope_host(host, count=False)
    ips = resolve_hostname(host, timeout=timeout)
    for ip in ips:
        if "." in ip and ":" not in ip:
            return ip
    return ips[0] if ips else None
