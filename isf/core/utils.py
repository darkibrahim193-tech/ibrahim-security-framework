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
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional
from urllib.parse import urljoin, urlparse

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

USER_AGENT = "DARK-IBRAHIM-ISF/7.9.0 (+https://github.com/darkibrahim193-tech)"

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

    Retries apply to connection errors and to HTTP 429 / 5xx responses.
    Every request made through the session still needs its own timeout.
    """
    session = requests.Session()
    session.headers.update({"User-Agent": USER_AGENT})
    retry = Retry(
        total=retries,
        backoff_factor=0.5,
        status_forcelist=(429, 500, 502, 503, 504),
        allowed_methods=frozenset({"GET", "HEAD", "POST"}),
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    return session


def get_public_ip(timeout: int = 8) -> Optional[str]:
    """Return the public IPv4 address, or None when it cannot be found.

    Tries several plain-text IP services in turn, then falls back to
    ip-api.com. This is the ONLY public-IP implementation in ISF.
    """
    session = get_session(timeout=timeout, retries=1)
    for url in IP_LOOKUP_SERVICES:
        try:
            ip = session.get(url, timeout=timeout).text.strip()
            if ip and _IP_RE.match(ip):
                return ip
        except requests.RequestException:
            continue
    try:
        # NOTE: plain http — the ip-api.com free tier returns HTTP 403
        # for HTTPS (see IP_API_URL above).
        data = session.get("http://ip-api.com/json/", timeout=timeout).json()
        if data.get("status") == "success" and data.get("query"):
            return str(data["query"])
    except (requests.RequestException, ValueError):
        pass
    return None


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
        response = session.get(url, timeout=timeout)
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
# Residual risk (documented honestly in SECURITY.md): DNS is resolved
# immediately before each request, but a hostile DNS server could in
# theory change its answer between the check and the connect
# (TOCTOU / DNS rebinding). The window is tiny, and the redirect
# re-validation closes the main delivery path for SSRF payloads.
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


def describe_fetch_error(exc: BaseException) -> str:
    """Human label for a fetch-guard error, with the correct category.

    A DNS failure reads "DNS resolution failed: ...", never
    "Blocked by SSRF protection".
    """
    if isinstance(exc, DNSResolutionError):
        return "DNS resolution failed: {}".format(exc)
    if isinstance(exc, RedirectBlockedError):
        return "Redirect blocked: {}".format(exc)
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


def _validate_fetch_url(url: str, allow_private: bool = False) -> str:
    """Validate one URL before it is fetched. Returns the URL.

    Raises ``SSRFBlockedError`` for a non-HTTP(S) scheme, a missing or
    blocked hostname, an unresolvable host, or any resolved address
    that is not public (unless ``allow_private`` is set — an explicit
    opt-in for testing your own local services).
    """
    if not url or not isinstance(url, str):
        raise SSRFBlockedError("Empty URL.")
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https"):
        raise SSRFBlockedError(
            "Only http:// and https:// URLs are allowed (got {!r}).".format(
                parsed.scheme or "no scheme"
            )
        )
    host = parsed.hostname
    if not host:
        raise SSRFBlockedError("URL has no host.")
    lowered = host.lower()
    if lowered in BLOCKED_HOSTNAMES or lowered.endswith(".localhost"):
        raise SSRFBlockedError("Host {!r} is blocked.".format(host))
    try:
        ipaddress.ip_address(host)
        is_literal_ip = True
    except ValueError:
        is_literal_ip = False
    if is_literal_ip:
        if not allow_private and not is_public_ip(host):
            raise SSRFBlockedError(
                "IP address {} is not a public address.".format(host)
            )
        return url
    ips, dns_error = resolve_hostname_detailed(host, timeout=5.0)
    if not ips:
        raise DNSResolutionError(
            "Could not resolve host {!r} ({}).".format(
                host, dns_error or "DNS resolution failed"))
    if not allow_private:
        bad = [ip for ip in ips if not is_public_ip(ip)]
        if bad:
            raise SSRFBlockedError(
                "Host {!r} resolves to a non-public address ({}).".format(
                    host, ", ".join(bad)
                )
            )
    return url


def _read_capped(response: requests.Response, max_bytes: int) -> None:
    """Read at most ``max_bytes`` of a streamed body into the response.

    After this call ``response.content`` / ``response.text`` return the
    capped body, and ``response.isf_body_truncated`` says whether the
    server sent more. Falls back to slicing ``response.content`` for
    mocked responses that have no ``raw`` stream.
    """
    truncated = False
    raw = getattr(response, "raw", None)
    if raw is not None:
        try:
            data = raw.read(max_bytes + 1, decode_content=True) or b""
            truncated = len(data) > max_bytes
            response._content = data[:max_bytes]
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
) -> requests.Response:
    """Fetch a URL with SSRF protection. Returns the final response.

    * Only ``http://`` and ``https://`` are allowed.
    * The hostname is resolved before every request; any non-public
      resolved address blocks the fetch (unless ``allow_private``).
    * Redirects are followed manually, one hop at a time, and every
      hop is re-validated the same way — a redirect to an internal
      address is blocked instead of followed.
    * At most ``max_redirects`` hops; the total wall time is bounded
      by ``2 * timeout`` seconds (a per-hop deadline across the chain).
    * The response body is capped at ``max_bytes`` (default 1 MB).
    * The redirect chain is recorded on the returned response as
      ``response.isf_redirect_chain`` — a list of ``{"url", "status"}``
      entries, one per hop, final hop included.
    * Raises ``SSRFBlockedError`` when a URL is refused, and lets
      ``requests`` exceptions propagate for connection/timeout errors.
    """
    current = _validate_fetch_url(url, allow_private=allow_private)
    deadline = time.monotonic() + max(1, timeout) * 2
    hops = 0
    chain: list[dict[str, object]] = []  # one {"url", "status"} per hop
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise requests.exceptions.Timeout(
                "Fetch deadline exceeded ({}s total).".format(timeout * 2)
            )
        hop_timeout = max(1, min(timeout, int(remaining) or 1))
        response = session.get(
            current,
            timeout=hop_timeout,
            allow_redirects=False,
            stream=True,
            headers=headers,
        )
        chain.append({"url": current, "status": response.status_code})
        location = response.headers.get("Location") if response.headers else None
        if (
            follow_redirects
            and response.status_code in _REDIRECT_STATUSES
            and location
        ):
            hops += 1
            if hops > max_redirects:
                try:
                    response.close()
                except Exception:
                    pass
                raise RedirectBlockedError(
                    "Too many redirects (more than {} hops).".format(max_redirects)
                )
            try:
                current = _validate_fetch_url(
                    urljoin(current, location), allow_private=allow_private
                )
            except DNSResolutionError:
                raise
            except SSRFBlockedError as exc:
                raise RedirectBlockedError(
                    "Redirect blocked: {}".format(exc)) from exc
            try:
                response.close()
            except Exception:
                pass
            continue
        _read_capped(response, max_bytes)
        response.isf_redirect_chain = chain
        return response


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

    Rejects empty input, a leading "-" (flag injection) and any shell
    character, space or newline. Accepts hostnames, IPv4 addresses and
    IPv6 addresses in brackets or plain form.
    """
    if not host or not isinstance(host, str):
        return False
    host = host.strip()
    if not host or host.startswith("-"):
        return False
    if any(ch in SHELL_CHARS for ch in host):
        return False
    if not _HOST_RE.match(host):
        return False
    return True


def validate_host(host: str) -> str:
    """Return a stripped, validated host or raise ValueError.

    Use this before any host is handed to ``ping`` or a resolver.
    """
    if not isinstance(host, str):
        raise ValueError("Host must be text.")
    cleaned = host.strip()
    if not is_valid_host(cleaned):
        raise ValueError(
            "Invalid host '{}'. Hosts may not start with '-' and may not "
            "contain spaces or shell characters.".format(host)
        )
    return cleaned


def normalize_url(url: str) -> Optional[str]:
    """Add ``https://`` when no scheme is present; None for empty input."""
    if not url or not isinstance(url, str):
        return None
    url = url.strip()
    if not url:
        return None
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def normalize_domain(domain: str) -> str:
    """Strip scheme, path, port and trailing dot from a domain name."""
    domain = (domain or "").strip()
    domain = re.sub(r"^https?://", "", domain, flags=re.IGNORECASE)
    domain = domain.split("/")[0].split(":")[0].rstrip(".")
    return domain.lower()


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
    ips = resolve_hostname(host, timeout=timeout)
    for ip in ips:
        if "." in ip and ":" not in ip:
            return ip
    return ips[0] if ips else None
