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

USER_AGENT = "DARK-IBRAHIM-ISF/7.8.0 (+https://github.com/darkibrahim193-tech)"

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
        data = session.get("https://ip-api.com/json/", timeout=timeout).json()
        if data.get("status") == "success" and data.get("query"):
            return str(data["query"])
    except (requests.RequestException, ValueError):
        pass
    return None


def ip_api_lookup(ip: str, timeout: int = 10) -> Optional[dict]:
    """Query ip-api.com for one IP; returns the JSON dict or None.

    This is the ONLY ip-api implementation in ISF — the IP tracker,
    My IP and VPN check all share it instead of re-implementing the
    same call. HTTPS is used so the queried IP and the returned
    geolocation are not sent in plaintext.

    The IP is validated here (defense in depth — callers validate
    too) because it is interpolated into the request path: an
    unvalidated value could change the API path (``/``, ``?`` or
    ``..`` in the string would reach a different endpoint).
    """
    if not is_valid_ipv4(ip):
        return None
    session = get_session(timeout=timeout, retries=1)
    try:
        response = session.get(
            "https://ip-api.com/json/{}".format(ip), timeout=timeout
        )
        data = response.json()
    except (requests.RequestException, ValueError):
        return None
    if not isinstance(data, dict) or data.get("status") != "success":
        return None
    return data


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
    """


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


def resolve_hostname(host: str, timeout: float = 5.0) -> list[str]:
    """Resolve a hostname to its IP addresses, with a real timeout.

    Returns a de-duplicated list of IP strings, or an empty list when
    resolution fails or times out. ``socket.getaddrinfo`` has no timeout
    of its own, so the lookup runs in a worker thread and the call
    gives up after ``timeout`` seconds.
    """
    def _lookup() -> list[str]:
        try:
            infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
        except (socket.gaierror, OSError, UnicodeError):
            return []
        seen: list[str] = []
        for info in infos:
            ip = info[4][0]
            if ip not in seen:
                seen.append(ip)
        return seen

    pool = ThreadPoolExecutor(max_workers=1)
    try:
        future = pool.submit(_lookup)
        try:
            return future.result(timeout=max(0.1, timeout))
        except Exception:
            return []
    finally:
        # Do not wait for a stalled lookup; the worker thread is a
        # daemon thread and finishes on its own.
        pool.shutdown(wait=False, cancel_futures=True)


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
    ips = resolve_hostname(host, timeout=5.0)
    if not ips:
        raise SSRFBlockedError("Could not resolve host {!r}.".format(host))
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
    * Raises ``SSRFBlockedError`` when a URL is refused, and lets
      ``requests`` exceptions propagate for connection/timeout errors.
    """
    current = _validate_fetch_url(url, allow_private=allow_private)
    deadline = time.monotonic() + max(1, timeout) * 2
    hops = 0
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
                raise SSRFBlockedError(
                    "Too many redirects (more than {} hops).".format(max_redirects)
                )
            current = _validate_fetch_url(
                urljoin(current, location), allow_private=allow_private
            )
            try:
                response.close()
            except Exception:
                pass
            continue
        _read_capped(response, max_bytes)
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

    Accepted forms: ``"80"``, ``"22,80,443"``, ``"1-1000"`` and any
    combination such as ``"22,80,443,8000-8010"``. Raises ValueError
    for out-of-range ports (1-65535), reversed ranges or bad input.
    """
    if not spec or not isinstance(spec, str):
        raise ValueError("Port specification must be a non-empty string.")
    ports: set[int] = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            start_s, _, end_s = part.partition("-")
            try:
                start, end = int(start_s), int(end_s)
            except ValueError:
                raise ValueError("Invalid port range: '{}'.".format(part)) from None
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError("Ports must be between 1 and 65535.")
            if start > end:
                raise ValueError("Invalid port range: '{}'.".format(part))
            ports.update(range(start, end + 1))
        else:
            try:
                port = int(part)
            except ValueError:
                raise ValueError("Invalid port: '{}'.".format(part)) from None
            if not 1 <= port <= 65535:
                raise ValueError("Ports must be between 1 and 65535.")
            ports.add(port)
    if not ports:
        raise ValueError("No valid ports found in '{}'.".format(spec))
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
