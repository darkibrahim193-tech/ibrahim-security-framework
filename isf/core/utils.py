"""ISF shared utilities.

This module is the single place for the helpers every plugin needs:
one public-IP lookup, one HTTP session factory, host validation,
URL normalisation and port-range parsing. Plugins must import from
here instead of re-implementing any of these.
"""

from __future__ import annotations

import re
import socket
from typing import Optional

import requests
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

USER_AGENT = "DARK-IBRAHIM-ISF/5.0.0 (+https://github.com/darkibrahim193-tech)"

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
        data = session.get("http://ip-api.com/json/", timeout=timeout).json()
        if data.get("status") == "success" and data.get("query"):
            return str(data["query"])
    except (requests.RequestException, ValueError):
        pass
    return None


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
            if end - start > 65535:
                raise ValueError("Port range is too large.")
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

#: Top-1000 preset: the top-100 ports plus every well-known port 1-1024.
TOP_1000_PORTS: list[int] = sorted(
    set(TOP_100_PORTS) | set(range(1, 1025))
)[:1000]


def service_name(port: int) -> str:
    """Return the known service name for a port, or "unknown"."""
    return SERVICE_NAMES.get(port, "unknown")


def resolve_host(host: str, timeout: float = 5.0) -> Optional[str]:
    """Resolve a hostname to an IPv4 address, or None on failure."""
    try:
        return socket.gethostbyname(host)
    except (socket.gaierror, OSError, UnicodeError):
        return None
