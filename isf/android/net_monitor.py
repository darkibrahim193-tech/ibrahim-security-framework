"""Android Network Threat Monitor (defensive, offline analysis).

Analyses connection records and domains the user supplies — from a
netstat-style log, a JSON export, or a single host — and flags
suspicious DNS indicators, IOC matches, suspicious ports and
direct-IP (DNS-less) connections that are characteristic of
command-and-control traffic.

No live capture is performed here: the tool reads data files, it
never opens sockets or sniffs traffic.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import math
import re
from typing import Any

from isf.android import (
    INCONCLUSIVE,
    MAX_CONNECTIONS_FILE_BYTES,
    grade_risk,
    read_text_capped,
    verdict_for_score,
)

logger = logging.getLogger("isf")

SUSPICIOUS_PORTS = {
    4444: "Metasploit default listener port",
    5555: "ADB / common RAT port",
    7777: "Common RAT port",
    8888: "Common RAT / proxy port",
    1337: "Common backdoor port",
    8080: "Common proxy / C2 port",
    9001: "Common C2 port",
    6666: "Common backdoor port",
    31337: "Common backdoor port",
    6667: "IRC port (classic C2 channel)",
    6668: "IRC port (classic C2 channel)",
    6669: "IRC port (classic C2 channel)",
}

# TLDs that appear disproportionately in malicious domains. A weak
# indicator on its own — never proof.
SUSPICIOUS_TLDS = {"xyz", "top", "club", "online", "site", "fun", "icu", "buzz", "work", "live"}

# URL path fragments characteristic of RAT panels / C2 gates.
SUSPICIOUS_PATHS = ("/gate.php", "/panel", "/c2", "/connect", "/api/v1", "/cmd", "/shell", "/beacon")

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)
_IPV4_RE = re.compile(r"^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$")


def is_valid_domain(domain: str) -> bool:
    """Return True for a syntactically valid domain name."""
    if not isinstance(domain, str):
        return False
    return bool(_DOMAIN_RE.match(domain.strip().lower()))


def is_valid_ip(value: str) -> bool:
    """Return True for a valid IPv4 or IPv6 address."""
    if not isinstance(value, str):
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def domain_entropy(label: str) -> float:
    """Shannon entropy of a domain label (DGA indicator).

    Random-looking labels score high (above ~4.0); normal words
    score around 3.0-3.8. Raises TypeError for non-string input.
    """
    if not isinstance(label, str):
        raise TypeError("label must be a string")
    label = label.lower()
    if not label:
        return 0.0
    counts: dict[str, int] = {}
    for char in label:
        counts[char] = counts.get(char, 0) + 1
    entropy = 0.0
    for count in counts.values():
        p = count / len(label)
        entropy -= p * math.log2(p)
    return round(entropy, 2)


def check_domain(domain: str, ioc_domains: list[str] | None = None) -> dict[str, Any]:
    """Check one domain: validity, IOC match, DGA and TLD indicators."""
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("No domain given")
    domain = domain.strip().lower()
    findings: list[dict[str, Any]] = []
    score = 0
    ioc_domains = [d.strip().lower() for d in (ioc_domains or [])
                   if isinstance(d, str)]
    if domain in ioc_domains:
        score += 40
        findings.append({"type": "ioc", "detail": "Domain matches a known IOC: {}".format(domain), "weight": 40})
    if not is_valid_domain(domain):
        findings.append({"type": "format", "detail": "Domain is not syntactically valid: {}".format(domain), "weight": 0})
        return {"domain": domain, "valid": False, "score": score,
                "grade": INCONCLUSIVE, "verdict": INCONCLUSIVE,
                "findings": findings, "entropy": 0.0}
    labels = domain.split(".")
    tld = labels[-1]
    if tld in SUSPICIOUS_TLDS:
        score += 8
        findings.append({"type": "tld", "detail": "Suspicious TLD: .{}".format(tld), "weight": 8})
    # DGA check on the longest label (excluding TLD).
    main_label = max(labels[:-1], key=len) if len(labels) > 1 else labels[0]
    entropy = domain_entropy(main_label)
    if len(main_label) >= 12 and entropy >= 4.0:
        score += 15
        findings.append({"type": "dga", "detail": "High-entropy label '{}' (entropy {}) — DGA-like".format(main_label, entropy), "weight": 15})
    if len(labels) > 4:
        score += 5
        findings.append({"type": "subdomains", "detail": "Unusually deep subdomain chain ({} labels)".format(len(labels)), "weight": 5})
    score = max(0, min(100, score))
    return {"domain": domain, "valid": True, "score": score,
            "grade": grade_risk(score), "verdict": verdict_for_score(score),
            "findings": findings, "entropy": entropy}


def parse_connection(record: str | dict[str, Any]) -> dict[str, Any]:
    """Parse one connection record into a normalized dict.

    Accepts a dict (host/domain, port, protocol, state) or a text
    line such as ``TCP 192.168.1.5:4444 ESTABLISHED`` or
    ``example.com:8080``. Raises ValueError for unparseable input.
    """
    if isinstance(record, dict):
        host = str(record.get("host") or record.get("domain") or record.get("ip") or "").strip()
        port = record.get("port")
        protocol = str(record.get("protocol") or "tcp").strip().lower()
        state = str(record.get("state") or "").strip().upper()
        if not host:
            raise ValueError("Connection record has no host: {!r}".format(record))
        if isinstance(port, bool):
            raise ValueError("Invalid port in connection record: {!r}".format(record))
        try:
            port_int = int(port) if port is not None else 0
        except (TypeError, ValueError) as exc:
            raise ValueError("Invalid port in connection record: {!r}".format(record)) from exc
        if port_int < 0 or port_int > 65535:
            raise ValueError("Port out of range in connection record: {!r}".format(record))
        return {"host": host, "port": port_int, "protocol": protocol, "state": state}
    if isinstance(record, str):
        text = record.strip()
        if not text:
            raise ValueError("Empty connection record")
        # "PROTO host:port STATE" or "host:port"
        match = re.match(
            r"^(?:(tcp|udp)\s+)?([A-Za-z0-9.\-:]+):(\d{1,5})(?:\s+(\S+))?$",
            text, re.IGNORECASE,
        )
        if match:
            protocol, host, port, state = match.groups()
            if int(port) > 65535:
                raise ValueError("Port out of range in connection record: {!r}".format(text))
            return {"host": host, "port": int(port),
                    "protocol": (protocol or "tcp").lower(),
                    "state": (state or "").upper()}
        # A bare domain or IP is a connection target with no port,
        # not a parse error.
        bare = text.strip().rstrip(".")
        if is_valid_domain(bare) or is_valid_ip(bare):
            return {"host": bare, "port": 0, "protocol": "tcp", "state": ""}
        raise ValueError("Cannot parse connection record: {!r}".format(text))
    raise TypeError("Connection record must be a string or a dict")


def analyze_connections(
    connections: list[str | dict[str, Any]],
    ioc_domains: list[str] | None = None,
    ioc_ips: list[str] | None = None,
) -> dict[str, Any]:
    """Analyse a list of connection records (pure function).

    Returns total/suspicious counts, per-connection findings and an
    overall risk score. Invalid records are counted as errors and
    skipped, never crash the analysis.
    """
    if not isinstance(connections, list):
        raise TypeError("connections must be a list")
    if len(connections) > 100_000:
        raise ValueError("Too many connection records (over the 100000 limit)")
    ioc_domains = [d.strip().lower() for d in (ioc_domains or [])
                   if isinstance(d, str)]
    ioc_ips = [i for i in (ioc_ips or []) if isinstance(i, str)]
    findings: list[dict[str, Any]] = []
    seen_findings: set[tuple[str, str]] = set()
    seen_connections: set[tuple[str, int, str, str]] = set()
    suspicious = 0
    errors = 0
    score = 0

    def add(finding: dict[str, Any]) -> None:
        nonlocal score
        key = (finding["type"], finding["detail"])
        if key in seen_findings:
            return
        seen_findings.add(key)
        findings.append(finding)
        score += finding["weight"]

    for raw in connections:
        try:
            conn = parse_connection(raw)
        except (ValueError, TypeError) as exc:
            errors += 1
            add({"type": "error", "detail": str(exc), "weight": 0})
            continue
        key = (conn["host"].lower(), conn["port"],
               conn["protocol"], conn["state"])
        if key in seen_connections:
            continue
        seen_connections.add(key)
        host = conn["host"]
        port = conn["port"]
        matched = False
        ioc_hit = host.lower() in ioc_domains or host in ioc_ips
        if ioc_hit:
            add({"type": "ioc", "detail": "Connection to known IOC {}:{}".format(host, port), "weight": 30})
            matched = True
        if port in SUSPICIOUS_PORTS:
            add({"type": "port", "detail": "Suspicious port {} ({}): {}:{}".format(port, SUSPICIOUS_PORTS[port], host, port), "weight": 12})
            matched = True
        if _IPV4_RE.match(host):
            try:
                addr = ipaddress.ip_address(host)
                if addr.is_global:
                    add({"type": "direct-ip", "detail": "Direct connection to public IP {}:{} (no DNS)".format(host, port), "weight": 5})
                    matched = True
            except ValueError:
                errors += 1
                add({"type": "error", "detail": "Invalid IP address: {}".format(host), "weight": 0})
        if is_valid_domain(host) and not ioc_hit:
            # IOC domains already scored above; scoring the domain
            # check too would double-count one indicator.
            domain_result = check_domain(host, ioc_domains)
            if domain_result["score"] >= 15:
                for finding in domain_result["findings"]:
                    add({"type": "domain", "detail": "{}: {}".format(host, finding["detail"]), "weight": finding["weight"]})
                matched = True
        elif not is_valid_domain(host) and not is_valid_ip(host):
            errors += 1
            add({"type": "error", "detail": "Invalid host: {}".format(host), "weight": 0})
        if matched:
            suspicious += 1
    score = max(0, min(100, score))
    incomplete = bool(errors) or not connections
    result = {
        "total": len(connections),
        "unique_total": len(seen_connections),
        "suspicious": suspicious,
        "errors": errors,
        "score": score,
        "grade": INCONCLUSIVE if incomplete else grade_risk(score),
        "verdict": INCONCLUSIVE if incomplete else verdict_for_score(score),
        "incomplete": incomplete,
        "findings": findings,
    }
    logger.info("Network monitor: %s/%s connections suspicious, score %s",
                suspicious, len(connections), score)
    return result


def load_connections_file(path: str) -> list[Any]:
    """Load connections from a JSON list file or a text file (one per line).

    JSON must be a list of objects/strings. Raises FileNotFoundError
    or ValueError for missing/invalid files.
    """
    from pathlib import Path
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("Connections file not found: {}".format(path))
    # Size-capped read: an unbounded read_text() let a huge file
    # exhaust memory before any analysis started.
    text = read_text_capped(
        file_path, MAX_CONNECTIONS_FILE_BYTES, errors="ignore"
    )
    if not text.strip():
        raise ValueError("Connections file is empty: {}".format(path))
    if file_path.suffix.lower() == ".json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in connections file: {}".format(exc)) from exc
        if not isinstance(data, list):
            raise ValueError("Connections JSON must be a list")
        return data
    return [line.strip() for line in text.splitlines() if line.strip()]
