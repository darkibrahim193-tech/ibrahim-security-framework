"""ISF network plugins: ping, port scan, DNS lookup, header analyzer.

Pure, unit-testable helpers (``grade_headers``, ``parse_spf_record``,
``parse_dmarc_record``) live in this module; the plugin run functions
only do I/O and call them.
"""

from __future__ import annotations

import platform
import re
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

import requests
from rich.console import Console
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn

try:
    import dns.resolver
    import dns.exception
except ImportError:  # dnspython is optional at runtime
    dns = None

from isf.core.report import ToolResult
from isf.core.utils import (
    TOP_100_PORTS,
    TOP_1000_PORTS,
    SSRFBlockedError,
    get_session,
    normalize_url,
    parse_port_range,
    resolve_host,
    safe_fetch,
    service_name,
    validate_host,
)
from isf.plugins import Plugin, ToolContext

console = Console()

# ---------------------------------------------------------------------------
# Security header grading (pure function — no network access)
# ---------------------------------------------------------------------------

HEADER_CHECKS: dict[str, dict[str, object]] = {
    "strict-transport-security": {
        "label": "HSTS",
        "points": 20,
        "fix": "Add: Strict-Transport-Security: max-age=31536000; includeSubDomains",
    },
    "content-security-policy": {
        "label": "CSP",
        "points": 25,
        "fix": "Add a Content-Security-Policy, e.g. default-src 'self'",
    },
    "x-frame-options": {
        "label": "X-Frame-Options",
        "points": 15,
        "fix": "Add: X-Frame-Options: DENY (or SAMEORIGIN)",
    },
    "x-content-type-options": {
        "label": "X-Content-Type-Options",
        "points": 10,
        "fix": "Add: X-Content-Type-Options: nosniff",
    },
    "referrer-policy": {
        "label": "Referrer-Policy",
        "points": 10,
        "fix": "Add: Referrer-Policy: no-referrer (or strict-origin-when-cross-origin)",
    },
    "permissions-policy": {
        "label": "Permissions-Policy",
        "points": 20,
        "fix": "Add: Permissions-Policy: camera=(), microphone=(), geolocation=()",
    },
}


def grade_headers(headers: dict[str, str]) -> tuple[int, str, list[dict[str, str]]]:
    """Grade a set of HTTP response headers (0-100, A-F).

    Header names are matched case-insensitively. Returns
    ``(score, grade, findings)`` where each finding is a dict with
    ``header``, ``status`` (good/weak/missing), ``detail`` and ``fix``.
    """
    lowered = {str(k).lower(): str(v) for k, v in headers.items()}
    score = 0
    findings: list[dict[str, str]] = []
    for header, check in HEADER_CHECKS.items():
        label = str(check["label"])
        points = int(check["points"])
        fix = str(check["fix"])
        value = lowered.get(header)
        if value is None or not value.strip():
            findings.append(
                {"header": label, "status": "missing",
                 "detail": "Header not present", "fix": fix}
            )
            continue
        if header == "strict-transport-security":
            match = re.search(r"max-age\s*=\s*(\d+)", value)
            max_age = int(match.group(1)) if match else 0
            has_subdomains = "includesubdomains" in value.lower().replace(" ", "")
            if max_age >= 31536000 and has_subdomains:
                score += points
                status, detail = "good", "max-age={} (>= 1 year) + includeSubDomains".format(max_age)
            elif max_age >= 31536000:
                score += points // 2
                status, detail = "weak", "max-age={} but includeSubDomains is missing".format(max_age)
            elif max_age > 0:
                score += points // 2
                status, detail = "weak", "max-age={} is less than 1 year".format(max_age)
            else:
                status, detail = "weak", "No max-age value found"
        elif header == "content-security-policy":
            lowered_value = value.lower()
            if "*" in value or "unsafe-inline" in lowered_value or "unsafe-eval" in lowered_value:
                score += points // 2
                status, detail = (
                    "weak",
                    "CSP allows wildcards or unsafe-inline/unsafe-eval: {}".format(value.strip()[:60]),
                )
            else:
                score += points
                status, detail = "good", value.strip()[:80]
        elif header == "x-frame-options":
            if value.strip().upper() in ("DENY", "SAMEORIGIN"):
                score += points
                status, detail = "good", value.strip()
            else:
                status, detail = "weak", "Unexpected value: {}".format(value.strip())
        elif header == "x-content-type-options":
            if value.strip().lower() == "nosniff":
                score += points
                status, detail = "good", "nosniff"
            else:
                status, detail = "weak", "Unexpected value: {}".format(value.strip())
        else:
            score += points
            status, detail = "good", value.strip()[:80]
        findings.append(
            {"header": label, "status": status, "detail": detail, "fix": fix}
        )
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade, findings


# ---------------------------------------------------------------------------
# SPF / DMARC parsing (pure functions)
# ---------------------------------------------------------------------------

def parse_spf_record(txt_records: list[str]) -> dict[str, str]:
    """Extract SPF info from TXT records. Returns a dict of findings."""
    spf = next((r for r in txt_records if r.strip().lower().startswith("v=spf1")), None)
    if spf is None:
        return {"spf": "missing", "detail": "No v=spf1 TXT record found"}
    mechanisms = [m for m in spf.split()[1:] if not m.startswith("v=spf1")]
    ending = next((m for m in mechanisms if m in ("-all", "~all", "+all", "?all")), "none")
    # DNS-lookup mechanisms: each include:/a:/mx:/ptr:/exists: (and a
    # redirect=) can trigger a DNS lookup. RFC 7208 allows at most 10.
    lookup_terms = (
        "include:", "a:", "a/", "mx:", "mx/", "ptr:", "exists:", "redirect=",
    )
    lookups = sum(
        1 for m in mechanisms
        if m == "a" or m == "mx"
        or any(m.startswith(prefix) for prefix in lookup_terms)
    )
    verdict = {
        "-all": "strict (fail)",
        "~all": "softfail",
        "+all": "DANGEROUS - allows anyone to send as this domain",
        "?all": "neutral",
        "none": "no all-mechanism (loose)",
    }[ending]
    if lookups > 10:
        verdict = "INVALID - {} DNS lookups exceed the RFC 7208 limit of 10".format(lookups)
    return {
        "spf": "present",
        "detail": spf[:120],
        "mechanisms": str(len(mechanisms)),
        "lookups": str(lookups),
        "ending": ending,
        "verdict": verdict,
    }


def parse_dmarc_record(txt_records: list[str]) -> dict[str, str]:
    """Extract DMARC info from a _dmarc TXT record list."""
    record = next(
        (r for r in txt_records if r.strip().lower().startswith("v=dmarc1")), None
    )
    if record is None:
        return {"dmarc": "missing", "detail": "No _dmarc TXT record found"}
    policy = re.search(r"p=([a-z]+)", record, re.IGNORECASE)
    pct = re.search(r"pct=(\d+)", record)
    rua = re.search(r"rua=([^;]+)", record)
    return {
        "dmarc": "present",
        "detail": record[:120],
        "policy": policy.group(1) if policy else "not set",
        "pct": pct.group(1) if pct else "100",
        "rua": rua.group(1).strip() if rua else "not set",
    }


# ---------------------------------------------------------------------------
# 01 - IP Pinger
# ---------------------------------------------------------------------------

def run_ip_ping(ctx: ToolContext) -> Optional[ToolResult]:
    """[01] Ping a host and show round-trip replies."""
    raw = ctx.target or ctx.ask("\n[?] Enter IP or domain to ping: ", key="target")
    try:
        host = validate_host(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(exc))
        return None
    count_flag = "-n" if platform.system().lower() == "windows" else "-c"
    ctx.console.print("[cyan][*] Pinging {} ...[/cyan]".format(host))
    try:
        result = subprocess.run(
            ["ping", count_flag, "4", host],
            capture_output=True, text=True, timeout=20,
        )
        output = result.stdout or result.stderr
        # Untrusted command output: render as plain text, never as Rich
        # markup, so "[bold red]..." in a reply cannot forge output.
        from rich.text import Text

        ctx.console.print(Text(output))
        success = result.returncode == 0
    except subprocess.TimeoutExpired:
        ctx.console.print("[red][!] Ping timed out.[/red]")
        return ToolResult("ip-ping", "IP Pinger", host,
                          [{"label": "Host", "value": host},
                           {"label": "Result", "value": "timeout"}],
                          "Ping timed out.")
    except FileNotFoundError:
        ctx.console.print("[red][!] 'ping' command not found on this system.[/red]")
        return None
    except OSError as exc:
        ctx.console.print("[red][!] Error: {}[/red]".format(exc))
        return None
    if success:
        return ToolResult("ip-ping", "IP Pinger", host,
                          [{"label": "Host", "value": host},
                           {"label": "Result", "value": "reachable (ICMP)"}],
                          "Host {} answered ICMP ping.".format(host))
    ctx.console.print("[yellow][!] ICMP ping failed - trying TCP reachability...[/yellow]")
    target_ip = resolve_host(host)
    if not target_ip:
        return ToolResult("ip-ping", "IP Pinger", host,
                          [{"label": "Host", "value": host},
                           {"label": "Result", "value": "unreachable"}],
                          "Could not resolve host.")
    reachable_port = None
    for port in (80, 443):
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(3.0)
                if sock.connect_ex((target_ip, port)) == 0:
                    reachable_port = port
            if reachable_port:
                break
        except OSError:
            pass
    if reachable_port:
        msg = "Host {} ({}) is reachable on TCP port {}.".format(host, target_ip, reachable_port)
        ctx.console.print("[green][+] {}[/green]".format(msg))
    else:
        msg = "Host may be down or blocking ICMP and TCP 80/443."
        ctx.console.print("[yellow][!] {}[/yellow]".format(msg))
    return ToolResult("ip-ping", "IP Pinger", host,
                      [{"label": "Host", "value": host},
                       {"label": "IP", "value": target_ip},
                       {"label": "TCP port", "value": str(reachable_port or "-")},
                       {"label": "Result", "value": "reachable" if reachable_port else "unreachable"}],
                      msg)


# ---------------------------------------------------------------------------
# 02 - Port Scanner
# ---------------------------------------------------------------------------

def _check_port(args: tuple[str, int, bool]) -> tuple[int, bool, str]:
    """Connect to one port and optionally grab a banner. Returns (port, open, banner)."""
    host, port, grab_banner = args
    banner = ""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(2.0)
            if sock.connect_ex((host, port)) != 0:
                return port, False, ""
            if grab_banner:
                try:
                    sock.settimeout(1.5)
                    data = sock.recv(1024)
                    banner = data.decode("utf-8", errors="ignore").strip().replace("\n", " ")[:120]
                except (socket.timeout, OSError):
                    banner = ""
            return port, True, banner
    except OSError:
        return port, False, ""


def run_port_scan(ctx: ToolContext) -> Optional[ToolResult]:
    """[02] Scan ports on a host, with ranges, presets and banner grab."""
    raw = ctx.target or ctx.ask("\n[?] Enter IP or domain to scan: ", key="target")
    try:
        host = validate_host(raw)
    except ValueError as exc:
        ctx.console.print("[red][!] {}[/red]".format(exc))
        return None
    target_ip = resolve_host(host)
    if not target_ip:
        ctx.console.print("[red][!] Could not resolve host.[/red]")
        return None
    if ctx.options.get("top1000"):
        ports = list(TOP_1000_PORTS)
        spec_label = "top-1000 preset"
    elif ctx.options.get("top100"):
        ports = list(TOP_100_PORTS)
        spec_label = "top-100 preset"
    else:
        spec = ctx.options.get("ports") or ctx.ask(
            "[?] Ports (e.g. 1-1000, 22,80,443, top100, top1000) [top100]: ",
            key="ports", default="top100",
        )
        if spec.strip().lower() == "top1000":
            ports, spec_label = list(TOP_1000_PORTS), "top-1000 preset"
        elif spec.strip().lower() == "top100":
            ports, spec_label = list(TOP_100_PORTS), "top-100 preset"
        else:
            try:
                ports = parse_port_range(spec)
            except ValueError as exc:
                ctx.console.print("[red][!] {}[/red]".format(exc))
                return None
            spec_label = spec
    grab_banner = bool(ctx.options.get("banner"))
    if ctx.interactive and not ctx.options.get("banner"):
        answer = ctx.ask("[?] Grab service banners? (y/n) [n]: ")
        grab_banner = answer.strip().lower() in ("y", "yes")
    ctx.console.print(
        "[cyan][*] Scanning {} ({}) - {} ports ({}) ...[/cyan]".format(
            host, target_ip, len(ports), spec_label)
    )
    open_rows: list[dict[str, object]] = []
    with Progress(
        SpinnerColumn(), TextColumn("[progress.description]{task.description}"),
        BarColumn(), TextColumn("{task.completed}/{task.total}"),
        console=ctx.console, transient=True,
    ) as progress:
        task = progress.add_task("Scanning ports...", total=len(ports))
        with ThreadPoolExecutor(max_workers=min(ctx.threads, 50)) as pool:
            for port, is_open, banner in pool.map(
                _check_port, [(target_ip, p, grab_banner) for p in ports]
            ):
                if is_open:
                    open_rows.append({
                        "port": port,
                        "service": service_name(port),
                        "state": "open",
                        "banner": banner,
                    })
                progress.advance(task)
    summary = "Scan complete: {} open port(s) on {} ({} ports checked).".format(
        len(open_rows), host, len(ports)
    )
    ctx.console.print("\n[bold]{}[/bold]".format(summary))
    return ToolResult("port-scan", "Port Scanner", host, open_rows, summary,
                      {"ports_checked": len(ports), "preset": spec_label})


# ---------------------------------------------------------------------------
# 03 - DNS Lookup
# ---------------------------------------------------------------------------

_DNS_TYPES = ("A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA")

# Public fallback resolvers, used ONLY when the system resolver cannot
# be initialised — the normal state on Termux / NetHunter rootless,
# where /etc/resolv.conf is absent. No root access is needed.
FALLBACK_NAMESERVERS = ("8.8.8.8", "1.1.1.1")


def make_resolver(timeout: int = 10):
    """Build a dnspython resolver, with a public fallback on Termux.

    Returns ``(resolver, used_fallback)``. The system resolver is
    always preferred when it can be configured; the public fallback
    (Google 8.8.8.8, Cloudflare 1.1.1.1) is used only when
    ``dns.resolver.Resolver()`` fails or finds no nameservers.
    """
    if dns is None:
        raise RuntimeError("dnspython is not installed.")
    try:
        resolver = dns.resolver.Resolver()
        if not resolver.nameservers:
            raise dns.exception.DNSException("No nameservers configured.")
        used_fallback = False
    except (dns.exception.DNSException, OSError):
        resolver = dns.resolver.Resolver(configure=False)
        resolver.nameservers = list(FALLBACK_NAMESERVERS)
        used_fallback = True
    resolver.lifetime = timeout
    resolver.timeout = timeout
    return resolver, used_fallback


def run_dns_lookup(ctx: ToolContext) -> Optional[ToolResult]:
    """[03] DNS records (A/AAAA/MX/NS/TXT/CNAME/SOA) + SPF/DMARC check."""
    if dns is None:
        ctx.console.print(
            "[red][!] dnspython is not installed. Install it with:[/red]\n"
            "pip install dnspython   (inside your virtual environment)"
        )
        return None
    raw = ctx.target or ctx.ask("\n[?] Enter domain (e.g. example.com): ", key="target")
    from isf.core.utils import normalize_domain

    domain = normalize_domain(raw)
    if not domain:
        ctx.console.print("[red][!] No domain entered.[/red]")
        return None
    try:
        resolver, used_fallback = make_resolver(timeout=ctx.timeout)
    except RuntimeError:
        ctx.console.print("[red][!] dnspython is not installed.[/red]")
        return None
    rows: list[dict[str, str]] = []
    if used_fallback:
        ctx.console.print(
            "[yellow][!] System resolver unavailable (Termux/NetHunter?) - "
            "using public resolvers {}.[/yellow]".format(", ".join(FALLBACK_NAMESERVERS))
        )
        rows.append({
            "label": "Resolver",
            "value": "public fallback ({}) - system resolver unavailable".format(
                ", ".join(FALLBACK_NAMESERVERS)
            ),
        })
    txt_records: list[str] = []
    for rtype in _DNS_TYPES:
        try:
            answers = resolver.resolve(domain, rtype)
            for answer in answers:
                value = answer.to_text().strip('"')
                rows.append({"label": rtype, "value": value})
                if rtype == "TXT":
                    txt_records.append(value)
        except dns.resolver.NXDOMAIN:
            rows.append({"label": rtype, "value": "NXDOMAIN - domain does not exist"})
            break
        except dns.resolver.NoAnswer:
            continue
        except (dns.exception.DNSException, OSError) as exc:
            rows.append({"label": rtype, "value": "lookup failed: {}".format(exc)})
    spf = parse_spf_record(txt_records)
    rows.append({"label": "SPF", "value": "{} - {}".format(spf["spf"], spf["detail"])})
    if spf.get("verdict"):
        rows.append({"label": "SPF policy", "value": spf["verdict"]})
    if spf.get("lookups"):
        rows.append({"label": "SPF lookups", "value": "{}/10 DNS lookups".format(spf["lookups"])})
    try:
        dmarc_answers = resolver.resolve("_dmarc." + domain, "TXT")
        dmarc_txt = [a.to_text().strip('"') for a in dmarc_answers]
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.exception.DNSException, OSError):
        dmarc_txt = []
    dmarc = parse_dmarc_record(dmarc_txt)
    rows.append({"label": "DMARC", "value": "{} - {}".format(dmarc["dmarc"], dmarc["detail"])})
    if dmarc.get("policy"):
        rows.append({"label": "DMARC policy", "value": "p={}".format(dmarc["policy"])})
    summary = "DNS lookup for {}: {} record(s) found.".format(domain, len(rows))
    return ToolResult("dns-lookup", "DNS Lookup", domain, rows, summary)


# ---------------------------------------------------------------------------
# 04 - Security Header Analyzer
# ---------------------------------------------------------------------------

def run_header_analyzer(ctx: ToolContext) -> Optional[ToolResult]:
    """[04] Analyse security headers, score 0-100 and grade A-F."""
    raw = ctx.target or ctx.ask(
        "\n[?] Enter website URL (e.g. https://example.com): ", key="target"
    )
    url = normalize_url(raw)
    if not url:
        ctx.console.print("[red][!] No URL entered.[/red]")
        return None
    ctx.console.print("[cyan][*] Fetching headers from {} ...[/cyan]".format(url))
    session = get_session(timeout=ctx.timeout)
    try:
        response = safe_fetch(
            session, url, timeout=ctx.timeout,
            allow_private=bool(ctx.options.get("allow_private", False)),
        )
    except SSRFBlockedError as exc:
        ctx.console.print("[red][!] Blocked by SSRF protection: {}[/red]".format(exc))
        return ToolResult(
            "header-analyzer", "Security Header Analyzer", url,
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
    score, grade, findings = grade_headers(headers)
    rows: list[dict[str, str]] = [
        {"label": "URL", "value": response.url},
        {"label": "Status", "value": "{} {}".format(response.status_code, response.reason or "")},
        {"label": "Score", "value": "{}/100".format(score)},
        {"label": "Grade", "value": grade},
    ]
    for finding in findings:
        rows.append({
            "label": finding["header"],
            "value": "{} - {}".format(finding["status"].upper(), finding["detail"]),
        })
        if finding["status"] != "good":
            rows.append({"label": "Fix: " + finding["header"], "value": finding["fix"]})
    summary = "Security headers: {}/100, Grade {}.".format(score, grade)
    if grade in ("D", "F"):
        summary += " This site is missing important security headers."
    return ToolResult("header-analyzer", "Security Header Analyzer", url, rows, summary,
                      {"score": score, "grade": grade})


PLUGINS = [
    Plugin("ip-ping", "IP Pinger", "Network Scanner",
           "Ping a host and check if it is up (ICMP + TCP fallback).",
           run_ip_ping, ["-t/--target"]),
    Plugin("port-scan", "Port Scanner", "Network Scanner",
           "Scan ports: custom ranges, top-100/top-1000, banner grabbing.",
           run_port_scan, ["-t/--target", "--ports", "--top100", "--top1000", "--banner"]),
    Plugin("dns-lookup", "DNS Lookup", "Network Scanner",
           "A/AAAA/MX/NS/TXT/CNAME/SOA records plus SPF and DMARC check.",
           run_dns_lookup, ["-t/--target"]),
    Plugin("header-analyzer", "Security Header Analyzer", "Network Scanner",
           "Grade a site's security headers (HSTS, CSP, XFO...) A-F.",
           run_header_analyzer, ["-t/--target"]),
]
