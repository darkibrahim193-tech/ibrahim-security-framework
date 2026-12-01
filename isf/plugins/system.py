"""ISF system plugins: system info and VPN / proxy check."""

from __future__ import annotations

import getpass
import os
import platform
import socket
import sys
from typing import Optional

import requests

from isf.core.report import ToolResult
from isf.core.utils import get_public_ip, get_session
from isf.plugins import Plugin, ToolContext


def run_sysinfo(ctx: ToolContext) -> Optional[ToolResult]:
    """[24] Show OS, architecture, Python version and host details."""
    rows = [
        {"label": "OS", "value": "{} {} ({})".format(platform.system(), platform.release(), platform.version())},
        {"label": "Architecture", "value": "{} ({})".format(platform.machine(), platform.architecture()[0])},
        {"label": "Processor", "value": platform.processor() or "Unknown"},
        {"label": "CPU cores", "value": str(os.cpu_count())},
        {"label": "Python", "value": "{} ({})".format(sys.version.split()[0], sys.executable)},
        {"label": "Hostname", "value": socket.gethostname()},
        {"label": "User", "value": getpass.getuser()},
        {"label": "Working dir", "value": os.getcwd()},
    ]
    return ToolResult("sysinfo", "System Info", "", rows, "System information collected.")


def run_vpn_check(ctx: ToolContext) -> Optional[ToolResult]:
    """[25] Basic VPN / proxy check via public IP and ISP data."""
    ctx.console.print("[cyan][*] Fetching public IP ...[/cyan]")
    public_ip = get_public_ip()
    if not public_ip:
        ctx.console.print("[red][!] Could not determine public IP (no internet?).[/red]")
        return None
    ctx.console.print("[cyan][*] Checking ISP / hosting data ...[/cyan]")
    session = get_session(timeout=ctx.timeout)
    try:
        response = session.get("http://ip-api.com/json/{}".format(public_ip), timeout=ctx.timeout)
        data = response.json()
    except (requests.RequestException, ValueError):
        ctx.console.print("[red][!] Lookup failed (no internet?).[/red]")
        return None
    if data.get("status") != "success":
        ctx.console.print("[red][!] Lookup failed.[/red]")
        return None
    hosting = bool(data.get("hosting", False))
    proxy = bool(data.get("proxy", False))
    if proxy:
        verdict = "This IP is flagged as a PROXY."
    elif hosting:
        verdict = "This IP belongs to a hosting / datacenter range - likely a VPN or VPS."
    else:
        verdict = "No VPN/proxy flags - looks like a normal residential/ISP IP."
    rows = [
        {"label": "Public IP", "value": public_ip},
        {"label": "Country", "value": "{} ({})".format(data.get("country"), data.get("countryCode"))},
        {"label": "City", "value": str(data.get("city", ""))},
        {"label": "ISP", "value": str(data.get("isp", ""))},
        {"label": "Org", "value": str(data.get("org", ""))},
        {"label": "Timezone", "value": str(data.get("timezone", ""))},
        {"label": "Verdict", "value": verdict},
    ]
    return ToolResult("vpn-check", "Check VPN / Proxy", public_ip, rows,
                      verdict + " (Basic heuristic check, not proof of VPN use.)")


PLUGINS = [
    Plugin("sysinfo", "System Info", "System Info",
           "Show OS, CPU, Python version and host details.",
           run_sysinfo, []),
    Plugin("vpn-check", "Check VPN / Proxy", "System Info",
           "Basic VPN / proxy check via public IP and ISP data.",
           run_vpn_check, []),
]
