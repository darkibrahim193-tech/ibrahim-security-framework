"""ISF system plugins: system info and VPN / proxy check."""

from __future__ import annotations

import getpass
import os
import platform
import socket
import sys
from typing import Optional

from isf.core.report import ToolResult
from isf.core.utils import escape_markup, get_public_ip, ip_api_lookup_detailed
from isf.plugins import Plugin, ToolContext


def _safe_username() -> str:
    """Return the current username, or "unknown" when undeterminable."""
    try:
        return getpass.getuser()
    except (KeyError, OSError):
        return "unknown"


def run_sysinfo(ctx: ToolContext) -> Optional[ToolResult]:
    """[24] Show OS, architecture, Python version and host details."""
    rows = [
        {"label": "OS", "value": "{} {} ({})".format(platform.system(), platform.release(), platform.version())},
        {"label": "Architecture", "value": "{} ({})".format(platform.machine(), platform.architecture()[0])},
        {"label": "Processor", "value": platform.processor() or "Unknown"},
        {"label": "CPU cores", "value": str(os.cpu_count())},
        {"label": "Python", "value": "{} ({})".format(sys.version.split()[0], sys.executable)},
        {"label": "Hostname", "value": socket.gethostname()},
        {"label": "User", "value": _safe_username()},
        {"label": "Working dir", "value": os.getcwd()},
    ]
    return ToolResult("sysinfo", "System Info", "", rows, "System information collected.")


def run_vpn_check(ctx: ToolContext) -> Optional[ToolResult]:
    """[25] Basic VPN / proxy check via public IP and ISP data."""
    if not ctx.require_authorization("your own public IP (lookup via ipwho.is / ip-api.com)"):
        return None
    ctx.console.print("[cyan][*] Fetching public IP ...[/cyan]")
    public_ip = get_public_ip()
    if not public_ip:
        ctx.console.print("[red][!] Could not determine public IP (no internet?).[/red]")
        return None
    ctx.console.print("[cyan][*] Checking ISP / hosting data ...[/cyan]")
    result = ip_api_lookup_detailed(public_ip, timeout=ctx.timeout)
    data = result["data"]
    if data is None:
        error = result["error"] or {}
        ctx.console.print(
            "[red][!] Lookup failed: {}[/red]".format(
                escape_markup(error.get("detail", "unknown error")))
        )
        return None
    has_flags = ("hosting" in data) or ("proxy" in data)
    hosting = bool(data.get("hosting", False))
    proxy = bool(data.get("proxy", False))
    if proxy:
        verdict = "This IP is flagged as a PROXY."
    elif hosting:
        verdict = "This IP belongs to a hosting / datacenter range - likely a VPN or VPS."
    elif has_flags:
        verdict = "No VPN/proxy flags - looks like a normal residential/ISP IP."
    else:
        verdict = ("No VPN/proxy data in this lookup response "
                   "(hosting/proxy fields are not in the free-tier reply) - verdict unavailable.")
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
                      verdict + " Indicators checked: hosting/proxy flags, ISP and location.")


PLUGINS = [
    Plugin("sysinfo", "System Info", "System Info",
           "Show OS, CPU, Python version and host details.",
           run_sysinfo, []),
    Plugin("vpn-check", "Check VPN / Proxy", "System Info",
           "VPN / proxy detection via public IP and ISP data.",
           run_vpn_check, [], requires_authorization=True),
]
