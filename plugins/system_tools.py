"""ISF - System Info tools.

[18] System Info
[19] Check VPN / Proxy

Author  : DARK IBRAHIM
Version : 4.0.4
"""

import getpass
import os
import platform
import socket
import sys

import requests
from rich.console import Console

console = Console()


def system_info():
    """[18] Show OS, architecture, Python version and host details."""
    try:
        console.print(f"[green]OS            :[/green] {platform.system()} {platform.release()} ({platform.version()})")
        console.print(f"[green]Architecture  :[/green] {platform.machine()} ({platform.architecture()[0]})")
        console.print(f"[green]Processor     :[/green] {platform.processor() or 'Unknown'}")
        console.print(f"[green]CPU cores     :[/green] {os.cpu_count()}")
        console.print(f"[green]Python        :[/green] {sys.version.split()[0]} ({sys.executable})")
        console.print(f"[green]Hostname      :[/green] {socket.gethostname()}")
        console.print(f"[green]User          :[/green] {getpass.getuser()}")
        console.print(f"[green]Working dir   :[/green] {os.getcwd()}")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def _get_public_ip():
    """Return the public IP, trying several services in turn."""
    import re as _re
    for url in (
        "https://api.ipify.org",
        "https://ifconfig.me/ip",
        "https://icanhazip.com",
    ):
        try:
            ip = requests.get(url, timeout=8).text.strip()
            if ip and _re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
                return ip
        except requests.RequestException:
            continue
    try:
        data = requests.get("http://ip-api.com/json/", timeout=8).json()
        if data.get("status") == "success":
            return data.get("query")
    except requests.RequestException:
        pass
    return None


def vpn_check():
    """[19] Basic VPN / proxy check via public IP and ISP data."""
    try:
        console.print("[cyan][*] Fetching public IP ...[/cyan]")
        public_ip = _get_public_ip()
        if not public_ip:
            console.print("[red][!] Could not determine public IP (no internet?).[/red]")
            return
        console.print(f"[green]Public IP :[/green] {public_ip}")
        console.print("[cyan][*] Checking ISP / hosting data ...[/cyan]")
        response = requests.get(f"http://ip-api.com/json/{public_ip}", timeout=10)
        data = response.json()
        if data.get("status") != "success":
            console.print("[red][!] Lookup failed.[/red]")
            return
        console.print(f"[green]Country   :[/green] {data.get('country')} ({data.get('countryCode')})")
        console.print(f"[green]City      :[/green] {data.get('city')}")
        console.print(f"[green]ISP       :[/green] {data.get('isp')}")
        console.print(f"[green]Org       :[/green] {data.get('org')}")
        console.print(f"[green]Timezone  :[/green] {data.get('timezone')}")
        hosting = data.get("hosting", False)
        proxy = data.get("proxy", False)
        if proxy:
            console.print("[yellow][!] This IP is flagged as a PROXY.[/yellow]")
        elif hosting:
            console.print("[yellow][!] This IP belongs to a hosting / datacenter range - likely a VPN or VPS.[/yellow]")
        else:
            console.print("[green][+] No VPN/proxy flags - looks like a normal residential/ISP IP.[/green]")
        console.print("[dim]Note: this is a basic heuristic check, not proof of VPN use.[/dim]")
    except requests.exceptions.ConnectionError:
        console.print("[red][!] No internet connection.[/red]")
    except requests.exceptions.Timeout:
        console.print("[red][!] Request timed out.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")
