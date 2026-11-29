#!/usr/bin/env python3
"""
IBRAHIM SECURITY FRAMEWORK (ISF) - Terminal Cybersecurity Toolkit
==================================================================

Author   : DARK IBRAHIM
Version  : 4.0.4
License  : MIT

A modular terminal toolkit with 20 tools across 5 categories:
Network Scanner, OSINT, Web Utilities, Security Utilities, System Info.

For educational purposes and authorized security testing only.
Only test systems you own or are authorized to test.
DARK IBRAHIM is not responsible for any misuse.
"""

import os
import sys
import time

try:
    import pyfiglet
except ImportError:
    pyfiglet = None

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from plugins import network_tools, osint_tools, security_tools, system_tools, web_tools

__version__ = "4.0.4"
__author__ = "DARK IBRAHIM"

console = Console()

PROMPT = (
    "\033[1;31m┌─[\033[1;32mDARK IBRAHIM@ISF\033[1;31m]─[~]\n"
    "└──╼ $ \033[0m"
)

MENU = [
    ("01", "IP Pinger", "Network Scanner", network_tools.ip_pinger),
    ("02", "Port Scanner", "Network Scanner", network_tools.port_scanner),
    ("03", "DNS Lookup", "Network Scanner", network_tools.dns_lookup),
    ("04", "Website Header Grabber", "Network Scanner", network_tools.header_grabber),
    ("05", "IP Tracker", "OSINT", osint_tools.ip_tracker),
    ("06", "My IP Info", "OSINT", osint_tools.my_ip_info),
    ("07", "Phone Number Info", "OSINT", osint_tools.phone_info),
    ("08", "Username Search (GitHub)", "OSINT", osint_tools.username_search),
    ("09", "URL Scanner", "Web Utilities", web_tools.url_scanner),
    ("10", "Admin Panel Finder", "Web Utilities", web_tools.admin_panel_finder),
    ("11", "Subdomain Finder", "Web Utilities", web_tools.subdomain_finder),
    ("12", "SSL Certificate Info", "Web Utilities", web_tools.ssl_info),
    ("13", "MD5 Hash Generator", "Security Utilities", security_tools.md5_generator),
    ("14", "SHA-256 Hash Generator", "Security Utilities", security_tools.sha256_generator),
    ("15", "Password Generator", "Security Utilities", security_tools.password_generator),
    ("16", "Base64 Encoder / Decoder", "Security Utilities", security_tools.base64_tool),
    ("17", "MAC Address Lookup", "Security Utilities", security_tools.mac_lookup),
    ("18", "System Info", "System Info", system_tools.system_info),
    ("19", "Check VPN / Proxy", "System Info", system_tools.vpn_check),
    ("20", "Exit Toolkit", "System", None),
]

CATEGORY_COLORS = {
    "Network Scanner": "cyan",
    "OSINT": "green",
    "Web Utilities": "magenta",
    "Security Utilities": "yellow",
    "System Info": "blue",
    "System": "red",
}


def clear_screen():
    """Clear the terminal screen."""
    os.system("cls" if os.name == "nt" else "clear")


def show_banner():
    """Print the ISF ASCII banner."""
    clear_screen()
    if pyfiglet is not None:
        banner = pyfiglet.figlet_format("ISF", font="slant")
        console.print(f"[bold red]{banner}[/bold red]")
    else:
        console.print("[bold red]  ___  ____  _____ [/bold red]")
        console.print("[bold red] |_ _|/ ___||  ___|[/bold red]")
        console.print("[bold red]  | | \\___ \\| |_   [/bold red]")
        console.print("[bold red]  | |  ___) |  _|  [/bold red]")
        console.print("[bold red] |___||____/|_|    [/bold red]")
    console.print(
        "[bold white]     IBRAHIM SECURITY FRAMEWORK[/bold white]",
        justify="left",
    )
    console.print(
        Panel(
            f"[bold cyan]Version :[/bold cyan] v{__version__}    "
            f"[bold cyan]Author  :[/bold cyan] {__author__}\n"
            "[bold cyan]GitHub  :[/bold cyan] https://github.com/darkibrahim193-tech\n"
            "[bold cyan]Telegram:[/bold cyan] https://t.me/Hunter_1B4H14",
            border_style="red",
            title="[bold red]DARK IBRAHIM[/bold red]",
        )
    )


def show_menu():
    """Print the categorized, bordered menu table.

    Two columns only (No. + Module) so the table fits narrow phone
    screens - the category is shown as a section header row instead
    of its own column, which used to push the numbers off-screen.
    """
    table = Table(
        title="[bold red]— ISF MAIN MENU —[/bold red]",
        show_header=True,
        header_style="bold white on red",
        border_style="red",
        expand=False,
        padding=(0, 1),
    )
    table.add_column("No.", style="bold yellow", width=5, justify="center")
    table.add_column("Module", style="bold white", no_wrap=True)
    current_category = None
    for number, name, category, _ in MENU:
        color = CATEGORY_COLORS.get(category, "white")
        if category != current_category:
            table.add_row("", f"[bold {color}]── {category} ──[/bold {color}]")
            current_category = category
        table.add_row(number, name)
    console.print(table)


def loading_animation(text="Loading module"):
    """Short loading animation before a module runs."""
    with console.status(f"[bold red]{text} ...[/bold red]", spinner="dots"):
        time.sleep(1.2)


def exit_toolkit():
    """Graceful exit."""
    console.print("\n[bold red]Thank you for using IBRAHIM SECURITY FRAMEWORK.[/bold red]")
    console.print("[bold white]Stay safe. Stay ethical. — DARK IBRAHIM[/bold white]\n")
    sys.exit(0)


def main():
    """Main menu loop."""
    try:
        show_banner()
        while True:
            show_menu()
            try:
                choice = input(PROMPT).strip()
            except EOFError:
                exit_toolkit()
            if not choice:
                continue
            normalized = choice.lstrip("0") or "0"
            if normalized in ("20",):
                exit_toolkit()
            if choice.lower() in ("exit", "quit", "q"):
                exit_toolkit()
            match = None
            for number, name, _category, func in MENU:
                if choice == number or normalized == number.lstrip("0"):
                    match = (name, func)
                    break
            if match is None:
                console.print("[red][!] Invalid choice. Enter a number from 01 to 20.[/red]\n")
                continue
            name, func = match
            loading_animation(f"Starting {name}")
            try:
                func()
            except KeyboardInterrupt:
                console.print("\n[yellow][!] Module interrupted.[/yellow]")
            except Exception as exc:  # noqa: BLE001 - keep the tool alive
                console.print(f"[red][!] Module error: {exc}[/red]")
            try:
                input("\nPress Enter to return to the menu...")
            except (EOFError, KeyboardInterrupt):
                pass
            show_banner()
    except KeyboardInterrupt:
        console.print("\n\n[yellow][!] Interrupted by user. Exiting cleanly...[/yellow]")
        sys.exit(0)


if __name__ == "__main__":
    main()
