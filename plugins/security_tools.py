"""ISF - Security Utilities.

[13] MD5 Hash Generator
[14] SHA-256 Hash Generator
[15] Password Generator
[16] Base64 Encoder / Decoder
[17] MAC Address Lookup

Author  : DARK IBRAHIM
Version : 4.0.4
"""

import base64
import binascii
import hashlib
import re
import secrets
import string

import requests
from rich.console import Console

console = Console()

MAC_RE = re.compile(r"^([0-9A-Fa-f]{2}[:-]){5}([0-9A-Fa-f]{2})$")


def md5_generator():
    """[13] Generate an MD5 hash of input text."""
    try:
        text = input("\n[?] Enter text to hash (MD5): ")
        if text == "":
            console.print("[red][!] Empty input - nothing to hash.[/red]")
            return
        digest = hashlib.md5(text.encode("utf-8")).hexdigest()
        console.print(f"[green]MD5 :[/green] {digest}")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def sha256_generator():
    """[14] Generate a SHA-256 hash of input text."""
    try:
        text = input("\n[?] Enter text to hash (SHA-256): ")
        if text == "":
            console.print("[red][!] Empty input - nothing to hash.[/red]")
            return
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        console.print(f"[green]SHA-256 :[/green] {digest}")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def password_generator():
    """[15] Generate a strong random password."""
    try:
        raw = input("\n[?] Password length (default 16, 8-64): ").strip()
        length = int(raw) if raw else 16
        if length < 8:
            console.print("[yellow][!] Too short - using minimum length 8.[/yellow]")
            length = 8
        if length > 64:
            console.print("[yellow][!] Too long - using maximum length 64.[/yellow]")
            length = 64
        alphabet = (
            string.ascii_lowercase + string.ascii_uppercase
            + string.digits + string.punctuation
        )
        while True:
            password = "".join(secrets.choice(alphabet) for _ in range(length))
            if (any(c.islower() for c in password)
                    and any(c.isupper() for c in password)
                    and any(c.isdigit() for c in password)
                    and any(c in string.punctuation for c in password)):
                break
        console.print(f"[green]Password :[/green] [bold]{password}[/bold]")
        console.print("[dim]Tip: store it in a password manager, never reuse it.[/dim]")
    except ValueError:
        console.print("[red][!] Length must be a number.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def base64_tool():
    """[16] Encode text to Base64 or decode Base64 back to text."""
    try:
        choice = input("\n[1] Encode  [2] Decode\n[?] Choose (1/2): ").strip()
        if choice == "1":
            text = input("[?] Enter text to encode: ")
            encoded = base64.b64encode(text.encode("utf-8")).decode("utf-8")
            console.print(f"[green]Base64 :[/green] {encoded}")
        elif choice == "2":
            data = input("[?] Enter Base64 to decode: ").strip()
            try:
                decoded = base64.b64decode(data, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError):
                console.print("[red][!] Invalid Base64 input.[/red]")
                return
            console.print(f"[green]Text   :[/green] {decoded}")
        else:
            console.print("[red][!] Invalid choice. Enter 1 or 2.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def mac_lookup():
    """[17] Look up the vendor of a MAC address (OUI lookup)."""
    try:
        mac = input("\n[?] Enter MAC address (e.g. 00:1A:2B:3C:4D:5E): ").strip()
        if not mac:
            console.print("[red][!] No MAC address entered.[/red]")
            return
        if not MAC_RE.match(mac):
            console.print("[red][!] Invalid MAC format. Use AA:BB:CC:DD:EE:FF[/red]")
            return
        oui = mac.upper().replace("-", ":")[:8]
        console.print(f"[green]OUI :[/green] {oui}")
        console.print("[cyan][*] Looking up vendor ...[/cyan]")
        try:
            response = requests.get(
                f"https://api.macvendors.com/{mac}", timeout=10
            )
            if response.status_code == 200 and response.text.strip():
                console.print(f"[green]Vendor :[/green] {response.text.strip()}")
            elif response.status_code == 404:
                console.print("[yellow][!] Vendor not found in the database.[/yellow]")
            else:
                console.print("[yellow][!] Lookup service returned an unexpected response.[/yellow]")
        except requests.RequestException:
            console.print("[yellow][!] Vendor API unreachable (no internet?). OUI shown above.[/yellow]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")
