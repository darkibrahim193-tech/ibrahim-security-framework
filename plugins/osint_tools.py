"""ISF - OSINT tools.

[05] IP Tracker (ip-api.com geolocation)
[06] My IP Info
[07] Phone Number Info
[08] Username Search (GitHub)

Author  : DARK IBRAHIM
Version : 4.0.4
"""

import re
import socket

import requests
from rich.console import Console

console = Console()

COUNTRY_CODES = {
    "880": "Bangladesh",
    "91": "India",
    "92": "Pakistan",
    "1": "USA / Canada",
    "44": "United Kingdom",
    "61": "Australia",
    "81": "Japan",
    "82": "South Korea",
    "33": "France",
    "49": "Germany",
    "7": "Russia / Kazakhstan",
    "971": "UAE",
    "966": "Saudi Arabia",
    "20": "Egypt",
    "234": "Nigeria",
    "27": "South Africa",
}


def ip_tracker():
    """[05] Fetch geolocation info for an IP address (ip-api.com)."""
    try:
        ip = input("\n[?] Enter IP address to track: ").strip()
        if not ip:
            console.print("[red][!] No IP entered.[/red]")
            return
        if not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", ip):
            console.print("[red][!] Invalid IPv4 format.[/red]")
            return
        console.print(f"[cyan][*] Looking up {ip} ...[/cyan]")
        response = requests.get(f"http://ip-api.com/json/{ip}", timeout=10)
        data = response.json()
        if data.get("status") != "success":
            console.print(f"[red][!] Lookup failed: {data.get('message', 'unknown error')}[/red]")
            return
        fields = [
            ("IP", data.get("query")),
            ("Country", data.get("country")),
            ("Country Code", data.get("countryCode")),
            ("Region", data.get("regionName")),
            ("City", data.get("city")),
            ("ZIP", data.get("zip")),
            ("Timezone", data.get("timezone")),
            ("ISP", data.get("isp")),
            ("Organization", data.get("org")),
            ("AS", data.get("as")),
            ("Latitude", data.get("lat")),
            ("Longitude", data.get("lon")),
        ]
        for label, value in fields:
            if value not in (None, ""):
                console.print(f"[green]{label:<13}:[/green] {value}")
        console.print(
            f"[dim]Map: https://www.google.com/maps?q={data.get('lat')},{data.get('lon')}[/dim]"
        )
    except requests.exceptions.ConnectionError:
        console.print("[red][!] No internet connection.[/red]")
    except requests.exceptions.Timeout:
        console.print("[red][!] Request timed out.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def get_public_ip():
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


def my_ip_info():
    """[06] Show local and public IP information."""
    try:
        hostname = socket.gethostname()
        console.print(f"[green]Hostname :[/green] {hostname}")
        try:
            local_ip = socket.gethostbyname(hostname)
            console.print(f"[green]Local IP :[/green] {local_ip}")
        except socket.gaierror:
            console.print("[yellow][!] Could not resolve local IP.[/yellow]")
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.connect(("8.8.8.8", 80))
            console.print(f"[green]LAN IP   :[/green] {sock.getsockname()[0]}")
            sock.close()
        except OSError:
            pass
        console.print("[cyan][*] Fetching public IP ...[/cyan]")
        public_ip = get_public_ip()
        if not public_ip:
            console.print("[red][!] Could not determine public IP (no internet?).[/red]")
            return
        console.print(f"[green]Public IP:[/green] {public_ip}")
        try:
            response = requests.get(
                f"http://ip-api.com/json/{public_ip}", timeout=10
            )
            data = response.json()
            if data.get("status") == "success":
                console.print(f"[green]Country  :[/green] {data.get('country')}")
                console.print(f"[green]City     :[/green] {data.get('city')}")
                console.print(f"[green]ISP      :[/green] {data.get('isp')}")
        except requests.RequestException:
            console.print("[yellow][!] Geolocation lookup unavailable.[/yellow]")
    except requests.exceptions.ConnectionError:
        console.print("[red][!] No internet connection.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def phone_info():
    """[07] Basic phone number format validation and country detection."""
    try:
        number = input("\n[?] Enter phone number (e.g. +8801XXXXXXXXX): ").strip()
        if not number:
            console.print("[red][!] No number entered.[/red]")
            return
        clean = re.sub(r"[\s\-()]", "", number)
        if not re.match(r"^\+?[1-9]\d{7,14}$", clean):
            console.print("[red][!] Invalid format. Use international format, e.g. +8801XXXXXXXXX[/red]")
            return
        digits = clean.lstrip("+")
        console.print(f"[green]Valid    :[/green] Yes")
        console.print(f"[green]Number   :[/green] +{digits}")
        console.print(f"[green]Digits   :[/green] {len(digits)} (country code + subscriber number)")
        country = None
        for code in sorted(COUNTRY_CODES, key=len, reverse=True):
            if digits.startswith(code):
                country = COUNTRY_CODES[code]
                console.print(f"[green]Country  :[/green] {country} (+{code})")
                break
        if not country:
            console.print("[yellow]Country  : Unknown country code[/yellow]")
        if digits.startswith("880") and len(digits) == 13:
            operator = {"13": "Grameenphone", "14": "Grameenphone",
                        "15": "Teletalk", "16": "Robi", "17": "Grameenphone",
                        "18": "Robi", "19": "Banglalink"}
            prefix = digits[3:5]
            if prefix in operator:
                console.print(f"[green]Operator :[/green] {operator[prefix]} (Bangladesh)")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def username_search():
    """[08] Check if a username exists on GitHub."""
    try:
        username = input("\n[?] Enter username to search: ").strip()
        if not username:
            console.print("[red][!] No username entered.[/red]")
            return
        if not re.match(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,37}[A-Za-z0-9])?$", username):
            console.print("[red][!] Invalid GitHub username format.[/red]")
            return
        console.print(f"[cyan][*] Checking GitHub for '{username}' ...[/cyan]")
        response = requests.get(
            f"https://api.github.com/users/{username}", timeout=10
        )
        if response.status_code == 404:
            console.print(f"[red][-] Username '{username}' does NOT exist on GitHub.[/red]")
            return
        if response.status_code == 403:
            console.print("[yellow][!] GitHub API rate limit reached. Try again later.[/yellow]")
            return
        response.raise_for_status()
        data = response.json()
        console.print(f"[green][+] Username '{username}' EXISTS on GitHub![/green]")
        fields = [
            ("Name", data.get("name")),
            ("Bio", data.get("bio")),
            ("Profile", data.get("html_url")),
            ("Public Repos", data.get("public_repos")),
            ("Followers", data.get("followers")),
            ("Following", data.get("following")),
            ("Location", data.get("location")),
            ("Company", data.get("company")),
            ("Blog", data.get("blog")),
            ("Created", data.get("created_at")),
        ]
        for label, value in fields:
            if value not in (None, ""):
                console.print(f"[green]{label:<13}:[/green] {value}")
    except requests.exceptions.ConnectionError:
        console.print("[red][!] No internet connection.[/red]")
    except requests.exceptions.Timeout:
        console.print("[red][!] Request timed out.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")
