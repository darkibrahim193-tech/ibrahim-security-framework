"""ISF - Web Utilities.

[09] URL Scanner (up/down + status code)
[10] Admin Panel Finder
[11] Subdomain Finder
[12] SSL Certificate Info

Author  : DARK IBRAHIM
Version : 4.0.4

Note: modules [10] and [11] only probe targets you own or are
authorized to test.
"""

import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import requests
from rich.console import Console

console = Console()

ADMIN_PATHS = [
    "/admin", "/admin.php", "/admin/", "/administrator", "/administrator/",
    "/login", "/login.php", "/wp-admin", "/wp-admin/", "/wp-login.php",
    "/cpanel", "/dashboard", "/admin/login.php", "/manager", "/controlpanel",
    "/backend", "/user/login", "/signin", "/admin/index.php", "/panel",
]

SUBDOMAIN_WORDS = [
    "www", "mail", "ftp", "api", "blog", "dev", "test", "admin", "shop",
    "forum", "support", "webmail", "ns1", "ns2", "smtp", "pop", "imap",
    "vpn", "staging", "app", "cdn", "static", "images", "docs", "portal",
    "secure", "login", "m", "mobile", "beta", "demo", "internal", "db",
    "sql", "git", "jenkins", "cloud", "panel", "cp", "web", "server",
    "host", "mail2", "exchange", "remote", "intranet", "extranet",
]


def _normalize_url(url):
    url = url.strip()
    if not url:
        return None
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    return url


def url_scanner():
    """[09] Check if a URL is up or down and show its status code."""
    try:
        url = _normalize_url(input("\n[?] Enter URL to check: "))
        if not url:
            console.print("[red][!] No URL entered.[/red]")
            return
        console.print(f"[cyan][*] Checking {url} ...[/cyan]")
        response = requests.get(url, timeout=10, allow_redirects=True)
        status = response.status_code
        if status < 400:
            console.print(f"[green][+] UP[/green] - Status: {status} {response.reason}")
        else:
            console.print(f"[yellow][!] Responding with error - Status: {status} {response.reason}[/yellow]")
        console.print(f"[green]Final URL   :[/green] {response.url}")
        console.print(f"[green]Response ms :[/green] {response.elapsed.total_seconds() * 1000:.0f} ms")
        server = response.headers.get("Server", "Not disclosed")
        console.print(f"[green]Server      :[/green] {server}")
    except requests.exceptions.ConnectionError:
        console.print("[red][-] DOWN - Could not connect to the site.[/red]")
    except requests.exceptions.Timeout:
        console.print("[red][-] DOWN - Connection timed out.[/red]")
    except requests.exceptions.MissingSchema:
        console.print("[red][!] Invalid URL format.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def _probe_path(args):
    base_url, path = args
    try:
        response = requests.get(base_url + path, timeout=5, allow_redirects=False)
        return path, response.status_code
    except requests.RequestException:
        return path, None


def admin_panel_finder():
    """[10] Check common admin panel paths on a target site."""
    try:
        base_url = _normalize_url(input("\n[?] Enter target site URL: "))
        if not base_url:
            console.print("[red][!] No URL entered.[/red]")
            return
        base_url = base_url.rstrip("/")
        console.print(
            f"[cyan][*] Probing {len(ADMIN_PATHS)} common admin paths on "
            f"{base_url} ...[/cyan]"
        )
        found = []
        with ThreadPoolExecutor(max_workers=10) as pool:
            results = pool.map(
                _probe_path, [(base_url, p) for p in ADMIN_PATHS]
            )
        for path, status in results:
            if status is None:
                console.print(f"[dim]      no response  {path}[/dim]")
            elif status in (200, 301, 302, 401, 403):
                found.append((path, status))
                console.print(f"[green][+] FOUND[/green] {path}  (HTTP {status})")
            else:
                console.print(f"[dim]      not found    {path}  (HTTP {status})[/dim]")
        if found:
            console.print(f"\n[bold]Possible admin panels: {len(found)}[/bold]")
        else:
            console.print("\n[yellow][-] No common admin panel found.[/yellow]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def _resolve_subdomain(args):
    domain, word = args
    host = f"{word}.{domain}"
    try:
        ip = socket.gethostbyname(host)
        return host, ip
    except socket.gaierror:
        return host, None


def subdomain_finder():
    """[11] Check a built-in wordlist for live subdomains of a domain."""
    try:
        domain = input("\n[?] Enter domain (e.g. example.com): ").strip()
        if not domain:
            console.print("[red][!] No domain entered.[/red]")
            return
        domain = domain.replace("https://", "").replace("http://", "").strip("/")
        console.print(
            f"[cyan][*] Checking {len(SUBDOMAIN_WORDS)} subdomains of "
            f"{domain} ...[/cyan]"
        )
        found = []
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = pool.map(
                _resolve_subdomain, [(domain, w) for w in SUBDOMAIN_WORDS]
            )
        for host, ip in results:
            if ip:
                found.append((host, ip))
                console.print(f"[green][+] FOUND[/green] {host}  ->  {ip}")
        if found:
            console.print(f"\n[bold]Live subdomains: {len(found)}[/bold]")
        else:
            console.print("\n[yellow][-] No subdomain from the wordlist resolved.[/yellow]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def ssl_info():
    """[12] Fetch a website's SSL certificate details and expiry date."""
    try:
        host = input("\n[?] Enter domain (e.g. example.com): ").strip()
        if not host:
            console.print("[red][!] No domain entered.[/red]")
            return
        host = host.replace("https://", "").replace("http://", "").strip("/").split(":")[0]
        console.print(f"[cyan][*] Fetching SSL certificate for {host} ...[/cyan]")
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure_sock:
                cert = secure_sock.getpeercert()
        subject = dict(item[0] for item in cert.get("subject", []))
        issuer = dict(item[0] for item in cert.get("issuer", []))
        console.print(f"[green]Subject     :[/green] {subject.get('commonName', 'N/A')}")
        console.print(f"[green]Issuer      :[/green] {issuer.get('organizationName', issuer.get('commonName', 'N/A'))}")
        console.print(f"[green]Issued on   :[/green] {cert.get('notBefore')}")
        console.print(f"[green]Expires on  :[/green] {cert.get('notAfter')}")
        expiry = datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
        expiry = expiry.replace(tzinfo=timezone.utc)
        days_left = (expiry - datetime.now(timezone.utc)).days
        if days_left < 0:
            console.print(f"[red][!] Certificate EXPIRED {-days_left} day(s) ago![/red]")
        elif days_left <= 30:
            console.print(f"[yellow][!] Expires soon: {days_left} day(s) left.[/yellow]")
        else:
            console.print(f"[green]Valid for   : {days_left} more day(s)[/green]")
        sans = cert.get("subjectAltName", [])
        if sans:
            console.print("[green]Alt names   :[/green] " + ", ".join(v for _, v in sans[:10]))
    except socket.gaierror:
        console.print("[red][!] Could not resolve domain.[/red]")
    except ConnectionRefusedError:
        console.print("[red][!] Connection refused - port 443 may be closed.[/red]")
    except ssl.SSLError as exc:
        console.print(f"[red][!] SSL error: {exc}[/red]")
        if "WRONG_VERSION_NUMBER" in str(exc):
            console.print("[dim]Hint: a proxy may be intercepting TLS here. On a direct connection this check works normally.[/dim]")
    except socket.timeout:
        console.print("[red][!] Connection timed out.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")
