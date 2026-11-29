"""ISF - Network Scanner tools.

[01] IP Pinger
[02] Port Scanner
[03] DNS Lookup
[04] Website Header Grabber

Author  : DARK IBRAHIM
Version : 4.0.4
"""

import platform
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor

import requests
from rich.console import Console

console = Console()

COMMON_PORTS = {
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    135: "MS-RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    993: "IMAPS",
    995: "POP3S",
    1723: "PPTP",
    3306: "MySQL",
    3389: "RDP",
    5900: "VNC",
    8080: "HTTP-Proxy",
}


def ip_pinger():
    """[01] Ping a host and show round-trip replies."""
    try:
        host = input("\n[?] Enter IP or domain to ping: ").strip()
        if not host:
            console.print("[red][!] No host entered.[/red]")
            return
        count_flag = "-n" if platform.system().lower() == "windows" else "-c"
        console.print(f"[cyan][*] Pinging {host} ...[/cyan]")
        result = subprocess.run(
            ["ping", count_flag, "4", host],
            capture_output=True, text=True, timeout=20,
        )
        console.print(result.stdout or result.stderr)
        if result.returncode != 0:
            console.print("[yellow][!] ICMP ping failed - trying TCP reachability check...[/yellow]")
            try:
                target_ip = socket.gethostbyname(host)
            except socket.gaierror:
                console.print("[red][!] Could not resolve host.[/red]")
                return
            reachable = False
            for port in (80, 443):
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(3.0)
                    if sock.connect_ex((target_ip, port)) == 0:
                        console.print(f"[green][+] Host {host} ({target_ip}) is reachable on TCP port {port}.[/green]")
                        reachable = True
                    sock.close()
                    if reachable:
                        break
                except OSError:
                    pass
            if not reachable:
                console.print("[yellow][!] Host may be down or blocking ICMP and TCP 80/443.[/yellow]")
    except subprocess.TimeoutExpired:
        console.print("[red][!] Ping timed out.[/red]")
    except FileNotFoundError:
        console.print("[red][!] 'ping' command not found on this system.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def _check_port(args):
    host, port = args
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1.0)
        status = sock.connect_ex((host, port))
        sock.close()
        return port, status == 0
    except Exception:
        return port, False


def port_scanner():
    """[02] Scan common ports on a host."""
    try:
        host = input("\n[?] Enter IP or domain to scan: ").strip()
        if not host:
            console.print("[red][!] No host entered.[/red]")
            return
        try:
            target_ip = socket.gethostbyname(host)
        except socket.gaierror:
            console.print("[red][!] Could not resolve host.[/red]")
            return
        console.print(
            f"[cyan][*] Scanning {host} ({target_ip}) - "
            f"{len(COMMON_PORTS)} common ports ...[/cyan]"
        )
        open_ports = []
        with ThreadPoolExecutor(max_workers=20) as pool:
            results = pool.map(
                _check_port, [(target_ip, p) for p in COMMON_PORTS]
            )
        for port, is_open in results:
            name = COMMON_PORTS[port]
            if is_open:
                open_ports.append(port)
                console.print(f"[green][+] OPEN  [/green] {port}/tcp  {name}")
            else:
                console.print(f"[dim]      closed {port}/tcp  {name}[/dim]")
        console.print(
            f"\n[bold]Scan complete: {len(open_ports)} open port(s) "
            f"on {host}.[/bold]"
        )
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Scan interrupted.[/yellow]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def dns_lookup():
    """[03] Resolve a domain to its IP address(es)."""
    try:
        domain = input("\n[?] Enter domain (e.g. example.com): ").strip()
        if not domain:
            console.print("[red][!] No domain entered.[/red]")
            return
        console.print(f"[cyan][*] Resolving {domain} ...[/cyan]")
        hostname, aliases, ip_list = socket.gethostbyname_ex(domain)
        console.print(f"[green]Hostname :[/green] {hostname}")
        if aliases:
            console.print(f"[green]Aliases  :[/green] {', '.join(aliases)}")
        for ip in ip_list:
            console.print(f"[green]IP       :[/green] {ip}")
        try:
            infos = socket.getaddrinfo(domain, None)
            ipv6 = sorted({info[4][0] for info in infos if ":" in info[4][0]})
            for ip in ipv6:
                console.print(f"[green]IPv6     :[/green] {ip}")
        except socket.gaierror:
            pass
    except socket.gaierror:
        console.print("[red][!] Could not resolve domain. Check the spelling.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")


def header_grabber():
    """[04] Fetch and display a website's HTTP response headers."""
    try:
        url = input("\n[?] Enter website URL (e.g. https://example.com): ").strip()
        if not url:
            console.print("[red][!] No URL entered.[/red]")
            return
        if not url.startswith(("http://", "https://")):
            url = "https://" + url
        console.print(f"[cyan][*] Fetching headers from {url} ...[/cyan]")
        try:
            response = requests.head(url, timeout=10, allow_redirects=True)
        except requests.RequestException:
            response = requests.get(url, timeout=10, allow_redirects=True)
        console.print(f"[green]Status   :[/green] {response.status_code} "
                      f"{response.reason}")
        console.print(f"[green]Final URL:[/green] {response.url}")
        console.print("[bold]Headers:[/bold]")
        for key, value in response.headers.items():
            console.print(f"  [cyan]{key}:[/cyan] {value}")
    except requests.exceptions.ConnectionError:
        console.print("[red][!] Connection failed. Site may be down.[/red]")
    except requests.exceptions.Timeout:
        console.print("[red][!] Request timed out.[/red]")
    except Exception as exc:
        console.print(f"[red][!] Error: {exc}[/red]")
