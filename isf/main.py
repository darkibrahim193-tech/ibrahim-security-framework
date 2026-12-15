"""ISF v8.0.0 PREMIUM EDITION — interactive menu and CLI entry point.

* No arguments: the interactive menu (banner, search, help, themes).
* ``isf --list``: list every tool.
* ``isf --version``: show the version.
* ``isf --tool <slug> -t <target> [--json|--html|--txt]``: run one tool.

The menu is generated from the plugin registry; the prompt keeps the
classic v4 style: ``┌─[DARK IBRAHIM@ISF]─[~] └──╼ $``.
"""

from __future__ import annotations

import argparse
import re
import sys
from typing import Any, Optional

try:
    import pyfiglet
except ImportError:  # pyfiglet is optional at runtime
    pyfiglet = None

from rich import box
from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from isf import __version__
from isf.core import config as config_mod
from isf.core.logger import log_run, setup_logger
from isf.core.report import ToolResult, save_report
from isf.core.engine import (BUILTIN_PROFILES, EngineError,
                             effective_scope, resolve_profile,
                             resolve_scope)
from isf.core.utils import (active_scope, escape_markup, get_session,
                            safe_fetch)
from isf.plugins import Plugin, ToolContext, get_plugin, get_plugins


def _ensure_safe_stdio() -> None:
    """Make stdout/stderr replace unencodable characters.

    With a non-UTF-8 console encoding (``PYTHONIOENCODING=ascii``, a
    legacy Windows code page, some NetHunter terminals) the menu's
    box-drawing characters and the ``…`` in table cells raised
    ``UnicodeEncodeError`` and ISF died with a traceback. Setting
    ``errors="replace"`` keeps the real encoding but substitutes
    ``?`` for characters it cannot represent. Streams without
    ``reconfigure`` (captured output in tests) are left alone.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is None:
            continue
        try:
            reconfigure(errors="replace")
        except (ValueError, OSError):
            pass


_ensure_safe_stdio()

console = Console()

PROMPT = (
    "\033[1;31m┌─[\033[1;32mDARK IBRAHIM@ISF\033[1;31m]─[~]\n"
    "└──╼ $ \033[0m"
)

RELEASES_URL = "https://api.github.com/repos/darkibrahim193-tech/ibrahim-security-framework/releases/latest"

logger = setup_logger()

# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------

DISCLAIMER = (
    "For educational purposes and authorized security testing only. "
    "Only test systems you own or are authorized to test. "
    "DARK IBRAHIM is not responsible for any misuse."
)

# Terminal escape sequences in untrusted strings (server banners,
# header values, DNS records, plugin metadata): CSI sequences, OSC
# sequences (window title / hyperlinks, BEL- or ST-terminated),
# character-set and other two-character ESC sequences, plus stray
# C0/C1 control characters other than newline and tab. Rendered
# raw, these could recolour, overwrite or hide real output.
_ANSI_RE = re.compile(
    r"\x1b\[[0-?]*[ -/]*[@-~]"          # CSI ... final byte
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\|$)"  # OSC ... BEL / ST
    r"|\x1b[()][0-9A-B]"                # charset selection
    r"|\x1b[@-Z\\-_]"                  # other ESC sequences
    r"|[\x00-\x08\x0b-\x1f\x7f-\x9f]"  # other controls (keep \n, \t)
)


def strip_terminal_sequences(value: Any) -> str:
    """Return ``str(value)`` with ANSI/ESC sequences removed."""
    return _ANSI_RE.sub("", str(value))


def _sanitize_for_txt(value: Any) -> Any:
    """Recursively strip terminal sequences from strings in a value."""
    if isinstance(value, str):
        return strip_terminal_sequences(value)
    if isinstance(value, dict):
        return {strip_terminal_sequences(key): _sanitize_for_txt(item)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_for_txt(item) for item in value]
    return value


def _result_for_report(result: ToolResult, fmt: str) -> ToolResult:
    """Result to hand to ``save_report`` for ``fmt``.

    A TXT report is plain text a user may ``cat`` in a terminal, so
    untrusted strings in it must not carry live escape sequences:
    TXT gets a sanitized copy (the original result is untouched, so
    JSON/HTML/etc. keep the exact values). Other formats are
    returned unchanged.
    """
    if fmt != "txt":
        return result
    return ToolResult(
        strip_terminal_sequences(result.tool),
        strip_terminal_sequences(result.title),
        strip_terminal_sequences(result.target),
        _sanitize_for_txt(result.rows),
        strip_terminal_sequences(result.summary),
        _sanitize_for_txt(result.extra),
        findings=_sanitize_for_txt(result.findings),
    )


def show_banner(theme: dict[str, str]) -> None:
    """Print the ISF ASCII banner and info panel."""
    console.clear()
    accent = theme["accent"]
    if pyfiglet is not None:
        banner = pyfiglet.figlet_format("ISF", font="slant")
        console.print("[bold {}]{}[/bold {}]".format(accent, banner, accent))
    else:
        console.print("[bold {}]  ___  ____  _____ [/bold {}]".format(accent, accent))
        console.print("[bold {}] |_ _|/ ___||  ___|[/bold {}]".format(accent, accent))
        console.print("[bold {}]  | | \\___ \\| |_   [/bold {}]".format(accent, accent))
        console.print("[bold {}]  | |  ___) |  _|  [/bold {}]".format(accent, accent))
        console.print("[bold {}] |___||____/|_|    [/bold {}]".format(accent, accent))
    console.print("[bold white]     IBRAHIM SECURITY FRAMEWORK[/bold white]")
    console.print(
        Panel(
            "[bold cyan]Version :[/bold cyan] v{} PREMIUM    "
            "[bold cyan]Author  :[/bold cyan] DARK IBRAHIM\n"
            "[bold cyan]GitHub  :[/bold cyan] https://github.com/darkibrahim193-tech\n"
            "[bold cyan]Telegram:[/bold cyan] https://t.me/Hunter_1B4H14".format(__version__),
            border_style=accent,
            title="[bold {}]DARK IBRAHIM[/bold {}]".format(accent, accent),
        )
    )


def show_menu(plugins: list[Plugin], theme: dict[str, str]) -> dict[str, Plugin]:
    """Print the menu RedTiger-style: one bordered box per category,
    laid out in 2 columns side by side, RedTiger-style.

    Each category (Network Scanner, OSINT, Web Utilities, Security
    Utilities, System Info, Android Security) is its own box with a
    medium-thick (HEAVY) border all around it, with the category
    name in the top border. On a narrow phone terminal the boxes
    stack instead of squeezing into 3 unreadable columns, so long
    tool names are never cut. Numbers are the 01..NN positions of
    the full plugin list, sequential by category, so a filtered view
    still accepts the same numbers. Exit (61) sits at the bottom of
    the last box.
    """
    full = get_plugins()
    full_numbers = {plugin.slug: str(i + 1).zfill(2) for i, plugin in enumerate(full)}

    # Group the displayed plugins by category, keeping first-seen
    # category order. MENU_ORDER lists the tools sequentially by
    # category, so each category forms one box in number order.
    grouped: list[tuple[str, list[Plugin]]] = []
    by_category: dict[str, list[Plugin]] = {}
    for plugin in plugins:
        if plugin.category not in by_category:
            by_category[plugin.category] = []
            grouped.append((plugin.category, by_category[plugin.category]))
        by_category[plugin.category].append(plugin)

    # Short display title: the full Android category name is too long
    # for a 2-column box, so it is shortened on screen only.
    short_titles = {
        "Android Security & Malware Intelligence": "Android Security",
    }
    # RedTiger-style 2-column layout: two category boxes side by side.
    # Below 88 cols the boxes stack in one column instead of squeezing,
    # so long tool names are never cut or wrapped (the longest name,
    # "Password Strength & Hash Audit", needs a 42-col box).
    two_columns = console.width >= 88
    panel_width = (console.width // 2 - 2) if two_columns else None
    panels = []
    for index, (category, part) in enumerate(grouped):
        inner = Table(show_header=False, box=None, expand=False, padding=(0, 1))
        inner.add_column("No.", style="bold yellow", width=4, justify="right")
        inner.add_column("Module", style="bold white", no_wrap=False)
        for plugin in part:
            inner.add_row(full_numbers[plugin.slug], plugin.name)
        if index == len(grouped) - 1:
            exit_number = str(len(full) + 1).zfill(2)
            inner.add_row("", "[bold red]── System ──[/bold red]")
            inner.add_row(exit_number, "Exit Toolkit")
        display_title = short_titles.get(category, category)
        panels.append(
            Panel(
                inner,
                title="[bold {}] {} [/bold {}]".format(theme["accent"], display_title, theme["accent"]),
                box=box.HEAVY,
                border_style=theme["accent"],
                expand=False,
                width=panel_width,
            )
        )

    console.print(
        "[bold {}]— ISF MAIN MENU —[/bold {}]".format(theme["accent"], theme["accent"]),
        justify="center",
    )
    if panels and two_columns:
        grid = Table(show_header=False, box=None, expand=False, padding=(0, 1))
        grid.add_column(justify="left")
        grid.add_column(justify="left")
        for i in range(0, len(panels), 2):
            row = panels[i:i + 2]
            if len(row) == 1:
                row = row + [""]
            grid.add_row(*row)
        console.print(grid)
    elif panels:
        console.print(Columns(panels, equal=True, expand=False))
    console.print(
        "[dim]Tip: type /text or 'search text' to filter, 'help' for commands.[/dim]"
    )
    return {full_numbers[p.slug]: p for p in full}


def show_help(theme: dict[str, str]) -> None:
    """Print the help panel (menu commands, themes, CLI examples)."""
    tool_count = len(get_plugins())
    console.print(
        Panel(
            "[bold]Menu commands[/bold]\n"
            "  [yellow]01-{:02d}[/yellow]   Run a tool by its number\n".format(tool_count)
            + "  [yellow]/text[/yellow] or [yellow]search text[/yellow]   Filter the menu\n"
            "  [yellow]help[/yellow]    Show this help\n"
            "  [yellow]theme dark|hacker|minimal[/yellow]   Change the colour theme\n"
            "  [yellow]plugins[/yellow]    List local plugins (run via CLI --plugin-run)\n"
            "  [yellow]q[/yellow] / [yellow]exit[/yellow]    Quit ISF\n\n"
            "[bold]After a scan[/bold]\n"
            "  Save report? (j/h/t/p/s/e/n)  — j = JSON, h = HTML, t = TXT, p = PDF, s = SARIF, e = evidence bundle, n = no\n"
            "  Reports are saved in ~/.isf/reports/\n\n"
            "[bold]CLI examples[/bold]\n"
            "  isf --list\n"
            "  isf --tool port-scan -t example.com --ports 1-1000 --json --authorize\n"
            "  isf --tool dns-lookup -t example.com --authorize\n"
            "  isf --tool hash-id --hash 5d41402abc4b2a76b9719d911017c592\n"
            "  isf --tool jwt-decode --token <token>\n"
            "  isf --tool apk-analyze --file sample.apk\n"
            "  isf --tool device-audit --adb --authorize\n"
            "  isf --tool rat-detect --file sample.apk\n"
            "  isf --tool vuln-scan -t example.com --authorize\n"
            "  isf --tool vuln-scan -t example.com --advanced-web --authorize\n"
            "  isf --tool sqli-xss -t 'https://example.com/search?q=1' --authorize\n"
            "  isf --tool sqli-xss -t 'https://example.com/search?q=1' --advanced-web --authorize\n"
            "  isf --tool dorking -t example.com --keyword admin\n"
            "  isf --tool exif-analyze --file photo.jpg\n"
            "  isf --tool pass-audit --text 'MyPass123!'\n"
            "  isf --tool c2-ioc -t evil.example.com\n"
            "  isf --tool quarantine --file sample.apk --mode quarantine\n"
            "  isf --tool vuln-scan -t example.com --profile standard --authorize\n"
            "  isf --tool vuln-scan -t example.com --scope-host example.com --authorize\n"
            "  isf --tool adv-sqli -t 'https://example.com/search?q=1' --authorize\n"
            "  isf --tool adv-idor -t https://example.com --cookie 'session=A' --second-cookie 'session=B' --authorize\n"
            "  isf --tool subdomain-discovery -t example.com --authorize\n"
            "  isf --tool dns-enum -t example.com --authorize\n"
            "  isf --tool osint-report -t example.com --modules dns,whois,ssl --authorize\n"
            "  isf --tool spiderfoot --file export.json\n"
            "  isf --tool osint-export --file report.json --mode both\n"
            "  isf --list-profiles / --plugin-list / --api\n\n"
            "[dim]{}[/dim]".format(DISCLAIMER),
            title="[bold {}]ISF HELP[/bold {}]".format(theme["accent"], theme["accent"]),
            border_style=theme["accent"],
        )
    )


def display_result(result: ToolResult) -> None:
    """Render a tool result as a Rich table, then its summary panel.

    All cell values are rendered as ``rich.text.Text`` (no markup
    parsing), so a server-controlled string such as a banner, header
    value or DNS TXT record can never inject Rich markup into the
    terminal, and ANSI/ESC sequences are stripped first so it cannot
    recolour or overwrite the output either. Mixed-shape rows are
    shown with the union of all keys so no column is silently
    dropped.
    """
    from rich.text import Text

    if not result.rows:
        console.print("[yellow][-] No results.[/yellow]")
    elif all(set(row.keys()) == {"label", "value"} for row in result.rows):
        table = Table(show_header=True, header_style="bold white on red",
                      border_style="red", expand=False, padding=(0, 1))
        table.add_column("Field", style="bold cyan", no_wrap=False)
        table.add_column("Value", style="white", no_wrap=False)
        for row in result.rows:
            table.add_row(Text(strip_terminal_sequences(row["label"])),
                          Text(strip_terminal_sequences(row["value"])))
        console.print(table)
    else:
        keys: list[str] = []
        for row in result.rows:
            for key in row.keys():
                if key not in keys:
                    keys.append(str(key))
        table = Table(show_header=True, header_style="bold white on red",
                      border_style="red", expand=False, padding=(0, 1))
        for key in keys:
            table.add_column(Text(strip_terminal_sequences(key).title()),
                             no_wrap=False)
        for row in result.rows:
            table.add_row(*[Text(strip_terminal_sequences(row.get(key, "")))
                            for key in keys])
        console.print(table)
    if result.summary:
        console.print(
            Panel(Text(strip_terminal_sequences(result.summary)),
                  border_style="green", title="[bold green]Result[/bold green]")
        )


def ask_save_report(result: ToolResult, cfg: dict) -> None:
    """Ask which report format to save (JSON/HTML/TXT/PDF/SARIF/evidence)."""
    try:
        answer = input(
            "\nSave report? (j=JSON / h=HTML / t=TXT / p=PDF / "
            "s=SARIF / e=evidence / n=no): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    fmt_map = {"j": "json", "h": "html", "t": "txt", "p": "pdf",
               "s": "sarif", "e": "evidence"}
    fmt = fmt_map.get(answer)
    if not fmt:
        return
    try:
        path = save_report(_result_for_report(result, fmt), fmt,
                           report_dir=cfg.get("report_dir"))
        console.print("[green][+] Report saved: {}[/green]".format(escape_markup(path)))
    except Exception as exc:  # a failed save must not crash the menu
        console.print("[red][!] Could not save report: {}[/red]".format(
            escape_markup(strip_terminal_sequences(exc))))


# ---------------------------------------------------------------------------
# Consent and update check
# ---------------------------------------------------------------------------

def ensure_consent(cfg: dict) -> bool:
    """Show the first-run consent screen; return True when accepted."""
    if cfg.get("consent_accepted"):
        return True
    console.print(
        Panel(
            "[bold red]AUTHORIZED TESTING ONLY[/bold red]\n\n"
            "Use ISF only on systems you own or are authorized to test.\n"
            "Unauthorized scanning or hacking is illegal.\n\n"
            "[dim]DARK IBRAHIM is not responsible for any misuse.[/dim]",
            title="[bold red]ISF - PLEASE READ[/bold red]",
            border_style="red",
        )
    )
    try:
        answer = input("Do you accept? (y/n): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    if answer in ("y", "yes"):
        cfg["consent_accepted"] = True
        config_mod.save_config(cfg)
        return True
    console.print("[yellow]Consent declined. Exiting ISF.[/yellow]")
    return False


def _parse_version(tag: str) -> Optional[tuple[int, ...]]:
    """Parse a dotted version tag (e.g. "v7.9.0" or "7.9.0") into ints.

    Returns None for anything that is not a plain dotted-number
    version, so a weird tag can never be treated as an update.
    """
    cleaned = (tag or "").strip().lstrip("vV")
    if not cleaned:
        return None
    parts = cleaned.split(".")
    try:
        numbers = tuple(int(part) for part in parts)
    except ValueError:
        return None
    if not numbers or any(number < 0 for number in numbers):
        return None
    return numbers


def _is_newer_version(latest: str, current: str) -> bool:
    """Return True only when the latest release is really newer."""
    latest_parsed = _parse_version(latest)
    current_parsed = _parse_version(current)
    if latest_parsed is None or current_parsed is None:
        return False
    return latest_parsed > current_parsed


def check_for_updates() -> None:
    """One-line notice when a newer ISF release exists; silent offline.

    Never raises, never prints errors, and never delays startup by
    more than the 3-second timeout. An older release than the one
    installed is not reported as an update.
    """
    try:
        # Fixed GitHub API URL, still fetched through the SSRF guard
        # (validated DNS, pinned connection, capped body).
        response = safe_fetch(get_session(timeout=3, retries=0),
                              RELEASES_URL, timeout=3)
        if response.status_code != 200:
            return
        tag = str(response.json().get("tag_name", "")).lstrip("v")
        if tag and _is_newer_version(tag, __version__):
            console.print(
                "[yellow][*] A newer ISF version is available: v{} "
                "(you have v{}). See https://github.com/darkibrahim193-tech[/yellow]".format(
                    escape_markup(tag), __version__)
            )
    except Exception:
        return


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _api_port(value: str) -> int:
    """argparse type for --api-port: an integer in 1-65535.

    Port 0 and out-of-range values are a clean argparse error
    (exit 2), never an ``OverflowError`` traceback from the socket
    bind inside the API server.
    """
    try:
        port = int(value)
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError(
            "API port must be an integer between 1 and 65535, "
            "got {!r}".format(value))
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError(
            "API port must be between 1 and 65535, got {}".format(port))
    return port


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for CLI mode."""
    parser = argparse.ArgumentParser(
        prog="isf",
        description="IBRAHIM SECURITY FRAMEWORK (ISF) v{} PREMIUM - DARK IBRAHIM".format(__version__),
        epilog=DISCLAIMER,
    )
    parser.add_argument("--version", action="version",
                        version="ISF {}".format(__version__))
    parser.add_argument("--list", action="store_true",
                        help="List all available tools and exit")
    parser.add_argument("--self-check", action="store_true",
                        help="Offline device self-check (Python, "
                             "dependencies, terminal, core modules, "
                             "60 tools, reports, SSRF/scope guards) "
                             "and exit; no network is used")
    parser.add_argument("--tool", metavar="SLUG",
                        help="Run one tool by its slug (see --list)")
    parser.add_argument("-t", "--target", metavar="TARGET",
                        help="Target host, domain, URL, IP or phone number")
    parser.add_argument("--ports", metavar="SPEC",
                        help="Port spec for port-scan: e.g. 80, 22,80,443, 1-1000")
    parser.add_argument("--top100", action="store_true",
                        help="Port-scan: scan the top-100 ports")
    parser.add_argument("--top1000", action="store_true",
                        help="Port-scan: scan ports 1-1000 (well-known range)")
    parser.add_argument("--allow-private", action="store_true",
                        help="Allow private/loopback targets (local testing only; "
                             "disables SSRF protection for this run)")
    parser.add_argument("--authorize", action="store_true",
                        help="Confirm you have authorization to test the target. "
                             "Required for tools that contact an external target "
                             "(network, OSINT and web tools).")
    parser.add_argument("--banner", action="store_true",
                        help="Port-scan: grab service banners")
    parser.add_argument("--cafile", metavar="FILE",
                        help="Port-scan HTTPS / Option 17: CA bundle file for a local/self-signed "
                             "test server or private CA (TLS verification stays ON; "
                             "this only sets the trusted CA bundle)")
    parser.add_argument("--connect-timeout", metavar="SECONDS", type=float,
                        help="Port-scan: connect timeout in seconds (default 2.0)")
    parser.add_argument("--read-timeout", metavar="SECONDS", type=float,
                        help="Port-scan: banner read timeout in seconds (default 2.0)")
    parser.add_argument("--wordlist", metavar="FILE",
                        help="Subdomain finder: custom wordlist file")
    parser.add_argument("--expected-origin", metavar="ORIGIN", default=None,
                        help="cors-check: expected/trusted origin to "
                             "verify, e.g. https://app.example.com")
    parser.add_argument("--http-check", action="store_true",
                        help="Subdomain finder: probe HTTP/HTTPS reachability (active check)")
    parser.add_argument("--option17-mode", metavar="MODE", default="both",
                        choices=("both", "availability", "admin"),
                        help="Option 17: both (default), availability only, "
                             "or admin discovery only")
    parser.add_argument("--dns-timeout", metavar="SECONDS", type=float,
                        default=None,
                        help="Option 17: DNS timeout in seconds")
    parser.add_argument("--tcp-timeout", metavar="SECONDS", type=float,
                        default=None,
                        help="Option 17: TCP connect timeout in seconds")
    parser.add_argument("--tls-timeout", metavar="SECONDS", type=float,
                        default=None,
                        help="Option 17: TLS handshake timeout in seconds")
    parser.add_argument("--http-timeout", metavar="SECONDS", type=float,
                        default=None,
                        help="Option 17: HTTP response timeout in seconds")
    parser.add_argument("--availability-retries", metavar="N", type=int,
                        default=None,
                        help="Option 17: safe HTTP retries for transient "
                             "network errors (0-2, default 1)")
    parser.add_argument("--admin-profile", metavar="PROFILE", default=None,
                        choices=("standard", "deep"),
                        help="Option 17 admin discovery profile")
    parser.add_argument("--admin-path", metavar="PATH", action="append",
                        default=None,
                        help="Option 17: extra relative admin path "
                             "(repeatable, e.g. /staff/login)")
    parser.add_argument("--admin-base-path", metavar="PATH", default=None,
                        help="Option 17: application base path for common "
                             "admin paths, e.g. /app")
    parser.add_argument("--admin-threads", metavar="N", type=int,
                        default=None,
                        help="Option 17: admin path concurrency (1-8, "
                             "default 2)")
    parser.add_argument("--admin-delay", metavar="SECONDS", type=float,
                        default=None,
                        help="Option 17: delay between admin request batches")
    parser.add_argument("--admin-max-paths", metavar="N", type=int,
                        default=None,
                        help="Option 17: maximum active admin paths")
    parser.add_argument("--admin-max-total-requests", metavar="N", type=int,
                        default=None,
                        help="Option 17: passive + baseline + active "
                             "request budget")
    parser.add_argument("--file", metavar="FILE",
                        help="File path for file-based tools (APK, log, JSON report, sample, observables)")
    parser.add_argument("--ioc-file", metavar="FILE",
                        help="C2 IOC rules JSON file (default: bundled rules)")
    parser.add_argument("--quarantine-dir", metavar="DIR",
                        help="Quarantine directory (default: ~/.isf/quarantine)")
    parser.add_argument("--hash", metavar="HASH", dest="hash_value",
                        help="Hash to identify (hash-id)")
    parser.add_argument("--token", metavar="JWT",
                        help="JWT token to decode (jwt-decode)")
    parser.add_argument("--text", metavar="TEXT",
                        help="Input text (md5, sha256, base64)")
    parser.add_argument("--mode", metavar="MODE",
                        help="Base64 mode: 1/encode or 2/decode")
    parser.add_argument("--length", metavar="N",
                        help="Password length for password-gen (8-64)")
    parser.add_argument("--keyword", metavar="WORD",
                        help="Keyword for dorking (Google Dorking Query Builder)")
    parser.add_argument("--max-params", metavar="N", type=int,
                        help="SQLi/XSS checker: max parameters to test (1-20, default 4)")
    parser.add_argument("--max-requests", metavar="N", type=int,
                        help="SQLi/XSS checker: max requests per scan (default 60)")
    parser.add_argument("--probe-post-forms", action="store_true",
                        help="SQLi/XSS checker: also probe discovered POST "
                             "forms and JSON inputs (default is GET / "
                             "query-parameter probing only; login, "
                             "payment, delete and other state-changing "
                             "or hidden-field-heavy forms are always "
                             "skipped and reported)")
    parser.add_argument("--advanced-web", action="store_true",
                        help="Advanced web checks inside existing tools: "
                             "vuln-scan adds API security + CSRF analysis; "
                             "sqli-xss adds SSTI + advanced XSS analysis")
    parser.add_argument("--idor-url", metavar="URL", action="append", default=None,
                        help="vuln-scan IDOR/BOLA: object URL owned by "
                             "account A (repeatable, max 10 checked)")
    parser.add_argument("--account-a", metavar="HEADER", action="append",
                        default=None,
                        help="vuln-scan IDOR/BOLA: account A header, e.g. "
                             "'Cookie: session=...' (repeatable; never "
                             "printed or saved in reports)")
    parser.add_argument("--account-b", metavar="HEADER", action="append",
                        default=None,
                        help="vuln-scan IDOR/BOLA: account B header, e.g. "
                             "'Cookie: session=...' (repeatable; never "
                             "printed or saved in reports)")
    parser.add_argument("--adb", action="store_true",
                        help="device-audit: read-only ADB audit of your "
                             "OWN device (needs --authorize in CLI mode; "
                             "ownership is confirmed in the menu)")
    parser.add_argument("--adb-serial", metavar="SERIAL", default=None,
                        help="device-audit --adb: pick your attached "
                             "device by serial")
    parser.add_argument("--adb-tcp", metavar="IP:PORT", default=None,
                        help="device-audit --adb: your own LAN device "
                             "address, private IP only, e.g. "
                             "192.168.1.50:5555")
    parser.add_argument("--json", action="store_true",
                        help="Save the result as a JSON report")
    parser.add_argument("--html", action="store_true",
                        help="Save the result as an HTML report")
    parser.add_argument("--txt", action="store_true",
                        help="Save the result as a TXT report")
    parser.add_argument("--pdf", action="store_true",
                        help="Save the result as a PDF report "
                             "(CVSS/CWE findings, evidence bundle "
                             "saved alongside)")
    parser.add_argument("--sarif", action="store_true",
                        help="Save the result as a SARIF 2.1.0 report")
    parser.add_argument("--evidence", action="store_true",
                        help="Save the evidence bundle JSON "
                             "(redacted, SHA-256 indexed)")
    parser.add_argument("--profile", metavar="NAME", default=None,
                        help="Scan profile: quick, standard or deep "
                             "(see --list-profiles), or a name from "
                             "--profile-file")
    parser.add_argument("--profile-file", metavar="FILE", default=None,
                        help="Custom scan profile JSON file")
    parser.add_argument("--list-profiles", action="store_true",
                        help="List built-in scan profiles and exit")
    parser.add_argument("--scope", metavar="HOST", action="append",
                        dest="scope_host", default=None,
                        help="Allowed scope host, e.g. example.com or "
                             "'*.example.com' (repeatable)")
    parser.add_argument("--scope-host", metavar="HOST", action="append",
                        dest="scope_host", default=None,
                        help="Allowed scope host (repeatable)")
    parser.add_argument("--scope-path", metavar="PATH", action="append",
                        default=None,
                        help="Allowed scope path prefix, e.g. /app "
                             "(repeatable)")
    parser.add_argument("--scope-exclude-path", metavar="PATH",
                        action="append", default=None,
                        help="Excluded scope path prefix (repeatable)")
    parser.add_argument("--scope-file", metavar="FILE", default=None,
                        help="Scope JSON file (allowed_hosts, "
                             "allowed_paths, excluded_paths, "
                             "max_requests, rate_limit_per_sec)")
    parser.add_argument("--scope-max-requests", metavar="N", type=int,
                        default=None,
                        help="Scope request budget for this run")
    parser.add_argument("--scope-rate", metavar="RPS", type=float,
                        default=None,
                        help="Scope rate limit, requests per second")
    parser.add_argument("--plugin-list", action="store_true",
                        help="List local plugins and exit (no plugin "
                             "code is imported)")
    parser.add_argument("--plugin-info", metavar="NAME", default=None,
                        help="Show one local plugin incl. SHA-256")
    parser.add_argument("--plugin-enable", metavar="NAME", default=None,
                        help="Enable a local plugin (persisted)")
    parser.add_argument("--plugin-disable", metavar="NAME", default=None,
                        help="Disable a local plugin (persisted)")
    parser.add_argument("--plugin-run", metavar="SLUG", default=None,
                        help="Run an enabled plugin tool by slug "
                             "(plugin tools are CLI-only; the core "
                             "menu stays 01-60 + Exit 61)")
    parser.add_argument("--plugins-dir", metavar="DIR", default=None,
                        help="Local plugins directory "
                             "(default: ./plugins or ~/.isf/plugins)")
    parser.add_argument("--plugin-state", metavar="FILE", default=None,
                        help="Plugin enable/disable state file")
    parser.add_argument("--api", action="store_true",
                        help="Serve the local automation API "
                             "(127.0.0.1 only by default; token from "
                             "ISF_API_TOKEN or generated and shown once)")
    parser.add_argument("--api-host", metavar="HOST", default="127.0.0.1",
                        help="API bind host (default 127.0.0.1)")
    parser.add_argument("--api-port", metavar="PORT", type=_api_port,
                        default=8765,
                        help="API port, 1-65535 (default 8765)")
    parser.add_argument("--api-allow-remote", action="store_true",
                        help="Allow a non-loopback API bind (also "
                             "requires ISF_API_TOKEN to be set)")
    parser.add_argument("--cookie", metavar="COOKIE", default=None,
                        help="Session cookie for Advanced Web Security "
                             "tools 42-51 (or ISF_COOKIE env)")
    parser.add_argument("--second-cookie", metavar="COOKIE", default=None,
                        help="Second account cookie for IDOR/BOLA "
                             "(or ISF_SECOND_COOKIE env)")
    parser.add_argument("--max-pages", metavar="N", type=int, default=None,
                        help="Crawl page cap for Advanced Web Security tools")
    parser.add_argument("--delay", metavar="SECONDS", type=float,
                        default=None,
                        help="Delay between requests (Advanced Web Security)")
    parser.add_argument("--insecure", action="store_true",
                        help="Skip TLS verification (Advanced Web Security)")
    parser.add_argument("--oob-callback", metavar="URL", default=None,
                        help="Out-of-band callback URL for SSRF Detector")
    parser.add_argument("--stored-submit-url", metavar="URL", default=None,
                        help="Stored XSS submit URL (your own form)")
    parser.add_argument("--stored-view-url", metavar="URL", default=None,
                        help="Stored XSS view URL for re-fetch check")
    parser.add_argument("--modules", metavar="LIST", default=None,
                        help="osint-report: comma-separated modules "
                             "(subdomain,dns,whois,ip,email,ssl; "
                             "default all)")
    parser.add_argument("--output", metavar="PATH", default=None,
                        help="osint-export: output file (single "
                             "format) or folder")
    parser.add_argument("--port", metavar="N", type=int, default=None,
                        help="ssl-info/ssl-discovery/osint-report: TLS port "
                             "(default 443)")
    parser.add_argument("--no-update-check", action="store_true",
                        help="Skip the update check in menu mode")
    return parser


def validate_plugin_cli_flags(parser: argparse.ArgumentParser) -> list[str]:
    """Check that every plugin's declared ``cli_flags`` exist in the parser.

    Each plugin declares the CLI flags it understands (e.g.
    ``["-t/--target", "--ports"]``); the parser hardcodes them
    separately, so the two lists can drift. Returns a list of warning
    strings (empty when everything matches). Never raises.
    """
    warnings: list[str] = []
    try:
        known: set[str] = set()
        for action in parser._actions:
            known.update(getattr(action, "option_strings", []))
        for plugin in get_plugins():
            for declared in plugin.cli_flags:
                forms = [part.strip() for part in declared.split("/") if part.strip()]
                if not any(form in known for form in forms):
                    warnings.append(
                        "Plugin {!r} declares CLI flag {!r} which the "
                        "argument parser does not define.".format(plugin.slug, declared)
                    )
    except Exception:
        return warnings
    return warnings


def run_tool_cli(plugin: Plugin, args: argparse.Namespace, cfg: dict) -> int:
    """Run one plugin in CLI mode. Returns the process exit code.

    A tool that contacts an external target (``requires_authorization``)
    refuses to run without ``--authorize`` — exit code 1 with a clear
    message. Local tools need no flag.
    """
    if plugin.requires_authorization and not getattr(args, "authorize", False):
        console.print(
            "[red][!] '{}' contacts an external target. Re-run with "
            "--authorize to confirm you have authorization to test "
            "it.[/red]".format(escape_markup(plugin.slug))
        )
        return 1
    # Phase 5 engine: profile + scope resolve BEFORE any scan; an
    # invalid profile/scope is a clean error and nothing runs.
    # Scope never replaces the authorization check above.
    try:
        profile = resolve_profile(getattr(args, "profile", None),
                                  getattr(args, "profile_file", None))
        scope = resolve_scope(
            scope_file=getattr(args, "scope_file", None),
            hosts=getattr(args, "scope_host", None),
            paths=getattr(args, "scope_path", None),
            excluded=getattr(args, "scope_exclude_path", None),
            max_requests=getattr(args, "scope_max_requests", None),
            rate_limit_per_sec=getattr(args, "scope_rate", None))
    except EngineError as exc:
        console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return 2
    if scope is not None and args.target:
        reason = None
        if "://" in str(args.target):
            reason = scope.check_url(str(args.target))
        elif scope.allowed_hosts:
            reason = scope.check_host(
                str(args.target).split("/")[0].split(":")[0])
        if reason:
            console.print(
                "[red][!] Scope blocked: {}. Nothing was sent.[/red]"
                .format(escape_markup(reason)))
            return 1
    if profile is not None:
        cfg = dict(cfg)
        cfg["timeout"] = profile.timeout
    options = {
        "ports": args.ports,
        "top100": args.top100,
        "top1000": args.top1000,
        "banner": args.banner,
        "wordlist": args.wordlist,
        "http_check": args.http_check,
        "option17_mode": getattr(args, "option17_mode", "both"),
        "dns_timeout": getattr(args, "dns_timeout", None),
        "tcp_timeout": getattr(args, "tcp_timeout", None),
        "tls_timeout": getattr(args, "tls_timeout", None),
        "http_timeout": getattr(args, "http_timeout", None),
        "availability_retries": getattr(
            args, "availability_retries", None
        ),
        "admin_profile": getattr(args, "admin_profile", None),
        "admin_path": getattr(args, "admin_path", None),
        "admin_base_path": getattr(args, "admin_base_path", None),
        "admin_threads": getattr(args, "admin_threads", None),
        "admin_delay": getattr(args, "admin_delay", None),
        "admin_max_paths": getattr(args, "admin_max_paths", None),
        "admin_max_total_requests": getattr(
            args, "admin_max_total_requests", None
        ),
        "expected_origin": getattr(args, "expected_origin", None),
        "hash": args.hash_value,
        "token": args.token,
        "text": args.text,
        "mode": args.mode,
        "length": args.length,
        "keyword": args.keyword,
        "allow_private": args.allow_private,
        "cafile": getattr(args, "cafile", None),
        "connect_timeout": getattr(args, "connect_timeout", None),
        "read_timeout": getattr(args, "read_timeout", None),
        "file": args.file,
        "ioc_file": args.ioc_file,
        "quarantine_dir": args.quarantine_dir,
        "max_params": args.max_params,
        "max_requests": args.max_requests,
        "advanced_web": getattr(args, "advanced_web", False),
        "probe_post_forms": getattr(args, "probe_post_forms", False),
        "idor_url": getattr(args, "idor_url", None),
        "account_a": getattr(args, "account_a", None),
        "account_b": getattr(args, "account_b", None),
        "adb": getattr(args, "adb", False),
        "adb_serial": getattr(args, "adb_serial", None),
        "adb_tcp": getattr(args, "adb_tcp", None),
        "authorize": getattr(args, "authorize", False),
        "profile": profile.to_dict() if profile else None,
        "profile_checks": list(profile.checks) if profile else None,
        "scope": scope.to_dict() if scope else None,
        "advanced_explicit": bool(getattr(args, "advanced_web", False)),
        "cookie": getattr(args, "cookie", None),
        "second_cookie": getattr(args, "second_cookie", None),
        "max_pages": getattr(args, "max_pages", None),
        "delay": getattr(args, "delay", None),
        "insecure": getattr(args, "insecure", False),
        "oob_callback": getattr(args, "oob_callback", None),
        "stored_submit_url": getattr(args, "stored_submit_url", None),
        "stored_view_url": getattr(args, "stored_view_url", None),
        "modules": getattr(args, "modules", None),
        "output": getattr(args, "output", None),
        "port": getattr(args, "port", None),
    }
    if profile is not None:
        if not options["advanced_web"]:
            options["advanced_web"] = profile.advanced_web
        if options["max_requests"] is None:
            options["max_requests"] = profile.max_requests
        if options["max_params"] is None:
            options["max_params"] = profile.max_params
        options["min_delay"] = profile.min_delay
    ctx = ToolContext(console=console, config=cfg, interactive=False,
                      target=args.target, options=options)
    try:
        with active_scope(effective_scope(profile, scope)):
            result = plugin.run(ctx)
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Interrupted.[/yellow]")
        return 130
    except Exception as exc:  # the CLI must never crash with a traceback
        console.print("[red][!] Tool error: {}[/red]".format(escape_markup(exc)))
        logger.exception("CLI tool %s failed", plugin.slug)
        return 1
    if result is None:
        return 1
    display_result(result)
    log_run(result.tool, result.target)
    report_failed = False
    for flag, fmt in (("json", "json"), ("html", "html"),
                      ("txt", "txt"), ("pdf", "pdf"),
                      ("sarif", "sarif"), ("evidence", "evidence")):
        if getattr(args, flag):
            try:
                path = save_report(_result_for_report(result, fmt), fmt,
                                   report_dir=cfg.get("report_dir"))
                console.print("[green][+] Report saved: {}[/green]".format(escape_markup(path)))
            except Exception as exc:
                # Report every failed format, keep saving the rest,
                # and exit non-zero so scripts/CI see the failure.
                report_failed = True
                console.print("[red][!] Could not save report: {}[/red]".format(
                    escape_markup(strip_terminal_sequences(exc))))
    return 1 if report_failed else 0


def list_profiles() -> None:
    """Print built-in scan profiles."""
    table = Table(title="[bold red]ISF Scan Profiles[/bold red]",
                  show_header=True, header_style="bold white on red",
                  border_style="red", expand=False, padding=(0, 1))
    for column in ("Profile", "Checks", "Max requests", "Timeout",
                   "Rate/s", "Description"):
        table.add_column(column, no_wrap=False)
    for profile in BUILTIN_PROFILES.values():
        table.add_row(profile.name, ", ".join(profile.checks),
                      str(profile.max_requests), str(profile.timeout),
                      str(profile.rate_limit_per_sec or "-"),
                      profile.description)
    console.print(table)
    console.print("[dim]Use: isf --tool vuln-scan -t example.com "
                  "--profile standard --authorize[/dim]")


def _plugin_table(infos) -> None:
    table = Table(title="[bold red]ISF Local Plugins[/bold red]",
                  show_header=True, header_style="bold white on red",
                  border_style="red", expand=False, padding=(0, 1))
    for column in ("Plugin", "Version", "State", "Author",
                   "Description"):
        table.add_column(column, no_wrap=False)
    for info in infos:
        if info.error:
            state = "error"
        elif info.enabled:
            state = "enabled"
        else:
            state = "disabled"
        table.add_row(strip_terminal_sequences(info.name),
                      strip_terminal_sequences(info.version or "-"), state,
                      strip_terminal_sequences(info.author or "-"),
                      strip_terminal_sequences(
                          info.description or info.error or "-"))
    console.print(table)
    if not infos:
        console.print("[yellow][-] No local plugins found.[/yellow]")


def run_plugin_command(args: argparse.Namespace, cfg: dict) -> int:
    """--plugin-list/info/enable/disable/run (CLI-only plugin tools)."""
    from isf.core import external_plugins as ext

    plugins_dir = getattr(args, "plugins_dir", None)
    state_path = getattr(args, "plugin_state", None)
    try:
        if args.plugin_list:
            _plugin_table(ext.discover_plugins(plugins_dir, state_path))
            return 0
        if args.plugin_info:
            info = ext.get_plugin_info(args.plugin_info, plugins_dir,
                                       state_path)
            if info is None:
                console.print("[red][!] Unknown plugin '{}'.[/red]"
                              .format(escape_markup(args.plugin_info)))
                return 2
            rows = [
                ("Plugin", info.name), ("Version", info.version or "-"),
                ("Author", info.author or "-"),
                ("Description", info.description or "-"),
                ("Entry point", info.entry_point or "-"),
                ("ISF compatibility", info.isf_version or "*"),
                ("State", "enabled" if info.enabled else "disabled"),
                ("Directory", str(info.directory)),
                ("SHA-256 (combined)", info.sha256 or "-"),
            ]
            if info.error:
                rows.append(("Error", info.error))
            for entry in info.files:
                rows.append(("File " + entry["path"],
                             entry["sha256"]))
            for label, value in rows:
                console.print("[bold cyan]{}:[/bold cyan] {}".format(
                    escape_markup(strip_terminal_sequences(label)),
                    escape_markup(strip_terminal_sequences(value))))
            return 0
        if args.plugin_enable or args.plugin_disable:
            name = args.plugin_enable or args.plugin_disable
            info = ext.set_plugin_enabled(
                name, bool(args.plugin_enable), plugins_dir, state_path)
            console.print("[green][+] Plugin '{}' {}.[/green]".format(
                escape_markup(info.name),
                "enabled" if info.enabled else "disabled"))
            return 0
        if args.plugin_run:
            core_slugs = {p.slug for p in get_plugins()}
            tools, errors = ext.load_enabled_plugin_tools(
                plugins_dir, state_path, core_slugs=core_slugs)
            for error in errors:
                console.print("[yellow][!] {}[/yellow]"
                              .format(escape_markup(error)))
            tool = tools.get(args.plugin_run.strip().lower())
            if tool is None:
                console.print(
                    "[red][!] Plugin tool '{}' is not available. "
                    "Enable its plugin first (--plugin-list shows "
                    "local plugins).[/red]"
                    .format(escape_markup(args.plugin_run)))
                return 1
            if tool["requires_authorization"] and not args.authorize:
                console.print(
                    "[red][!] Plugin tool '{}' contacts an external "
                    "target. Re-run with --authorize.[/red]"
                    .format(escape_markup(tool["slug"])))
                return 1
            try:
                profile = resolve_profile(args.profile, args.profile_file)
                scope = resolve_scope(
                    scope_file=args.scope_file, hosts=args.scope_host,
                    paths=args.scope_path,
                    excluded=args.scope_exclude_path,
                    max_requests=args.scope_max_requests,
                    rate_limit_per_sec=args.scope_rate)
            except EngineError as exc:
                console.print("[red][!] {}[/red]".format(escape_markup(exc)))
                return 2
            options = {
                "text": args.text, "hash": args.hash_value,
                "keyword": args.keyword, "mode": args.mode,
                "authorize": bool(args.authorize),
                "profile": profile.to_dict() if profile else None,
                "scope": scope.to_dict() if scope else None,
            }
            ctx = ToolContext(console=console, config=cfg,
                              interactive=False, target=args.target,
                              options=options)
            with active_scope(effective_scope(profile, scope)):
                outcome = tool["run"](ctx)
            if isinstance(outcome, ToolResult):
                result = outcome
            elif isinstance(outcome, dict):
                result = ToolResult(
                    tool["slug"], tool["name"], args.target or "",
                    outcome.get("rows") or [],
                    outcome.get("summary") or "",
                    outcome.get("extra") or {},
                    findings=outcome.get("findings") or [])
            else:
                console.print("[red][!] Plugin tool returned no "
                              "usable result.[/red]")
                return 1
            display_result(result)
            log_run(result.tool, result.target)
            return 0
    except EngineError as exc:
        console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return 2
    except Exception as exc:  # a plugin must never crash ISF
        console.print("[red][!] Plugin error: {}[/red]"
                      .format(escape_markup(exc)))
        logger.exception("Plugin command failed")
        return 1
    return 0


def run_api_command(args: argparse.Namespace) -> int:
    """--api: serve the local automation API."""
    from isf.core.api_mode import ApiConfig, serve_api

    # The parser validates --api-port; re-check here so a namespace
    # built by other callers also fails cleanly instead of raising
    # OverflowError from the socket bind.
    try:
        port = _api_port(str(args.api_port))
    except argparse.ArgumentTypeError as exc:
        console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return 2
    config = ApiConfig(host=args.api_host, port=port,
                       allow_remote=bool(args.api_allow_remote))
    try:
        return serve_api(config)
    except EngineError as exc:
        console.print("[red][!] {}[/red]".format(escape_markup(exc)))
        return 2
    except (OSError, OverflowError, ValueError) as exc:
        console.print("[red][!] Could not start the API: {}[/red]"
                      .format(escape_markup(exc)))
        return 1



def list_tools() -> None:
    """Print the full tool list (slug, name, category, description)."""
    table = Table(title="[bold red]ISF v{} - All Tools[/bold red]".format(__version__),
                  show_header=True, header_style="bold white on red",
                  border_style="red", expand=False, padding=(0, 1))
    table.add_column("Slug", style="bold yellow", no_wrap=True)
    table.add_column("Tool", style="bold white", no_wrap=False)
    table.add_column("Category", style="cyan", no_wrap=False)
    table.add_column("Description", style="white", no_wrap=False)
    for plugin in get_plugins():
        table.add_row(plugin.slug, plugin.name, plugin.category, plugin.description)
    console.print(table)
    console.print("[dim]Run one with: isf --tool <slug> -t <target>[/dim]")


# ---------------------------------------------------------------------------
# Interactive menu
# ---------------------------------------------------------------------------

def interactive_menu(cfg: dict) -> int:
    """The interactive menu loop. Returns the process exit code."""
    theme = config_mod.get_theme(cfg)
    if cfg.get("update_check", True):
        check_for_updates()
    show_banner(theme)
    plugins = get_plugins()
    number_map = show_menu(plugins, theme)
    exit_number = str(len(plugins) + 1).zfill(2)
    current_view = plugins
    while True:
        try:
            choice = input(PROMPT).strip()
        except EOFError:
            console.print("\n[yellow]Goodbye.[/yellow]")
            return 0
        except KeyboardInterrupt:
            console.print("\n\n[yellow][!] Interrupted by user. Exiting cleanly...[/yellow]")
            return 0
        if not choice:
            continue
        lowered = choice.lower()
        if lowered in ("q", "quit", "exit", exit_number):
            console.print("\n[bold red]Thank you for using IBRAHIM SECURITY FRAMEWORK.[/bold red]")
            console.print("[bold white]Stay safe. Stay ethical. — DARK IBRAHIM[/bold white]\n")
            return 0
        if lowered == "help":
            show_help(theme)
            continue
        if lowered == "plugins":
            from isf.core import external_plugins as ext
            _plugin_table(ext.discover_plugins())
            console.print("[dim]Enable/run from the CLI: isf "
                          "--plugin-enable NAME, then isf "
                          "--plugin-run SLUG. Menu numbering is "
                          "unchanged.[/dim]")
            continue
        if lowered.startswith("theme "):
            name = lowered.split(None, 1)[1].strip()
            if name in config_mod.VALID_THEMES:
                cfg["theme"] = name
                config_mod.save_config(cfg)
                theme = config_mod.get_theme(cfg)
                console.print("[green][+] Theme set to '{}'.[/green]".format(escape_markup(name)))
                show_banner(theme)
                number_map = show_menu(current_view, theme)
            else:
                console.print("[red][!] Unknown theme. Use: dark, hacker or minimal.[/red]")
            continue
        if lowered in ("search", "/"):
            console.print(
                "[yellow][!] Usage: /text or 'search text' — "
                "type a word to filter the menu.[/yellow]"
            )
            continue
        if lowered.startswith("/") or lowered.startswith("search "):
            query = lowered[1:] if lowered.startswith("/") else lowered[7:]
            query = query.strip()
            if not query:
                console.print(
                    "[yellow][!] Usage: /text or 'search text' — "
                    "type a word to filter the menu.[/yellow]"
                )
                continue
            filtered = [p for p in plugins
                        if query in p.name.lower() or query in p.category.lower()
                        or query in p.slug.lower() or query in p.description.lower()]
            if not filtered:
                console.print("[yellow][!] No tool matches '{}'.[/yellow]".format(escape_markup(query)))
                continue
            current_view = filtered
            show_menu(filtered, theme)
            continue
        if lowered == "clear":
            current_view = plugins
            show_banner(theme)
            number_map = show_menu(plugins, theme)
            continue
        normalized = choice.lstrip("0") or "0"
        plugin = number_map.get(choice) or number_map.get(normalized.zfill(2))
        if plugin is None:
            console.print("[red][!] Invalid choice. Enter a number from 01 to {} (or type 'help').[/red]\n".format(exit_number))
            continue
        console.print("")
        ctx = ToolContext(console=console, config=cfg, interactive=True)
        try:
            result = plugin.run(ctx)
        except KeyboardInterrupt:
            console.print("\n[yellow][!] Module interrupted.[/yellow]")
            result = None
        except Exception as exc:  # a tool must never crash the menu
            console.print("[red][!] Module error: {}[/red]".format(escape_markup(exc)))
            logger.exception("Menu tool %s failed", plugin.slug)
            result = None
        if result is not None:
            display_result(result)
            log_run(result.tool, result.target)
            ask_save_report(result, cfg)
        try:
            input("\nPress Enter to return to the menu...")
        except (EOFError, KeyboardInterrupt):
            pass
        show_banner(theme)
        current_view = plugins
        number_map = show_menu(plugins, theme)
    return 0


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main(argv: Optional[list[str]] = None) -> int:
    """ISF entry point (also the ``isf`` console script)."""
    _ensure_safe_stdio()
    parser = build_parser()
    args = parser.parse_args(argv)
    # An empty (or whitespace-only) value for a name-taking flag is a
    # usage error, not a request for the interactive menu: e.g.
    # ``isf --tool ""`` must exit 2 instead of dropping into the menu
    # (or the consent screen) as if no flag had been given.
    for flag, value in (("--tool", args.tool),
                        ("--plugin-run", args.plugin_run),
                        ("--plugin-info", args.plugin_info),
                        ("--plugin-enable", args.plugin_enable),
                        ("--plugin-disable", args.plugin_disable)):
        if value is not None and not str(value).strip():
            console.print(
                "[red][!] {} needs a non-empty value.[/red]".format(flag))
            return 2
    cfg = config_mod.load_config()
    for warning in validate_plugin_cli_flags(parser):
        logger.warning("%s", warning)

    if args.self_check:
        from isf.core.selfcheck import print_self_check

        return print_self_check()

    if args.list:
        list_tools()
        return 0

    if args.list_profiles:
        list_profiles()
        return 0

    if args.api:
        return run_api_command(args)

    if (args.plugin_list or args.plugin_info or args.plugin_enable
            or args.plugin_disable or args.plugin_run):
        return run_plugin_command(args, cfg)

    if args.tool:
        plugin = get_plugin(args.tool)
        if plugin is None:
            console.print("[red][!] Unknown tool '{}'. Use --list to see all tools.[/red]".format(escape_markup(args.tool)))
            return 2
        if not ensure_consent(cfg):
            return 1
        return run_tool_cli(plugin, args, cfg)

    if not ensure_consent(cfg):
        return 1
    if args.no_update_check:
        cfg["update_check"] = False
    try:
        return interactive_menu(cfg)
    except KeyboardInterrupt:
        console.print("\n\n[yellow][!] Interrupted by user. Exiting cleanly...[/yellow]")
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
