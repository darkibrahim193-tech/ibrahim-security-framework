"""ISF v7.9.0 PREMIUM EDITION — interactive menu and CLI entry point.

* No arguments: the interactive menu (banner, search, help, themes).
* ``isf --list``: list every tool.
* ``isf --version``: show the version.
* ``isf --tool <slug> -t <target> [--json|--html|--txt]``: run one tool.

The menu is generated from the plugin registry; the prompt keeps the
classic v4 style: ``┌─[DARK IBRAHIM@ISF]─[~] └──╼ $``.
"""

from __future__ import annotations

import argparse
import sys
from typing import Optional

import requests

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
from isf.plugins import Plugin, ToolContext, get_plugin, get_plugins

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
    laid out in 3 columns side by side on a wide terminal.

    Each category (Network Scanner, OSINT, Web Utilities, Security
    Utilities, System Info, Android Security) is its own box with a
    medium-thick (HEAVY) border all around it, with the category
    name in the top border. On a narrow phone terminal the boxes
    stack instead of squeezing into 3 unreadable columns, so long
    tool names are never cut. Numbers are the 01..NN positions of
    the full plugin list, sequential by category, so a filtered view
    still accepts the same numbers. Exit (42) sits at the bottom of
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
    # for a 3-column box, so it is shortened on screen only.
    short_titles = {
        "Android Security & Malware Intelligence": "Android Security",
    }
    # 3 boxes of 38 cols fit a 120-col terminal (3*38 + gaps); on a
    # narrower terminal the boxes keep their natural width and stack.
    panel_width = 38 if console.width >= 114 else None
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
    if panels:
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
            "  [yellow]q[/yellow] / [yellow]exit[/yellow]    Quit ISF\n\n"
            "[bold]After a scan[/bold]\n"
            "  Save report? (j/h/t/n)  — j = JSON, h = HTML, t = TXT, n = no\n"
            "  Reports are saved in ~/.isf/reports/\n\n"
            "[bold]CLI examples[/bold]\n"
            "  isf --list\n"
            "  isf --tool port-scan -t example.com --ports 1-1000 --json --authorize\n"
            "  isf --tool dns-lookup -t example.com --authorize\n"
            "  isf --tool hash-id --hash 5d41402abc4b2a76b9719d911017c592\n"
            "  isf --tool jwt-decode --token <token>\n"
            "  isf --tool apk-analyze --file sample.apk\n"
            "  isf --tool rat-detect --file sample.apk\n"
            "  isf --tool vuln-scan -t example.com --authorize\n"
            "  isf --tool sqli-xss -t 'https://example.com/search?q=1' --authorize\n"
            "  isf --tool dorking -t example.com --keyword admin\n"
            "  isf --tool exif-analyze --file photo.jpg\n"
            "  isf --tool pass-audit --text 'MyPass123!'\n"
            "  isf --tool c2-ioc -t evil.example.com\n"
            "  isf --tool quarantine --file sample.apk --mode quarantine\n\n"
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
    terminal. Mixed-shape rows are shown with the union of all keys
    so no column is silently dropped.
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
            table.add_row(Text(str(row["label"])), Text(str(row["value"])))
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
            table.add_column(key.title(), no_wrap=False)
        for row in result.rows:
            table.add_row(*[Text(str(row.get(key, ""))) for key in keys])
        console.print(table)
    if result.summary:
        console.print(
            Panel(Text(result.summary),
                  border_style="green", title="[bold green]Result[/bold green]")
        )


def ask_save_report(result: ToolResult, cfg: dict) -> None:
    """Ask 'Save report? (j/h/t/n)' and save the chosen format."""
    try:
        answer = input("\nSave report? (j=JSON / h=HTML / t=TXT / n=no): ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return
    fmt_map = {"j": "json", "h": "html", "t": "txt"}
    fmt = fmt_map.get(answer)
    if not fmt:
        return
    try:
        path = save_report(result, fmt, report_dir=cfg.get("report_dir"))
        console.print("[green][+] Report saved: {}[/green]".format(path))
    except (OSError, ValueError) as exc:
        console.print("[red][!] Could not save report: {}[/red]".format(exc))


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
        response = requests.get(RELEASES_URL, timeout=3)
        if response.status_code != 200:
            return
        tag = str(response.json().get("tag_name", "")).lstrip("v")
        if tag and _is_newer_version(tag, __version__):
            console.print(
                "[yellow][*] A newer ISF version is available: v{} "
                "(you have v{}). See https://github.com/darkibrahim193-tech[/yellow]".format(tag, __version__)
            )
    except Exception:
        return


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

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
                        help="Port-scan HTTPS: extra CA bundle for a local/self-signed test server "
                             "(TLS verification stays ON; this only adds a trusted CA)")
    parser.add_argument("--connect-timeout", metavar="SECONDS", type=float,
                        help="Port-scan: connect timeout in seconds (default 2.0)")
    parser.add_argument("--read-timeout", metavar="SECONDS", type=float,
                        help="Port-scan: banner read timeout in seconds (default 2.0)")
    parser.add_argument("--wordlist", metavar="FILE",
                        help="Subdomain finder: custom wordlist file")
    parser.add_argument("--http-check", action="store_true",
                        help="Subdomain finder: probe HTTP/HTTPS reachability (active check)")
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
    parser.add_argument("--json", action="store_true",
                        help="Save the result as a JSON report")
    parser.add_argument("--html", action="store_true",
                        help="Save the result as an HTML report")
    parser.add_argument("--txt", action="store_true",
                        help="Save the result as a TXT report")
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
            "it.[/red]".format(plugin.slug)
        )
        return 1
    options = {
        "ports": args.ports,
        "top100": args.top100,
        "top1000": args.top1000,
        "banner": args.banner,
        "wordlist": args.wordlist,
        "http_check": args.http_check,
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
    }
    ctx = ToolContext(console=console, config=cfg, interactive=False,
                      target=args.target, options=options)
    try:
        result = plugin.run(ctx)
    except KeyboardInterrupt:
        console.print("\n[yellow][!] Interrupted.[/yellow]")
        return 130
    except Exception as exc:  # the CLI must never crash with a traceback
        console.print("[red][!] Tool error: {}[/red]".format(exc))
        logger.exception("CLI tool %s failed", plugin.slug)
        return 1
    if result is None:
        return 1
    display_result(result)
    log_run(result.tool, result.target)
    saved = False
    for flag, fmt in (("json", "json"), ("html", "html"), ("txt", "txt")):
        if getattr(args, flag):
            try:
                path = save_report(result, fmt, report_dir=cfg.get("report_dir"))
                console.print("[green][+] Report saved: {}[/green]".format(path))
                saved = True
            except (OSError, ValueError) as exc:
                console.print("[red][!] Could not save report: {}[/red]".format(exc))
    return 0


def list_tools() -> None:
    """Print the full tool list (slug, name, category, description)."""
    table = Table(title="[bold red]ISF v{} - All Tools[/bold red]".format(__version__),
                  show_header=True, header_style="bold white on red",
                  border_style="red", expand=False, padding=(0, 1))
    table.add_column("Slug", style="bold yellow", no_wrap=False)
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
        if lowered.startswith("theme "):
            name = lowered.split(None, 1)[1].strip()
            if name in config_mod.VALID_THEMES:
                cfg["theme"] = name
                config_mod.save_config(cfg)
                theme = config_mod.get_theme(cfg)
                console.print("[green][+] Theme set to '{}'.[/green]".format(name))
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
                console.print("[yellow][!] No tool matches '{}'.[/yellow]".format(query))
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
            console.print("[red][!] Module error: {}[/red]".format(exc))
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
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = config_mod.load_config()
    for warning in validate_plugin_cli_flags(parser):
        logger.warning("%s", warning)

    if args.list:
        list_tools()
        return 0

    if args.tool:
        plugin = get_plugin(args.tool)
        if plugin is None:
            console.print("[red][!] Unknown tool '{}'. Use --list to see all tools.[/red]".format(args.tool))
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
