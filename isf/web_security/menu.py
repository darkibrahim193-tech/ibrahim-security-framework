"""Interactive menu and banner for ISF Advanced Web Security."""

import os
import sys

from . import VERSION
from .core.config import ScanConfig
from .core.report import render_console, write_html, write_json
from .core.http_client import _is_private_host
from .runner import ALL_MODULE_NAMES, MODULE_TITLES, run_scan


def banner(color=False):
    # type: (bool) -> str
    text = "\n".join([
         "=" * 72,
        "  ____    _    ____  _  __  ___ ____  ____      _    _   _ ___ __  __",
        " |  _ \\  / \\  |  _ \\| |/ / |_ _| __ )|  _ \\    / \\  | | | |_ _|  \\/  |",
        " | | | |/ _ \\ | |_) | ' /   | ||  _ \\| |_) |  / _ \\ | |_| || || |\\/| |",
        " | |_| / ___ \\|  _ <| . \\   | || |_) |  _ <  / ___ \\|  _  || || |  | |",
        " |____/_/   \\_\\_| \\_\\_|\\_\\ |___|____/|_| \\_\\/_/   \\_\\_| |_|___|_|  |_|",
        "",
        "              DARK IBRAHIM",
        "        ISF ADVANCED WEB SECURITY v{0}".format(VERSION),
        "        GitHub: darkibrahim193-tech   Telegram: @Hunter_1B4H14",
         "=" * 72,
    ])
    if color:
        return "\033[1;32m{0}\033[0m".format(text)
    return text


def _ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return None


def _parse_selection(answer):
    """Return a module list, [] for 'all', or None for invalid input."""
    text = (answer or "").strip().lower()
    if not text or text == "all":
        return []
    selected = []
    for token in text.replace(",", " ").split():
        if token.isdigit():
            index = int(token)
            if not 1 <= index <= len(ALL_MODULE_NAMES):
                return None
            name = ALL_MODULE_NAMES[index - 1]
        elif token in ALL_MODULE_NAMES:
            name = token
        else:
            return None
        if name not in selected:
            selected.append(name)
    return selected or None


def web_security_menu():
    # type: () -> None
    color = sys.stdout.isatty()
    print(banner(color=color))
    print("Authorized security testing only. Scan systems you own or have")
    print("explicit written permission to test.")
    print("")

    target = _ask("Target URL (e.g. https://example.com): ")
    if target is None:
        print("\nCancelled.")
        return 0
    if not target:
        print("No target entered. Returning.")
        return 0
    if "://" not in target:
        target = "https://" + target

    print("")
    print("Modules:")
    for index, name in enumerate(ALL_MODULE_NAMES, 1):
        print("  {0:>2}. {1:<10} {2}".format(index, name, MODULE_TITLES.get(name, name)))
    selected = None
    while selected is None:
        answer = _ask("Select modules (all, or numbers like 1,2,5) [all]: ")
        if answer is None:
            print("\nCancelled.")
            return 0
        selected = _parse_selection(answer)
        if selected is None:
            print("Invalid selection. Enter 'all' or module numbers separated by commas.")

    print("")
    print("Do you have permission to test {0}?".format(target))
    answer = _ask("Confirm permission [y/N]: ")
    if answer is None or answer.lower() not in ("y", "yes"):
        print("Permission not confirmed. Scan cancelled - no requests were sent.")
        return 0

    allow_private = False
    from urllib.parse import urlparse as _urlparse
    if _is_private_host(_urlparse(target).hostname or ""):
        answer = _ask("Target is a private/local address. Allow "
                      "private target for this scan? [y/N]: ")
        if answer is None or answer.lower() not in ("y", "yes"):
            print("Private target not allowed. Scan cancelled - "
                  "no requests were sent.")
            return 0
        allow_private = True
    config = ScanConfig(
        target=target,
        modules=selected or None,
        permission=True,
        allow_private=allow_private,
        cookie=os.environ.get("ISF_COOKIE", ""),
        second_cookie=os.environ.get("ISF_SECOND_COOKIE", ""),
    )
    print("")
    print("[*] Scanning {0} ...".format(target))
    try:
        findings = run_scan(config)
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except (PermissionError, ValueError) as exc:
        print("Scan refused: {0}".format(exc))
        return 0
    print("")
    print(render_console(findings, color=color, secrets=config.secrets()))
    json_path = os.path.join(config.output_dir, "report.json")
    html_path = os.path.join(config.output_dir, "report.html")
    try:
        write_json(findings, json_path, secrets=config.secrets())
        write_html(findings, html_path, secrets=config.secrets())
    except KeyboardInterrupt:
        print("\nInterrupted.")
        return 130
    except OSError as exc:
        print("error: could not write report: {0}".format(exc))
        return 1
    print("")
    print("Reports saved:")
    print("  JSON: {0}".format(json_path))
    print("  HTML: {0}".format(html_path))
    return 0
