"""ISF plugin registry and auto-discovery.

Every module inside ``isf/plugins/`` (except this file) declares a
module-level ``PLUGINS`` list of :class:`Plugin` objects. The menu and
the CLI are generated from the registry — there is no hardcoded menu
list anywhere else in ISF.

Each plugin carries: a slug (used by ``isf --tool <slug>``), a display
name, a category, a short description, the run function and the CLI
flags it understands.
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from rich.console import Console

from isf.core.report import ToolResult
from isf.core.utils import escape_markup

# Plain named logger (no handler attached here): isf.main attaches the
# file handler via setup_logger(); until then warnings go to stderr.
logger = logging.getLogger("isf")

# Display order of categories in the menu.
CATEGORY_ORDER = (
    "Network Scanner",
    "OSINT",
    "Web Utilities",
    "Security Utilities",
    "System Info",
    "Android Security & Malware Intelligence",
    "Advanced Web Security",
    "Advanced Information Gathering",
)

# Menu order, sequential 01-60 by category: each tool sits in its own
# category box in number order, so the menu reads 01-60 top to bottom
# (Exit is 61). Tools 01-51 keep their numbers; the Advanced
# Information Gathering category adds tools 52-60. Slugs are stable.
MENU_ORDER = (
    # Network Scanner 01-07
    "ip-ping", "port-scan", "dns-lookup", "header-analyzer",
    "dns-timing", "ip-version", "net-quality",
    # OSINT 08-15
    "ip-tracker", "my-ip", "phone-info", "username-search", "whois",
    "dorking", "exif-analyze", "username-osint",
    # Web Utilities 16-24
    "url-scan", "admin-finder", "subdomain-finder", "ssl-info",
    "tech-detect", "cors-check", "open-redirect",
    "vuln-scan", "sqli-xss",
    # Security Utilities 25-32
    "md5", "sha256", "password-gen", "base64", "mac-lookup",
    "hash-id", "jwt-decode", "pass-audit",
    # System Info 33-34
    "sysinfo", "vpn-check",
    # Android Security & Malware Intelligence 35-41
    "rat-detect", "apk-analyze", "net-monitor",
    "c2-ioc", "device-audit", "forensic-log",
    "quarantine",
    # Advanced Web Security 42-51
    "adv-sqli", "adv-xss", "adv-csrf", "adv-idor", "adv-ssrf",
    "adv-ssti", "adv-traversal", "adv-smuggling", "adv-misconfig",
    "adv-api",
    # Advanced Information Gathering 52-60
    "spiderfoot", "subdomain-discovery", "dns-enum", "whois-intel",
    "ip-intel", "email-intel", "ssl-discovery", "osint-report",
    "osint-export",
)


@dataclass
class ToolContext:
    """Everything a plugin needs to run, in menu mode or CLI mode.

    * ``console`` — the Rich console for output.
    * ``config`` — the loaded ``~/.isf/config.yaml`` dict.
    * ``interactive`` — True in the menu, False in CLI mode.
    * ``target`` — the ``-t/--target`` value (CLI) or None.
    * ``options`` — extra CLI values, keyed by argument name.
    """

    console: Console
    config: dict[str, Any]
    interactive: bool = True
    target: Optional[str] = None
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def timeout(self) -> int:
        """Configured network timeout in seconds (clamped 1-120)."""
        try:
            return max(1, min(120, int(self.config.get("timeout", 10))))
        except (TypeError, ValueError, OverflowError):
            return 10

    @property
    def threads(self) -> int:
        """Configured thread count for parallel scans (clamped 1-100).

        A hand-edited ``threads: 0`` (or negative / non-finite)
        config must never reach ThreadPoolExecutor, which raises
        on max_workers < 1.
        """
        try:
            return max(1, min(100, int(self.config.get("threads", 20))))
        except (TypeError, ValueError, OverflowError):
            return 20

    def ask(self, prompt: str, key: Optional[str] = None, default: str = "") -> str:
        """Get a value: from CLI options when not interactive, else prompt.

        Returns ``default`` when the user just presses Enter, and "" in
        CLI mode when the option was not supplied.
        """
        if not self.interactive:
            value = self.options.get(key) if key else None
            return str(value) if value is not None else ""
        try:
            answer = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            return ""
        return answer if answer else default

    def confirm_authorization(self, target: str) -> bool:
        """Ask for explicit authorization before touching an external target.

        Only prompts in interactive (menu) mode: the question shows the
        target and accepts ``y`` / ``yes`` (anything else aborts the
        tool). In CLI mode this returns True — the ``--authorize`` flag
        is checked by ``run_tool_cli`` before the tool starts — and a
        direct (non-interactive) call also returns True, so unit tests
        that call a run function directly are not affected.
        """
        if not self.interactive:
            return True
        label = (target or "").strip() or "this target"
        answer = self.ask(
            "[?] Do you have authorization to test {}? (y/n): ".format(label)
        )
        if answer.strip().lower() in ("y", "yes"):
            return True
        self.console.print(
            "[yellow][!] Aborted: no authorization given. Returning to the menu.[/yellow]"
        )
        return False

    def require_authorization(self, target: str) -> bool:
        """Single shared authorization gate for tools that probe a target.

        Wraps :meth:`confirm_authorization`: on confirmation it prints
        one positive confirmation line (never a warning), on denial it
        returns False (the abort message was already printed by
        ``confirm_authorization``). Callers must return None
        immediately when this is False, before any network request.
        """
        if self.options.get("_authorization_confirmed"):
            return True
        if not self.confirm_authorization(target):
            return False
        label = (target or "").strip() or "this target"
        self.console.print(
            "[green][+] Authorization confirmed for {}.[/green]".format(
                escape_markup(label))
        )
        return True

    def require(self, key: str, prompt: str, cli_hint: str = "") -> Optional[str]:
        """Get a required value, or print a friendly error and return None.

        In CLI mode a missing value is an error (with a hint such as
        ``--text hello``); in the menu the user is prompted instead.
        """
        value = self.ask(prompt, key=key)
        if value:
            return value
        hint = " (example: {})".format(cli_hint) if cli_hint else ""
        self.console.print(
            "[red][!] A value is required{}.[/red]".format(escape_markup(hint))
        )
        return None


@dataclass
class Plugin:
    """One registered ISF tool.

    ``requires_authorization`` is True for every tool that contacts an
    external target or could affect someone else's system (all Network
    Scanner, OSINT and Web Utilities tools, plus MAC lookup and the VPN
    check). It is False for purely local tools (hashing, password
    generation, Base64, hash identification, JWT decoding, System Info,
    the password audit, the EXIF analyzer, the dorking query builder and
    the Android file-analysis tools, which only read files the user
    supplies). Authorized tools ask for confirmation in the menu and
    need ``--authorize`` in CLI mode.
    """

    slug: str
    name: str
    category: str
    description: str
    run: Callable[[ToolContext], Optional[ToolResult]]
    cli_flags: list[str] = field(default_factory=list)
    requires_authorization: bool = False


REGISTRY: dict[str, Plugin] = {}

# Modules already folded into REGISTRY, keyed by (module name,
# module object). discover() runs on every get_plugins() /
# get_plugin() call; without this, each call re-walked every
# module and logged 41 "Duplicate plugin slug" warnings.
_DISCOVERED: set = set()
# Import failures already warned about, so a broken module warns
# once per process instead of on every discovery call.
_WARNED_FAILURES: set = set()


def register(plugin: Plugin) -> Plugin:
    """Add a plugin to the registry (slugs must be unique)."""
    if plugin.slug in REGISTRY:
        raise ValueError("Duplicate plugin slug: '{}'.".format(plugin.slug))
    REGISTRY[plugin.slug] = plugin
    return plugin


def discover() -> dict[str, Plugin]:
    """Import every plugin module and collect its ``PLUGINS`` list.

    Safe to call more than once; modules are imported once by Python
    and re-registration is skipped. A module that fails to import is
    logged (module name + error) and skipped — the rest of the
    framework keeps working, but the failure is never silent.
    """
    import isf.plugins as package

    for module_info in pkgutil.iter_modules(package.__path__):
        module_name = "isf.plugins.{}".format(module_info.name)
        try:
            module = importlib.import_module(module_name)
        except Exception as exc:
            failure_key = (module_name, type(exc).__name__)
            if failure_key not in _WARNED_FAILURES:
                _WARNED_FAILURES.add(failure_key)
                logger.warning(
                    "Plugin module %s failed to load and was skipped: %s: %s",
                    module_name, type(exc).__name__, exc,
                )
            continue
        module_key = (module_name, module)
        if module_key in _DISCOVERED:
            continue
        _DISCOVERED.add(module_key)
        for plugin in getattr(module, "PLUGINS", []):
            if plugin.slug in REGISTRY:
                logger.warning(
                    "Duplicate plugin slug %r in %s - keeping the first one.",
                    plugin.slug, module_name,
                )
                continue
            REGISTRY[plugin.slug] = plugin
    return REGISTRY


def get_plugins() -> list[Plugin]:
    """Return all registered plugins, in menu order (MENU_ORDER).

    MENU_ORDER is the single source of order: it lists the tools in
    display order, numbered 01-60 sequentially by category (Exit is
    61). Category order is only a tiebreaker for a slug missing
    from MENU_ORDER. The menu groups tools by category itself, so
    tools of one category need not be adjacent in this list.
    """
    discover()
    category_order = {name: index for index, name in enumerate(CATEGORY_ORDER)}
    menu_order = {slug: index for index, slug in enumerate(MENU_ORDER)}
    return sorted(
        REGISTRY.values(),
        key=lambda p: (menu_order.get(p.slug, 99),
                       category_order.get(p.category, 99)),
    )


def get_plugin(slug: str) -> Optional[Plugin]:
    """Return the plugin with this slug, or None."""
    discover()
    return REGISTRY.get(slug)
