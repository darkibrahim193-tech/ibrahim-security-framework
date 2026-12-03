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
)

# Stable menu order inside each category (v4 order first, new tools after).
MENU_ORDER = (
    "ip-ping", "port-scan", "dns-lookup", "header-analyzer",
    "ip-tracker", "my-ip", "phone-info", "username-search", "whois",
    "url-scan", "admin-finder", "subdomain-finder", "ssl-info",
    "tech-detect", "cors-check", "open-redirect",
    "md5", "sha256", "password-gen", "base64", "mac-lookup",
    "hash-id", "jwt-decode",
    "sysinfo", "vpn-check",
    "rat-detect", "apk-analyze", "net-monitor",
    "c2-ioc", "device-audit", "forensic-log",
    "quarantine",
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
        """Configured network timeout in seconds."""
        try:
            return int(self.config.get("timeout", 10))
        except (TypeError, ValueError):
            return 10

    @property
    def threads(self) -> int:
        """Configured thread count for parallel scans."""
        try:
            return int(self.config.get("threads", 20))
        except (TypeError, ValueError):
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
            "[red][!] A value is required{}.[/red]".format(hint)
        )
        return None


@dataclass
class Plugin:
    """One registered ISF tool."""

    slug: str
    name: str
    category: str
    description: str
    run: Callable[[ToolContext], Optional[ToolResult]]
    cli_flags: list[str] = field(default_factory=list)


REGISTRY: dict[str, Plugin] = {}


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
            logger.warning(
                "Plugin module %s failed to load and was skipped: %s: %s",
                module_name, type(exc).__name__, exc,
            )
            continue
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
    """Return all registered plugins, in menu order (category, then MENU_ORDER)."""
    discover()
    category_order = {name: index for index, name in enumerate(CATEGORY_ORDER)}
    menu_order = {slug: index for index, slug in enumerate(MENU_ORDER)}
    return sorted(
        REGISTRY.values(),
        key=lambda p: (category_order.get(p.category, 99), menu_order.get(p.slug, 99)),
    )


def get_plugin(slug: str) -> Optional[Plugin]:
    """Return the plugin with this slug, or None."""
    discover()
    return REGISTRY.get(slug)
