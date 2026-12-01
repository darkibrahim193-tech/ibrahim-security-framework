"""ISF configuration handling.

The config file lives at ``~/.isf/config.yaml`` and holds the theme,
timeouts, thread count, report folder, consent flag and update-check
setting. A missing or corrupt file never crashes ISF — defaults are
used instead.

PyYAML is preferred, but if it is not installed a tiny built-in parser
for the flat ``key: value`` format is used, so ISF still works.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

try:  # PyYAML is optional at runtime; a fallback parser is provided.
    import yaml
except ImportError:  # pragma: no cover - exercised by the fallback path
    yaml = None

VALID_THEMES = ("dark", "hacker", "minimal")

DEFAULTS: dict[str, Any] = {
    "theme": "dark",
    "timeout": 10,
    "threads": 20,
    "report_dir": str(Path.home() / ".isf" / "reports"),
    "consent_accepted": False,
    "update_check": True,
}

# Theme name -> Rich colour map used by the banner and menu.
THEMES: dict[str, dict[str, str]] = {
    "dark": {"accent": "red", "banner": "red", "text": "white", "dim": "grey50"},
    "hacker": {"accent": "green", "banner": "green", "text": "bright_green", "dim": "grey50"},
    "minimal": {"accent": "white", "banner": "white", "text": "white", "dim": "grey70"},
}


def get_config_dir() -> Path:
    """Return the ISF home directory (``~/.isf``), creating it if possible."""
    path = Path.home() / ".isf"
    try:
        path.mkdir(parents=True, exist_ok=True)
    except OSError:
        pass
    return path


def get_config_path() -> Path:
    """Return the full path of the config file."""
    return get_config_dir() / "config.yaml"


def get_default_report_dir() -> Path:
    """Return the default folder where reports are saved."""
    return Path.home() / ".isf" / "reports"


def _parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse flat ``key: value`` lines (fallback when PyYAML is missing).

    Supports plain strings, quoted strings, integers and true/false.
    Comment lines (starting with ``#``) and blank lines are ignored.
    """
    data: dict[str, Any] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip()
        value = value.strip()
        if not key:
            continue
        if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
            data[key] = value[1:-1]
        elif value.lower() == "true":
            data[key] = True
        elif value.lower() == "false":
            data[key] = False
        else:
            try:
                data[key] = int(value)
            except ValueError:
                data[key] = value
    return data


def _dump_simple_yaml(data: dict[str, Any]) -> str:
    """Serialise a flat dict as ``key: value`` lines (PyYAML fallback)."""
    lines = ["# IBRAHIM SECURITY FRAMEWORK (ISF) - user configuration"]
    for key, value in data.items():
        if isinstance(value, bool):
            rendered = "true" if value else "false"
        elif isinstance(value, int):
            rendered = str(value)
        else:
            rendered = '"{}"'.format(str(value).replace('"', '\\"'))
        lines.append("{}: {}".format(key, rendered))
    return "\n".join(lines) + "\n"


def _coerce(config: dict[str, Any]) -> dict[str, Any]:
    """Merge a loaded dict over the defaults and validate the values."""
    merged: dict[str, Any] = dict(DEFAULTS)
    for key, value in config.items():
        if key in DEFAULTS:
            merged[key] = value
    if merged.get("theme") not in VALID_THEMES:
        merged["theme"] = DEFAULTS["theme"]
    try:
        merged["timeout"] = max(3, min(120, int(merged.get("timeout", 10))))
    except (TypeError, ValueError):
        merged["timeout"] = DEFAULTS["timeout"]
    try:
        merged["threads"] = max(1, min(100, int(merged.get("threads", 20))))
    except (TypeError, ValueError):
        merged["threads"] = DEFAULTS["threads"]
    merged["consent_accepted"] = bool(merged.get("consent_accepted", False))
    merged["update_check"] = bool(merged.get("update_check", True))
    merged["report_dir"] = str(
        merged.get("report_dir") or DEFAULTS["report_dir"]
    )
    return merged


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    """Load the config file, falling back to defaults on any problem.

    Never raises: a missing file, a corrupt file, an unreadable file or
    a missing PyYAML all result in the default configuration.
    """
    config_path = Path(path) if path is not None else get_config_path()
    try:
        text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError):
        return dict(DEFAULTS)
    try:
        if yaml is not None:
            loaded = yaml.safe_load(text)
            if not isinstance(loaded, dict):
                return dict(DEFAULTS)
            return _coerce(loaded)
        return _coerce(_parse_simple_yaml(text))
    except Exception:
        return dict(DEFAULTS)


def save_config(config: dict[str, Any], path: Path | str | None = None) -> bool:
    """Save the config file. Returns True on success, False otherwise.

    Never raises, so a read-only home directory cannot crash ISF.
    """
    config_path = Path(path) if path is not None else get_config_path()
    try:
        config_path.parent.mkdir(parents=True, exist_ok=True)
        clean = _coerce(config)
        if yaml is not None:
            text = yaml.safe_dump(clean, sort_keys=False, allow_unicode=True)
        else:
            text = _dump_simple_yaml(clean)
        config_path.write_text(text, encoding="utf-8")
        return True
    except (OSError, UnicodeError):
        return False


def get_theme(config: dict[str, Any]) -> dict[str, str]:
    """Return the colour map for the configured theme name."""
    name = str(config.get("theme", "dark"))
    return THEMES.get(name, THEMES["dark"])


def get_env_flag(name: str, default: bool = False) -> bool:
    """Read an optional boolean flag from an environment variable."""
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in ("1", "true", "yes", "on")
