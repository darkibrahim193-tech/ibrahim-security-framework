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
import tempfile
from pathlib import Path
from typing import Any

try:  # PyYAML is optional at runtime; a fallback parser is provided.
    import yaml
except ImportError:  # pragma: no cover - exercised by the fallback path
    yaml = None

VALID_THEMES = ("dark", "hacker", "minimal")


def _safe_home() -> Path:
    """Return the user's home directory, with a usable fallback.

    ``Path.home()`` raises ``RuntimeError`` when no home directory can
    be determined (for example ``HOME`` is unset and the account has
    no passwd entry, as in some containers / NetHunter setups). That
    must never kill ISF at import or startup, so fall back to the
    current working directory, then to the system temp directory;
    ISF state then lives under ``<fallback>/.isf``.
    """
    try:
        return Path.home()
    except (RuntimeError, OSError):
        pass
    try:
        return Path.cwd()
    except (RuntimeError, OSError):
        return Path(tempfile.gettempdir())


DEFAULTS: dict[str, Any] = {
    "theme": "dark",
    "timeout": 10,
    "threads": 20,
    "report_dir": str(_safe_home() / ".isf" / "reports"),
    "consent_accepted": False,
    "update_check": True,
}

# Theme name -> Rich colour map used by the banner and menu.
# Only ``accent`` is read by the UI; keep the map minimal.
THEMES: dict[str, dict[str, str]] = {
    "dark": {"accent": "red"},
    "hacker": {"accent": "green"},
    "minimal": {"accent": "white"},
}


def get_config_dir() -> Path:
    """Return the ISF home directory (``~/.isf``), creating it if possible."""
    path = _safe_home() / ".isf"
    try:
        from isf.core.secure_io import ensure_private_dir

        ensure_private_dir(path)
    except OSError:
        pass
    return path


def get_config_path() -> Path:
    """Return the full path of the config file."""
    return get_config_dir() / "config.yaml"


def get_default_report_dir() -> Path:
    """Return the default folder where reports are saved."""
    return _safe_home() / ".isf" / "reports"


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
        elif value.lower() in ("true", "yes", "on"):
            data[key] = True
        elif value.lower() in ("false", "no", "off"):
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


_TRUE_WORDS = frozenset({"true", "yes", "y", "on", "1"})
_FALSE_WORDS = frozenset({"false", "no", "n", "off", "0", ""})


def _parse_bool(value: Any, default: bool) -> bool:
    """Parse a config boolean, including quoted string forms.

    A hand-edited ``consent_accepted: "false"`` (or ``"no"`` / ``"0"``)
    arrives as a string, and ``bool("false")`` is True — that would
    silently record consent the user never gave, or keep the update
    check on after it was turned off. Recognised words map to their
    real value; anything unrecognised falls back to ``default``.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    return default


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
    except (TypeError, ValueError, OverflowError):
        merged["timeout"] = DEFAULTS["timeout"]
    try:
        merged["threads"] = max(1, min(100, int(merged.get("threads", 20))))
    except (TypeError, ValueError, OverflowError):
        merged["threads"] = DEFAULTS["threads"]
    merged["consent_accepted"] = _parse_bool(
        merged.get("consent_accepted", False), False)
    merged["update_check"] = _parse_bool(
        merged.get("update_check", True), True)
    merged["report_dir"] = str(
        merged.get("report_dir") or DEFAULTS["report_dir"]
    )
    return merged


def load_config(path: Path | str | None = None) -> dict[str, Any]:
    """Load the config file, falling back to defaults on any problem.

    Never raises: a missing file, a corrupt file, an unreadable file or
    a missing PyYAML all result in the default configuration.
    """
    try:
        config_path = Path(path) if path is not None else get_config_path()
    except (RuntimeError, OSError, ValueError):
        return dict(DEFAULTS)
    try:
        if config_path.stat().st_size > 256 * 1024:
            return dict(DEFAULTS)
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
    """Save the config file atomically. Returns True on success.

    Writes to a temporary file in the same directory and renames it
    into place, so a crash mid-write can never leave a truncated
    ``config.yaml`` behind. Never raises, so a read-only home
    directory cannot crash ISF.
    """
    try:
        config_path = Path(path) if path is not None else get_config_path()
    except (RuntimeError, OSError, ValueError):
        return False
    tmp_path: Path | None = None
    try:
        from isf.core.secure_io import ensure_private_dir

        ensure_private_dir(config_path.parent)
        clean = _coerce(config)
        if yaml is not None:
            text = yaml.safe_dump(clean, sort_keys=False, allow_unicode=True)
        else:
            text = _dump_simple_yaml(clean)
        fd, tmp_name = tempfile.mkstemp(
            prefix=config_path.name + ".", dir=str(config_path.parent)
        )
        tmp_path = Path(tmp_name)
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(text)
                handle.flush()
                os.fsync(handle.fileno())
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        # os.replace swaps the directory entry itself, so a
        # planted symlink at config_path is replaced, never
        # followed to its target.
        os.replace(tmp_path, config_path)
        try:
            os.chmod(config_path, 0o600)
        except OSError:
            pass
        return True
    except (OSError, UnicodeError):
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        return False


def get_theme(config: dict[str, Any]) -> dict[str, str]:
    """Return the colour map for the configured theme name."""
    name = str(config.get("theme", "dark"))
    return THEMES.get(name, THEMES["dark"])
