"""Local plugin management (Phase 5).

Plugins live ONLY in a local directory the user controls (default:
the repository ``plugins/`` folder when present, else
``~/.isf/plugins``; override with ``--plugins-dir`` or the
``ISF_PLUGINS_DIR`` environment variable). ISF never downloads,
installs or auto-updates plugins.

Each plugin is a folder with a ``plugin.json`` manifest::

    {
      "name": "example-text-hash",
      "version": "1.0.0",
      "author": "DARK IBRAHIM",
      "description": "Offline text hashing utility.",
      "entry_point": "text_hash:register",
      "isf_version": ">=7.0,<9.0",
      "requires_authorization": false
    }

``register()`` returns a list of tool dicts
``{"slug", "name", "description", "run"}`` where ``run(ctx)``
returns a ToolResult or a plain ``{"rows": [...], "summary": "..."}``
dict. Enabled plugin tools are reached from the CLI only
(``isf --plugin-run <slug>``); the core menu stays 01-60 + Exit 61
with stable numbering whether plugins are enabled or not.

Safety rules enforced here:

* Discovery reads manifests only. A disabled or incompatible
  plugin is never imported or executed.
* Enable/disable state persists in ``~/.isf/plugin-state.json``
  (atomic write, owner-only permissions where the OS allows).
  Enablement is bound to the plugin files' combined SHA-256:
  if any file changes after approval, the plugin is disabled
  until the user re-enables (re-approves) the new hash.
* An incompatible ISF version is refused with a clear message.
* One broken plugin (bad manifest, import error, bad register())
  is isolated: it is reported and skipped, ISF keeps working.
* The entry-point module must live inside the plugin folder.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from isf import __version__
from isf.core.engine import EngineError

_MANIFEST_KEYS = {
    "name", "version", "author", "description", "entry_point",
    "isf_version", "requires_authorization",
}
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
_VERSION_RE = re.compile(r"^\d+(\.\d+){0,3}$")


@dataclass
class PluginInfo:
    """One discovered plugin (manifest-level; code not imported)."""

    name: str
    version: str
    author: str
    description: str
    entry_point: str
    isf_version: str
    requires_authorization: bool
    directory: Path
    enabled: bool = False
    approval_required: bool = False
    approved_sha256: str = ""
    compatible: bool = True
    error: str = ""
    sha256: str = ""
    files: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "version": self.version,
            "author": self.author,
            "description": self.description,
            "entry_point": self.entry_point,
            "isf_version": self.isf_version,
            "requires_authorization": self.requires_authorization,
            "directory": str(self.directory),
            "enabled": self.enabled,
            "approval_required": self.approval_required,
            "approved_sha256": self.approved_sha256,
            "compatible": self.compatible,
            "error": self.error,
            "sha256": self.sha256,
            "files": self.files,
        }


def default_plugins_dir() -> Path:
    """Where local plugins live unless overridden."""
    env = os.environ.get("ISF_PLUGINS_DIR")
    if env:
        return Path(env).expanduser()
    repo_plugins = Path(__file__).resolve().parents[2] / "plugins"
    if repo_plugins.is_dir():
        return repo_plugins
    return Path.home() / ".isf" / "plugins"


def default_state_path() -> Path:
    env = os.environ.get("ISF_PLUGIN_STATE")
    if env:
        return Path(env).expanduser()
    return Path.home() / ".isf" / "plugin-state.json"


def _version_tuple(text: str) -> tuple[int, ...]:
    return tuple(int(part) for part in str(text).strip().lstrip("v").split("."))


def version_compatible(spec: str, current: str = __version__) -> bool:
    """Check an ``isf_version`` spec like ``>=7.0,<9.0`` or ``7.9.*``."""
    spec = str(spec or "").strip()
    if not spec or spec == "*":
        return True
    current_tuple = _version_tuple(current)
    for clause in spec.split(","):
        clause = clause.strip()
        if not clause:
            continue
        match = re.match(r"^(>=|<=|==|!=|>|<)?\s*(.+)$", clause)
        if not match:
            return False
        operator, wanted = match.group(1) or "==", match.group(2).strip()
        if wanted.endswith(".*"):
            prefix = _version_tuple(wanted[:-2])
            if current_tuple[:len(prefix)] != prefix:
                return False
            continue
        if not _VERSION_RE.match(wanted):
            return False
        wanted_tuple = _version_tuple(wanted)
        width = max(len(current_tuple), len(wanted_tuple))
        left = current_tuple + (0,) * (width - len(current_tuple))
        right = wanted_tuple + (0,) * (width - len(wanted_tuple))
        ok = {
            ">=": left >= right, "<=": left <= right,
            ">": left > right, "<": left < right,
            "==": left == right, "!=": left != right,
        }[operator]
        if not ok:
            return False
    return True


def _hash_plugin_files(directory: Path) -> tuple[str, list[dict[str, Any]]]:
    """SHA-256 per file plus one combined digest (sorted paths)."""
    files: list[dict[str, Any]] = []
    combined = hashlib.sha256()
    for path in sorted(p for p in directory.rglob("*") if p.is_file()):
        relative = path.relative_to(directory).as_posix()
        if "__pycache__" in relative.split("/"):
            continue
        if path.is_symlink():
            # Never hash through a symlink: it could point outside
            # the plugin folder at an arbitrary local file. The
            # link itself is hashed by target text, so adding or
            # retargeting a symlink changes the combined digest
            # and needs re-approval like any other file change.
            try:
                target = os.readlink(path)
            except OSError:
                target = ""
            digest = hashlib.sha256(
                ("symlink:" + target).encode("utf-8")).hexdigest()
            files.append({"path": relative, "sha256": digest,
                          "size": 0, "symlink": target})
            combined.update(relative.encode("utf-8"))
            combined.update(bytes.fromhex(digest))
            continue
        hasher = hashlib.sha256()
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                hasher.update(chunk)
        digest = hasher.hexdigest()
        files.append({"path": relative, "sha256": digest,
                      "size": path.stat().st_size})
        combined.update(relative.encode("utf-8"))
        combined.update(bytes.fromhex(digest))
    return combined.hexdigest(), files


def _strict_bool(value, default=False) -> bool:
    """Parse a boolean strictly: the string "false" is False.

    ``bool("false")`` is True, which would silently enable a
    plugin (or record an authorization requirement backwards)
    from a hand-edited state/manifest file. Only real booleans
    and recognised true/false words count; anything else falls
    back to ``default``.
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if word in ("true", "yes", "on", "1"):
            return True
        if word in ("false", "no", "off", "0", ""):
            return False
    return default


def load_state_records(state_path: Optional[Path] = None) -> dict:
    """Enablement records ``{name: {"enabled", "sha256"}}``.

    Legacy state files stored a bare boolean per plugin. A legacy
    ``true`` carries no approved hash, so it is returned with an
    empty ``sha256`` and discovery treats it as needing
    re-approval — enablement is bound to the approved hash.
    """
    path = Path(state_path) if state_path else default_state_path()
    try:
        if path.stat().st_size > 1024 * 1024:
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    enabled = data.get("enabled") if isinstance(data, dict) else None
    if not isinstance(enabled, dict):
        return {}
    records = {}
    for name, value in enabled.items():
        if isinstance(value, dict):
            records[str(name)] = {
                "enabled": _strict_bool(value.get("enabled"), False),
                "sha256": str(value.get("sha256") or ""),
            }
        else:
            records[str(name)] = {
                "enabled": _strict_bool(value, False),
                "sha256": "",
            }
    return records


def load_state(state_path: Optional[Path] = None) -> dict[str, bool]:
    """Enabled map from the state file; {} on any problem.

    This is the raw recorded choice; ``discover_plugins`` applies
    the hash binding before anything is actually enabled.
    """
    return {name: record["enabled"]
            for name, record in load_state_records(state_path).items()}


def save_state(state, state_path: Optional[Path] = None) -> Path:
    """Persist enable/disable state atomically, owner-only (0600).

    ``state`` may be the records mapping from
    ``load_state_records`` or a plain ``{name: bool}`` map.
    """
    path = Path(state_path) if state_path else default_state_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    records = {}
    for name, value in dict(state).items():
        if isinstance(value, dict):
            records[str(name)] = {
                "enabled": _strict_bool(value.get("enabled"), False),
                "sha256": str(value.get("sha256") or ""),
            }
        else:
            records[str(name)] = {
                "enabled": _strict_bool(value, False), "sha256": ""}
    text = json.dumps({"enabled": dict(sorted(records.items()))},
                      indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=path.name + ".",
                                    dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return path


def discover_plugins(plugins_dir: Optional[Path | str] = None,
                     state_path: Optional[Path | str] = None
                     ) -> list[PluginInfo]:
    """Read every plugin manifest. Imports NO plugin code."""
    directory = Path(plugins_dir) if plugins_dir else default_plugins_dir()
    state = load_state_records(Path(state_path) if state_path else None)
    infos: list[PluginInfo] = []
    if not directory.is_dir():
        return infos
    for child in sorted(p for p in directory.iterdir() if p.is_dir()):
        manifest_path = child / "plugin.json"
        if not manifest_path.is_file():
            continue
        info = PluginInfo(
            name=child.name, version="", author="", description="",
            entry_point="", isf_version="",
            requires_authorization=False, directory=child)
        try:
            if manifest_path.stat().st_size > 64 * 1024:
                raise EngineError("Manifest exceeds the 64 KB limit.")
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise EngineError("Manifest must be a JSON object.")
            unknown = set(data) - _MANIFEST_KEYS
            if unknown:
                raise EngineError(
                    "Unknown manifest field(s): {}.".format(
                        ", ".join(sorted(unknown))))
            name = str(data.get("name") or "").strip().lower()
            if not _NAME_RE.match(name):
                raise EngineError(
                    "Manifest 'name' must be lowercase letters, "
                    "digits, '-' or '_'.")
            version = str(data.get("version") or "").strip()
            if not _VERSION_RE.match(version):
                raise EngineError(
                    "Manifest 'version' must look like '1.0.0'.")
            entry_point = str(data.get("entry_point") or "").strip()
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_]*:[A-Za-z_][A-Za-z0-9_]*$",
                            entry_point):
                raise EngineError(
                    "Manifest 'entry_point' must look like "
                    "'module:function'.")
            info.name = name
            info.version = version
            info.author = str(data.get("author") or "")[:120]
            info.description = str(data.get("description") or "")[:500]
            info.entry_point = entry_point
            info.isf_version = str(data.get("isf_version") or "*")
            info.requires_authorization = _strict_bool(
                data.get("requires_authorization", False), True)
            info.compatible = version_compatible(info.isf_version)
            if not info.compatible:
                info.error = (
                    "Requires ISF {} (you have {}).".format(
                        info.isf_version, __version__))
        except (OSError, ValueError) as exc:
            info.compatible = False
            info.error = "Invalid manifest: {}".format(exc)
        try:
            info.sha256, info.files = _hash_plugin_files(child)
        except OSError as exc:
            info.error = info.error or "Could not hash files: {}".format(exc)
        record = state.get(info.name) or {}
        info.approved_sha256 = str(record.get("sha256") or "")
        recorded_enabled = _strict_bool(record.get("enabled"), False)
        # Enablement is bound to the approved file hash: changed
        # files (or a legacy record with no hash) stay disabled
        # until the user re-enables and approves the new hash.
        hash_approved = bool(info.sha256) and \
            info.approved_sha256 == info.sha256
        info.approval_required = bool(
            recorded_enabled and not hash_approved)
        info.enabled = bool(
            recorded_enabled and hash_approved
            and info.compatible and not info.error)
        infos.append(info)
    return infos


def get_plugin_info(name: str, plugins_dir=None, state_path=None
                    ) -> Optional[PluginInfo]:
    for info in discover_plugins(plugins_dir, state_path):
        if info.name == str(name).strip().lower():
            return info
    return None


def set_plugin_enabled(name: str, enabled: bool, plugins_dir=None,
                       state_path=None) -> PluginInfo:
    """Enable/disable one plugin and persist the choice.

    Enabling an unknown or incompatible plugin is refused; disabling
    is always allowed. No plugin code is imported either way.
    """
    info = get_plugin_info(name, plugins_dir, state_path)
    if info is None:
        raise EngineError(
            "Unknown plugin {!r}. Use --plugin-list to see local "
            "plugins.".format(name))
    if enabled and (not info.compatible or info.error):
        raise EngineError(
            "Plugin {!r} cannot be enabled: {}".format(
                info.name, info.error or "incompatible with this ISF"))
    state = load_state_records(Path(state_path) if state_path else None)
    # Enabling approves the CURRENT file hash; disabling keeps
    # the record so a later change is still visible.
    state[info.name] = {
        "enabled": bool(enabled),
        "sha256": info.sha256 if enabled else info.approved_sha256,
    }
    save_state(state, Path(state_path) if state_path else None)
    info.enabled = bool(enabled)
    info.approval_required = False
    if enabled:
        info.approved_sha256 = info.sha256
    return info


def _load_plugin_tools(info: PluginInfo) -> list[dict[str, Any]]:
    """Import ONE enabled, compatible plugin and collect its tools."""
    # Re-hash at load time: files changed between discovery and
    # import must not run under the old approval.
    current_sha, _files = _hash_plugin_files(info.directory)
    if info.sha256 and current_sha != info.sha256:
        raise EngineError(
            "Plugin {!r} files changed since approval; "
            "re-enable it to approve the new hash.".format(info.name))
    module_name, _, function_name = info.entry_point.partition(":")
    module_path = (info.directory / (module_name + ".py")).resolve()
    if info.directory.resolve() not in module_path.parents or \
            not module_path.is_file():
        raise EngineError(
            "Entry point module {!r} was not found inside the "
            "plugin folder.".format(module_name))
    unique_name = "isf_external_{}_{}".format(
        re.sub(r"[^a-z0-9_]", "_", info.name), info.sha256[:8])
    spec = importlib.util.spec_from_file_location(unique_name, module_path)
    if spec is None or spec.loader is None:
        raise EngineError("Could not load plugin module.")
    module = importlib.util.module_from_spec(spec)
    sys.modules[unique_name] = module
    try:
        spec.loader.exec_module(module)
        register = getattr(module, function_name, None)
        if not callable(register):
            raise EngineError(
                "Entry point {!r} is not callable.".format(info.entry_point))
        tools = register()
    except EngineError:
        raise
    except Exception as exc:
        raise EngineError(
            "Plugin {!r} failed to load: {}: {}".format(
                info.name, type(exc).__name__, exc)) from exc
    if not isinstance(tools, list) or not tools:
        raise EngineError(
            "Plugin {!r} register() must return a non-empty list of "
            "tools.".format(info.name))
    cleaned = []
    for tool in tools:
        if not isinstance(tool, dict) or not callable(tool.get("run")):
            raise EngineError(
                "Plugin {!r} returned a tool without a callable "
                "'run'.".format(info.name))
        slug = str(tool.get("slug") or "").strip().lower()
        if not _SLUG_RE.match(slug):
            raise EngineError(
                "Plugin {!r} returned an invalid tool slug {!r}."
                .format(info.name, slug))
        cleaned.append({
            "slug": slug,
            "name": str(tool.get("name") or slug)[:120],
            "description": str(tool.get("description") or "")[:500],
            "run": tool["run"],
            "plugin": info.name,
            "requires_authorization": info.requires_authorization,
        })
    return cleaned


def load_enabled_plugin_tools(plugins_dir=None, state_path=None,
                              core_slugs: Optional[set] = None
                              ) -> tuple[dict[str, dict[str, Any]], list[str]]:
    """Tools from enabled plugins only; errors isolated per plugin.

    Disabled and incompatible plugins are never imported. A tool
    slug that collides with a core tool (or another plugin) is
    refused, so plugins can never shadow the 60 core tools.
    """
    tools: dict[str, dict[str, Any]] = {}
    errors: list[str] = []
    taken = set(core_slugs or ())
    for info in discover_plugins(plugins_dir, state_path):
        if not info.enabled:
            continue
        try:
            for tool in _load_plugin_tools(info):
                if tool["slug"] in taken or tool["slug"] in tools:
                    errors.append(
                        "Plugin {!r} tool slug {!r} collides with an "
                        "existing tool and was refused.".format(
                            info.name, tool["slug"]))
                    continue
                tools[tool["slug"]] = tool
        except EngineError as exc:
            errors.append(str(exc))
    return tools, errors
