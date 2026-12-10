"""Offline device self-check (Phase 6): ``isf --self-check``.

One command DARK IBRAHIM can run on his phone (Kali NetHunter /
ARM64) or any machine to verify the installation without any
network access: Python version, platform, dependencies, terminal,
core modules, the 60-tool registry, report rendering (JSON/PDF),
the SSRF/scope guards and the config directory. Every line is
PASS, WARN or FAIL with the measured value; the exit code is 0
only when nothing FAILed. Nothing here contacts a network, a
target, or an external service.
"""

from __future__ import annotations

import importlib
import platform
import shutil
import sys
from typing import Any

MIN_PYTHON = (3, 9)

# (import name, distribution label, required?) — required packages
# are the ones ISF cannot start without; the rest degrade cleanly
# (fallback parsers / optional features) and only WARN.
_DEPENDENCIES = (
    ("rich", "rich", True),
    ("requests", "requests", True),
    ("dns", "dnspython", False),
    ("phonenumbers", "phonenumbers", False),
    ("yaml", "PyYAML", False),
    ("pyfiglet", "pyfiglet", False),
)


def _check(results: list, name: str, status: str, detail: str) -> None:
    results.append({"name": name, "status": status, "detail": detail})


def run_self_check() -> dict[str, Any]:
    """Run every offline check; returns {checks, passed, warned, failed}."""
    from isf import __version__

    results: list[dict[str, str]] = []

    version = sys.version_info
    version_text = "{}.{}.{}".format(*version[:3])
    if version[:2] >= MIN_PYTHON:
        _check(results, "Python", "PASS",
               "{} (>= {}.{} required)".format(version_text, *MIN_PYTHON))
    else:
        _check(results, "Python", "FAIL",
               "{} is older than the required {}.{}".format(
                   version_text, *MIN_PYTHON))

    _check(results, "Platform", "PASS",
           "{} {} ({})".format(platform.system() or "unknown",
                               platform.release(),
                               platform.machine() or "unknown arch"))
    _check(results, "ISF version", "PASS", __version__)

    for module_name, label, required in _DEPENDENCIES:
        try:
            module = importlib.import_module(module_name)
            dep_version = getattr(module, "__version__", None)
            if not dep_version:
                try:
                    from importlib import metadata

                    dep_version = metadata.version(label)
                except Exception:
                    dep_version = "installed"
            _check(results, "Dependency {}".format(label), "PASS",
                   str(dep_version))
        except ImportError:
            _check(results, "Dependency {}".format(label),
                   "FAIL" if required else "WARN",
                   "not installed{}".format(
                       "" if required else " (optional, fallback active)"))

    size = shutil.get_terminal_size(fallback=(80, 24))
    encoding = (getattr(sys.stdout, "encoding", None) or "unknown")
    _check(results, "Terminal",
           "PASS" if size.columns >= 40 else "WARN",
           "{} columns, encoding {}".format(size.columns, encoding))

    # Core modules import cleanly (no network, no side effects).
    core_modules = (
        "isf.core.utils", "isf.core.engine", "isf.core.report",
        "isf.core.api_mode", "isf.core.external_plugins",
        "isf.core.cvss", "isf.core.evidence",
        "isf.android.apk_analyze", "isf.android.apk_signature",
        "isf.android.adb_audit",
    )
    broken = []
    for name in core_modules:
        try:
            importlib.import_module(name)
        except Exception as exc:  # report, never crash the check
            broken.append("{} ({})".format(name, type(exc).__name__))
    _check(results, "Core modules",
           "PASS" if not broken else "FAIL",
           "{} modules import cleanly".format(len(core_modules))
           if not broken else "failed: " + ", ".join(broken))

    # Registry: exactly the 60 core tools, menu order complete.
    try:
        from isf.plugins import MENU_ORDER, get_plugins

        plugins = get_plugins()
        slugs = [plugin.slug for plugin in plugins]
        ok = len(plugins) == 60 and slugs == list(MENU_ORDER)
        _check(results, "Tool registry", "PASS" if ok else "FAIL",
               "{} tools, menu 01-60 + Exit 61".format(len(plugins))
               if ok else "{} tools registered".format(len(plugins)))
        auth = sum(1 for p in plugins if p.requires_authorization)
        _check(results, "Authorization gates", "PASS",
               "{} active tools gated".format(auth))
    except Exception as exc:
        _check(results, "Tool registry", "FAIL",
               "{}: {}".format(type(exc).__name__, exc))

    # Report rendering smoke: JSON + PDF from one synthetic finding.
    try:
        from isf.core.report import (ToolResult, make_finding,
                                     render_json, render_pdf,
                                     render_sarif)

        sample = ToolResult(
            "self-check", "Self Check", "offline",
            [{"label": "Check", "value": "ok"}], "Self-check sample.",
            findings=[make_finding(
                "Missing security header", severity="low",
                evidence="self-check sample",
                remediation="Add the header.",
                type="missing-header", status="configuration")])
        json_ok = '"self-check"' in render_json(sample)
        pdf_ok = render_pdf(sample).startswith(b"%PDF")
        sarif_ok = '"2.1.0"' in render_sarif(sample)
        ok = json_ok and pdf_ok and sarif_ok
        _check(results, "Report rendering", "PASS" if ok else "FAIL",
               "JSON, PDF and SARIF render offline"
               if ok else "a renderer produced unexpected output")
    except Exception as exc:
        _check(results, "Report rendering", "FAIL",
               "{}: {}".format(type(exc).__name__, exc))

    # SSRF + scope guards refuse before any network contact. The
    # fetch below targets a loopback URL: a working guard raises
    # SSRFBlockedError without opening a connection.
    try:
        from isf.core.engine import Scope
        from isf.core.utils import (SSRFBlockedError, active_scope,
                                    enforce_scope_host, get_session,
                                    safe_fetch)

        session = get_session(timeout=2)
        try:
            safe_fetch(session, "http://127.0.0.1:9/", timeout=2)
            ssrf_ok = False
        except SSRFBlockedError:
            ssrf_ok = True
        except Exception:
            ssrf_ok = False
        scope = Scope(allowed_hosts=("example.com",))
        try:
            with active_scope(scope):
                enforce_scope_host("www.example.com")
            scope_ok = False
        except SSRFBlockedError:
            scope_ok = True
        ok = ssrf_ok and scope_ok
        _check(results, "SSRF + scope guards", "PASS" if ok else "FAIL",
               "loopback fetch and out-of-scope DNS name refused "
               "before network contact" if ok
               else "a guard did not refuse as expected")
    except Exception as exc:
        _check(results, "SSRF + scope guards", "FAIL",
               "{}: {}".format(type(exc).__name__, exc))

    # Config directory writable (reports/state live there).
    try:
        from isf.core import config as config_mod

        config_dir = config_mod.get_config_dir()
        probe = config_dir / ".self-check-probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        _check(results, "Config directory", "PASS", str(config_dir))
    except Exception as exc:
        _check(results, "Config directory", "WARN",
               "not writable: {}".format(exc))

    passed = sum(1 for r in results if r["status"] == "PASS")
    warned = sum(1 for r in results if r["status"] == "WARN")
    failed = sum(1 for r in results if r["status"] == "FAIL")
    return {"checks": results, "passed": passed,
            "warned": warned, "failed": failed}


def print_self_check() -> int:
    """Print the self-check table; 0 when nothing FAILed, else 1."""
    outcome = run_self_check()
    print("ISF SELF-CHECK (offline, no network used)")
    print("-" * 60)
    for row in outcome["checks"]:
        print("[{}] {:<26} {}".format(
            row["status"], row["name"], row["detail"]))
    print("-" * 60)
    print("{} passed, {} warning(s), {} failed".format(
        outcome["passed"], outcome["warned"], outcome["failed"]))
    if outcome["failed"]:
        print("Fix the FAIL line(s) above, then run --self-check again.")
        return 1
    print("ISF is ready on this device.")
    return 0
