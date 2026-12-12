"""Android Device Security Auditor (defensive, offline analysis).

Audits a device-security report the user supplies as JSON — for
example exported from a device-management tool or collected on an
authorised device — and checks: root indicators, ADB / developer
options, screen lock, encryption, unknown-source installs, Android
version, and installed apps with dangerous permission combinations.

This module never touches a live device: it only reads the JSON
file the analyst provides. A check that cannot be decided from the
supplied data is reported as UNKNOWN, never guessed.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

from isf.android import (
    INCONCLUSIVE,
    MAX_JSON_FILE_BYTES,
    grade_risk,
    parse_bool_strict,
    read_text_capped,
    verdict_for_score,
)

logger = logging.getLogger("isf")

ROOT_INDICATOR_FILES = (
    "/system/bin/su", "/system/xbin/su", "/sbin/su", "/su/bin/su",
    "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
    "/data/local/tmp/frida-server", "/system/bin/busybox",
)
ROOT_INDICATOR_APPS = (
    "eu.chainfire.supersu", "com.topjohnwu.magisk",
    "com.koushikdutta.superuser", "com.noshufou.android.su",
    "com.thirdparty.superuser", "com.yellowes.su",
)
MIN_SUPPORTED_API = 30  # Android 11 — older releases miss modern protections.

DANGEROUS_APP_PERMISSIONS = (
    "android.permission.SEND_SMS",
    "android.permission.RECORD_AUDIO",
    "android.permission.CAMERA",
    "android.permission.BIND_ACCESSIBILITY_SERVICE",
    "android.permission.BIND_DEVICE_ADMIN",
    "android.permission.REQUEST_INSTALL_PACKAGES",
    "android.permission.ACCESS_FINE_LOCATION",
    "android.permission.READ_SMS",
)


def load_device_report(path: str | Path) -> dict[str, Any]:
    """Load a device report JSON file. Raises FileNotFoundError/ValueError."""
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("Device report not found: {}".format(path))
    try:
        # Size-capped read: a hostile multi-GB "report" must be
        # refused before it is loaded into memory.
        data = json.loads(read_text_capped(file_path, MAX_JSON_FILE_BYTES))
    except json.JSONDecodeError as exc:
        raise ValueError("Invalid JSON in device report: {}".format(exc)) from exc
    if not isinstance(data, dict):
        raise ValueError("Device report must be a JSON object")
    return data


def audit_device(data: dict[str, Any]) -> dict[str, Any]:
    """Audit a device report dict (pure function).

    Returns checks (name/status/detail/weight), a 0-100 risk score
    (higher = worse posture), grade and verdict. Unknown fields
    produce UNKNOWN checks, never a pass.
    """
    if not isinstance(data, dict):
        raise TypeError("device data must be a dict")
    checks: list[dict[str, Any]] = []
    score = 0

    def add(name: str, status: str, detail: str, weight: int) -> None:
        nonlocal score
        checks.append({"check": name, "status": status, "detail": detail, "weight": weight})
        if status == "FAIL":
            score += weight

    # --- Root indicators ------------------------------------------------
    root_files = sorted({f for f in data.get("su_files", []) or []
                         if f in ROOT_INDICATOR_FILES})
    root_apps = sorted({a for a in data.get("root_apps", []) or []
                        if a in ROOT_INDICATOR_APPS})
    build_tags = str(data.get("build_tags", "") or "")
    rooted_flag = parse_bool_strict(data.get("rooted")) if "rooted" in data else None
    rooted = bool(rooted_flag or root_files or root_apps or "test-keys" in build_tags)
    if rooted:
        detail = "Root indicators found"
        if root_files:
            detail += ": {}".format(", ".join(root_files))
        if root_apps:
            detail += " | root apps: {}".format(", ".join(root_apps))
        if "test-keys" in build_tags:
            detail += " | build tags contain test-keys"
        add("Root status", "FAIL", detail, 25)
    elif rooted_flag is False or "su_files" in data or "build_tags" in data:
        add("Root status", "PASS", "No root indicators in the supplied data", 0)
    else:
        add("Root status", "UNKNOWN", "No root data supplied", 0)

    # --- ADB / developer options ----------------------------------------
    flag = parse_bool_strict(data.get("adb_enabled")) if "adb_enabled" in data else None
    if flag is True:
        add("ADB debugging", "FAIL", "ADB is enabled — disable it when not in use", 15)
    elif flag is False:
        add("ADB debugging", "PASS", "ADB is disabled", 0)
    else:
        add("ADB debugging", "UNKNOWN", "ADB status not supplied", 0)
    flag = parse_bool_strict(data.get("developer_options")) if "developer_options" in data else None
    if flag is True:
        add("Developer options", "FAIL", "Developer options are enabled", 8)
    elif flag is False:
        add("Developer options", "PASS", "Developer options are off", 0)
    else:
        add("Developer options", "UNKNOWN", "Developer-options status not supplied", 0)

    # --- Screen lock / encryption ---------------------------------------
    flag = parse_bool_strict(data.get("screen_lock")) if "screen_lock" in data else None
    if flag is True:
        add("Screen lock", "PASS", "Screen lock is set", 0)
    elif flag is False:
        add("Screen lock", "FAIL", "No screen lock set", 12)
    else:
        add("Screen lock", "UNKNOWN", "Screen-lock status not supplied", 0)
    flag = parse_bool_strict(data.get("encryption")) if "encryption" in data else None
    if flag is True:
        add("Storage encryption", "PASS", "Storage encryption is on", 0)
    elif flag is False:
        add("Storage encryption", "FAIL", "Storage is not encrypted", 12)
    else:
        add("Storage encryption", "UNKNOWN", "Encryption status not supplied", 0)

    # --- Unknown sources -------------------------------------------------
    flag = parse_bool_strict(data.get("unknown_sources")) if "unknown_sources" in data else None
    if flag is True:
        add("Unknown sources", "FAIL", "Install from unknown sources is allowed", 12)
    elif flag is False:
        add("Unknown sources", "PASS", "Unknown-source installs are blocked", 0)
    else:
        add("Unknown sources", "UNKNOWN", "Unknown-sources status not supplied", 0)

    # --- Android version --------------------------------------------------
    api = data.get("api_level")
    if isinstance(api, str) and api.strip().isdigit():
        api = int(api.strip())
    if isinstance(api, int) and not isinstance(api, bool):
        if api < MIN_SUPPORTED_API:
            add("Android version", "FAIL", "API level {} is below the supported minimum ({})".format(api, MIN_SUPPORTED_API), 10)
        else:
            add("Android version", "PASS", "API level {} is supported".format(api), 0)
    elif api is not None:
        add("Android version", "UNKNOWN", "API level is not a number: {!r}".format(api), 0)
    else:
        add("Android version", "UNKNOWN", "API level not supplied", 0)

    # --- Installed apps ---------------------------------------------------
    apps = data.get("installed_apps", []) or []
    if not isinstance(apps, list):
        raise TypeError("installed_apps must be a list")
    risky_apps: list[str] = []
    seen_packages: set[str] = set()
    for app in apps:
        if not isinstance(app, dict):
            continue
        pkg = str(app.get("package", "unknown"))
        if pkg in seen_packages:
            continue
        seen_packages.add(pkg)
        perms = app.get("permissions", []) or []
        dangerous = {p for p in perms if p in DANGEROUS_APP_PERMISSIONS}
        if len(dangerous) >= 3:
            risky_apps.append("{} ({} dangerous permissions)".format(pkg, len(dangerous)))
    if risky_apps:
        add("Installed apps", "FAIL", "{} app(s) hold 3+ dangerous permissions: {}".format(len(risky_apps), "; ".join(risky_apps[:5])), min(15, 5 * len(risky_apps)))
    elif apps:
        add("Installed apps", "PASS", "{} app(s) checked, none hold 3+ dangerous permissions".format(len(apps)), 0)
    else:
        add("Installed apps", "UNKNOWN", "No installed-app data supplied", 0)

    score = max(0, min(100, score))
    unknown = sum(1 for c in checks if c["status"] == "UNKNOWN")
    result = {
        "score": score,
        "grade": INCONCLUSIVE if unknown else grade_risk(score),
        "verdict": INCONCLUSIVE if unknown else verdict_for_score(score),
        "incomplete": bool(unknown),
        "checks": checks,
        "failed": sum(1 for c in checks if c["status"] == "FAIL"),
        "passed": sum(1 for c in checks if c["status"] == "PASS"),
        "unknown": unknown,
    }
    logger.info("Device audit: %s failed / %s passed / %s unknown, score %s",
                result["failed"], result["passed"], result["unknown"], score)
    return result
