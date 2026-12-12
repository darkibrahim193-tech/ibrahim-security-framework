"""Android RAT Detection Engine (defensive static analysis).

Analyses the *declared* capabilities of an Android app — its
permissions, components and package name — plus any network
indicators the user supplies, and scores how closely they match the
behaviour profile of remote-access / spyware tools.

Every finding is labelled with its evidence and risk weight so
the analyst can judge the profile. Analysis is fully static:
nothing here executes code, contacts a device, or exfiltrates
anything.
"""

from __future__ import annotations

import logging
import re
from typing import Any

from isf.android import grade_risk, verdict_for_score

logger = logging.getLogger("isf")

# Permission -> (category, risk weight 0-25). Weights are per
# permission; the engine caps the permission contribution at 55.
PERMISSION_RISK: dict[str, tuple[str, int]] = {
    "android.permission.SEND_SMS": ("Messaging", 15),
    "android.permission.RECEIVE_SMS": ("Messaging", 15),
    "android.permission.READ_SMS": ("Messaging", 15),
    "android.permission.RECEIVE_MMS": ("Messaging", 10),
    "android.permission.CALL_PHONE": ("Calls", 12),
    "android.permission.READ_CALL_LOG": ("Calls", 12),
    "android.permission.PROCESS_OUTGOING_CALLS": ("Calls", 12),
    "android.permission.RECORD_AUDIO": ("Microphone", 15),
    "android.permission.CAMERA": ("Camera", 12),
    "android.permission.ACCESS_FINE_LOCATION": ("Location", 10),
    "android.permission.ACCESS_BACKGROUND_LOCATION": ("Location", 12),
    "android.permission.READ_CONTACTS": ("Contacts", 10),
    "android.permission.READ_EXTERNAL_STORAGE": ("Storage", 6),
    "android.permission.WRITE_EXTERNAL_STORAGE": ("Storage", 6),
    "android.permission.READ_MEDIA_IMAGES": ("Storage", 6),
    "android.permission.BIND_ACCESSIBILITY_SERVICE": ("Accessibility", 20),
    "android.permission.BIND_DEVICE_ADMIN": ("Device admin", 20),
    "android.permission.SYSTEM_ALERT_WINDOW": ("Overlay", 12),
    "android.permission.REQUEST_INSTALL_PACKAGES": ("Installer", 15),
    "android.permission.PACKAGE_USAGE_STATS": ("Usage stats", 10),
    "android.permission.GET_ACCOUNTS": ("Accounts", 8),
    "android.permission.READ_PHONE_STATE": ("Device info", 6),
    "android.permission.USE_FULL_SCREEN_INTENT": ("Overlay", 6),
    "android.permission.FOREGROUND_SERVICE": ("Persistence", 6),
    "android.permission.RECEIVE_BOOT_COMPLETED": ("Persistence", 8),
    "android.permission.WAKE_LOCK": ("Persistence", 3),
    "android.permission.DISABLE_KEYGUARD": ("Device control", 12),
    "android.permission.WRITE_SETTINGS": ("Device control", 10),
}

# Component class-name fragments that are characteristic of RAT /
# spyware behaviour when combined with the permissions above.
SUSPICIOUS_COMPONENTS: dict[str, tuple[str, int]] = {
    "accessibility": ("Accessibility service declared", 18),
    "deviceadmin": ("Device admin receiver declared", 18),
    "device_admin": ("Device admin receiver declared", 18),
    "smsreceiver": ("SMS receiver declared", 12),
    "callreceiver": ("Call receiver declared", 10),
    "keylogger": ("Keylogger-named component", 20),
    "keylog": ("Keylogger-named component", 20),
    "screenrecord": ("Screen recording component", 12),
    "camerabackground": ("Background camera component", 12),
    "locationservice": ("Background location service", 8),
}

# Package-name fragments seen in public RAT/spyware families. These
# are *indicators* only: a matching fragment raises the score, it
# never by itself proves an app is malicious.
KNOWN_RAT_PACKAGE_FRAGMENTS: dict[str, int] = {
    "eaglespy": 25,
    "kukuspy": 25,
    "everspy": 25,
    "craxsrat": 25,
    "brata": 25,
    "medusa": 20,
    "androrat": 25,
    "dendroid": 25,
    "spynote": 25,
    "ahmyth": 25,
    "bigshark": 20,
    "xflash": 20,
    "cypherrat": 25,
    "jasorat": 20,
    "g700": 15,
}

_PACKAGE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")

# Network indicators that strengthen a RAT finding.
SUSPICIOUS_PORTS = {4444, 5555, 7777, 8888, 1337, 8080, 9001, 6666, 31337}


def classify_permission(permission: str) -> dict[str, Any]:
    """Classify one permission string into category + risk weight.

    Unknown permissions return category "Other" with weight 0.
    Raises TypeError for a non-string permission.
    """
    if not isinstance(permission, str):
        raise TypeError("permission must be a string")
    name = permission.strip()
    info = PERMISSION_RISK.get(name)
    if info is None:
        return {"permission": name, "category": "Other", "weight": 0}
    return {"permission": name, "category": info[0], "weight": info[1]}


def analyze_rat_indicators(
    permissions: list[str] | None = None,
    components: list[str] | None = None,
    package_name: str = "",
    network_indicators: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Score an app's RAT/spyware indicator profile (pure function).

    ``permissions`` — Android permission strings.
    ``components`` — declared service/receiver/activity class names.
    ``package_name`` — the app's package name (validated).
    ``network_indicators`` — optional list of dicts with ``host``,
    ``port`` and/or ``domain`` keys.

    Returns a dict with ``score`` (0-100), ``grade``, ``verdict``,
    ``findings`` (list of dicts) and ``categories`` hit.
    """
    if permissions is None:
        permissions = []
    if components is None:
        components = []
    if network_indicators is None:
        network_indicators = []
    if not isinstance(permissions, list) or not all(isinstance(p, str) for p in permissions):
        raise TypeError("permissions must be a list of strings")
    if not isinstance(components, list) or not all(isinstance(c, str) for c in components):
        raise TypeError("components must be a list of strings")
    if not isinstance(network_indicators, list):
        raise TypeError("network_indicators must be a list")
    if not isinstance(package_name, str):
        raise TypeError("package_name must be a string")
    if package_name and not _PACKAGE_RE.match(package_name):
        raise ValueError("Invalid package name: {!r}".format(package_name))
    # Duplicate indicators count once: repeating one permission,
    # component or network indicator must not inflate the score.
    permissions = list(dict.fromkeys(p.strip() for p in permissions if p.strip()))
    components = list({c.strip().lower(): c.strip()
                       for c in components if c.strip()}.values())

    findings: list[dict[str, Any]] = []
    score = 0
    categories: set[str] = set()

    # --- Permissions -------------------------------------------------
    perm_score = 0
    for perm in permissions:
        classified = classify_permission(perm)
        if classified["weight"]:
            categories.add(classified["category"])
            perm_score += classified["weight"]
            findings.append({
                "type": "permission",
                "detail": "{} ({})".format(perm, classified["category"]),
                "weight": classified["weight"],
            })
    perm_score = min(perm_score, 55)
    score += perm_score

    # --- Dangerous combinations --------------------------------------
    perm_set = set(permissions)
    combos = [
        ({"android.permission.RECORD_AUDIO", "android.permission.CAMERA"},
         "Audio + camera capture capability", 10),
        ({"android.permission.SEND_SMS", "android.permission.READ_SMS"},
         "Full SMS read/send capability", 10),
        ({"android.permission.BIND_ACCESSIBILITY_SERVICE",
          "android.permission.SYSTEM_ALERT_WINDOW"},
         "Accessibility service + overlay (screen-content capture profile)", 10),
        ({"android.permission.REQUEST_INSTALL_PACKAGES",
          "android.permission.RECEIVE_BOOT_COMPLETED"},
         "Can install packages and survive reboot", 10),
        ({"android.permission.ACCESS_FINE_LOCATION",
          "android.permission.RECORD_AUDIO"},
         "Location tracking + audio capture", 8),
    ]
    for needed, label, weight in combos:
        if needed.issubset(perm_set):
            score += weight
            findings.append({"type": "combination", "detail": label, "weight": weight})

    # --- Components ---------------------------------------------------
    for component in components:
        lowered = component.lower()
        for fragment, (label, weight) in SUSPICIOUS_COMPONENTS.items():
            if fragment in lowered:
                score += weight
                findings.append({
                    "type": "component",
                    "detail": "{}: {}".format(component, label),
                    "weight": weight,
                })
                break

    # --- Package name -------------------------------------------------
    lowered_pkg = package_name.lower()
    for fragment, weight in KNOWN_RAT_PACKAGE_FRAGMENTS.items():
        if fragment in lowered_pkg:
            score += weight
            findings.append({
                "type": "package",
                "detail": "Package name matches known RAT family fragment: {}".format(fragment),
                "weight": weight,
            })
            break

    # --- Network indicators -------------------------------------------
    seen_indicators: set[tuple[str, object]] = set()
    for indicator in network_indicators:
        if not isinstance(indicator, dict):
            continue
        host_key = str(indicator.get("host") or indicator.get("domain") or "").lower()
        indicator_key = (host_key, indicator.get("port"))
        if indicator_key in seen_indicators:
            continue
        seen_indicators.add(indicator_key)
        port = indicator.get("port")
        if isinstance(port, bool):
            port = None
        try:
            port_int = int(port) if port is not None else None
        except (TypeError, ValueError):
            port_int = None
        if port_int is not None and port_int in SUSPICIOUS_PORTS:
            score += 10
            findings.append({
                "type": "network",
                "detail": "Connection to suspicious port {}".format(port_int),
                "weight": 10,
            })
        host = str(indicator.get("host") or indicator.get("domain") or "")
        if host and not host.replace(".", "").replace(":", "").isalnum():
            continue
        if host and re.match(r"^\d+\.\d+\.\d+\.\d+$", host):
            # Direct IP connection (no DNS) is a weak C2 indicator.
            score += 5
            findings.append({
                "type": "network",
                "detail": "Direct connection to IP address {}".format(host),
                "weight": 5,
            })

    score = max(0, min(100, score))
    result = {
        "score": score,
        "grade": grade_risk(score),
        "verdict": verdict_for_score(score),
        "findings": findings,
        "categories": sorted(categories),
        "permission_count": len(permissions),
        "dangerous_permission_count": sum(
            1 for p in permissions if classify_permission(p)["weight"] > 0
        ),
    }
    logger.info("RAT detection scored %s/100 (%s)", score, result["verdict"])
    return result
