"""ADB audit for the user's OWN Android device (read-only).

Phase 3 (Android Intelligence) of ISF v8.0.0.  This is
the one Android engine that talks to a live device, so its limits
are hard-coded, not configurable:

* The caller must confirm the device is the user's own before any
  ``adb`` command runs; without that confirmation this module makes
  zero subprocess calls.
* Only fixed read-only queries run on the device: ``getprop``,
  ``settings get``, ``cmd locksettings get-disabled`` and
  ``pm list packages`` (counted, names never stored).  No install,
  uninstall, file transfer, data extraction or arbitrary shell.
* Devices come from ``adb devices`` (locally attached / already
  paired).  A network target is accepted only when the user
  supplies a private/LAN ``IP:port`` address together with the same
  ownership confirmation.
* If the ``adb`` binary is missing or no device is attached the
  result says so plainly (``unavailable``) — results are never
  invented.
* Every invocation uses an argument list (never ``shell=True``), a
  timeout and an output size cap.
* The device serial is masked (last 4 characters kept) in every
  returned structure, so saved reports never carry the full serial.

Findings use the Phase 1 unified schema (title / severity /
confidence / evidence / remediation / CWE / status).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import select
import time
import re
import shutil
import subprocess
from datetime import date, datetime
from typing import Any, Callable, Optional

from isf.android import INCONCLUSIVE, grade_risk, parse_bool_strict, verdict_for_score
from isf.core.report import make_finding

logger = logging.getLogger("isf")

ADB_TIMEOUT_SECONDS = 10
MAX_ADB_OUTPUT_BYTES = 256 * 1024
MAX_PACKAGE_OUTPUT_BYTES = 1024 * 1024

# Fixed read-only property queries: result key -> getprop name.
_PROPERTIES = {
    "android_version": "ro.build.version.release",
    "sdk_level": "ro.build.version.sdk",
    "security_patch": "ro.build.version.security_patch",
    "verified_boot_state": "ro.boot.verifiedbootstate",
    "flash_locked": "ro.boot.flash.locked",
    "vbmeta_device_state": "ro.boot.vbmeta.device_state",
    "adb_tcp_port": "service.adb.tcp.port",
    "adb_tcp_port_persist": "persist.adb.tcp.port",
    "adb_secure": "ro.adb.secure",
    "debuggable_build": "ro.debuggable",
    "build_tags": "ro.build.tags",
    "crypto_state": "ro.crypto.state",
    "crypto_type": "ro.crypto.type",
    "model": "ro.product.model",
    "manufacturer": "ro.product.manufacturer",
}

# Fixed read-only settings queries: result key -> (namespace, key).
_SETTINGS = {
    "adb_enabled": ("global", "adb_enabled"),
    "developer_options": ("global", "development_settings_enabled"),
    "wireless_debugging": ("global", "adb_wifi_enabled"),
    "unknown_sources": ("secure", "install_non_market_apps"),
}

_SERIAL_RE = re.compile(r"^[A-Za-z0-9._:\-]+$")


def mask_serial(serial: str) -> str:
    """Mask a device serial, keeping only the last 4 characters."""
    text = str(serial or "")
    if len(text) <= 4:
        return "****"
    return "*" * (len(text) - 4) + text[-4:]


def parse_adb_devices(output: str) -> list[dict[str, str]]:
    """Parse ``adb devices -l`` output into serial/state/model rows."""
    devices: list[dict[str, str]] = []
    for line in str(output or "").splitlines():
        line = line.strip()
        if not line or line.startswith("List of devices") or line.startswith("*"):
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        serial, state = parts[0], parts[1]
        if state == "no":  # "no permissions" two-word state
            state = "no permissions"
        model = ""
        for token in parts[2:]:
            if token.startswith("model:"):
                model = token[len("model:"):].replace("_", " ")
        devices.append({"serial": serial, "state": state, "model": model})
    return devices


def validate_tcp_target(target: str) -> str:
    """Validate a user-supplied LAN ADB target ``IP:port``.

    Only private / loopback IP literals are accepted — never a
    public address and never a hostname (no DNS surprises).  Raises
    ValueError with a plain reason otherwise.
    """
    text = str(target or "").strip()
    host, sep, port_text = text.rpartition(":")
    if not sep or not host or not port_text.isdigit():
        raise ValueError("ADB network target must be IP:port, e.g. 192.168.1.50:5555")
    try:
        address = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        raise ValueError(
            "ADB network target must be an IP address on your own LAN, "
            "not a hostname") from None
    if not (address.is_private or address.is_loopback):
        raise ValueError(
            "ADB network target {} is not a private/LAN address; "
            "only your own local network device can be audited".format(host))
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("ADB network port out of range: {}".format(port))
    return "{}:{}".format(address, port)


def _default_runner(argv: list[str], timeout: int) -> tuple[int, str]:
    """Run one adb command (argument list, no shell), bounded capture.

    Output is streamed and the process is stopped as soon as the
    cap is reached, so a device (or a misbehaving binary) printing
    without bound is never captured unbounded first and truncated
    afterwards.  Raises subprocess.TimeoutExpired on timeout, as
    subprocess.run did.
    """
    proc = subprocess.Popen(
        argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    chunks: list[bytes] = []
    total = 0
    deadline = time.monotonic() + timeout
    capped = False
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                proc.kill()
                proc.wait()
                raise subprocess.TimeoutExpired(argv, timeout)
            ready, _, _ = select.select([fd], [], [], min(remaining, 0.5))
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            if total + len(chunk) > MAX_PACKAGE_OUTPUT_BYTES:
                chunks.append(chunk[:MAX_PACKAGE_OUTPUT_BYTES - total])
                total = MAX_PACKAGE_OUTPUT_BYTES
                capped = True
                proc.kill()
                break
            chunks.append(chunk)
            total += len(chunk)
    finally:
        try:
            proc.stdout.close()
        except OSError:
            pass
    try:
        returncode = proc.wait(timeout=max(0.1, deadline - time.monotonic()))
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        raise subprocess.TimeoutExpired(argv, timeout) from None
    output = b"".join(chunks).decode("utf-8", "replace")
    if capped:
        returncode = returncode or 1
    return returncode, output


class _Adb:
    """Thin wrapper: every call is an argument list with a timeout."""

    def __init__(self, adb_path: str, runner: Callable) -> None:
        self.adb_path = adb_path
        self.runner = runner
        self.calls: list[list[str]] = []

    def run(self, args: list[str]) -> tuple[int, str]:
        argv = [self.adb_path] + list(args)
        self.calls.append(argv)
        try:
            code, output = self.runner(argv, ADB_TIMEOUT_SECONDS)
        except (OSError, UnicodeError, subprocess.TimeoutExpired) as exc:
            logger.info("adb call failed: %s", exc)
            return 1, ""
        return code, str(output or "")[:MAX_PACKAGE_OUTPUT_BYTES]

    def shell_readonly(self, serial: str, command: list[str]) -> str:
        """Run one fixed read-only shell query; '' when unreadable."""
        code, output = self.run(["-s", serial, "shell"] + list(command))
        if code != 0:
            return ""
        return output[:MAX_ADB_OUTPUT_BYTES].strip()


def list_devices(runner: Optional[Callable] = None,
                 which: Callable = shutil.which) -> dict[str, Any]:
    """List locally attached devices (call only after ownership OK)."""
    adb_path = which("adb")
    if not adb_path:
        return {"status": "unavailable",
                "reason": "adb binary not found on this system",
                "devices": []}
    adb = _Adb(adb_path, runner or _default_runner)
    code, output = adb.run(["devices", "-l"])
    if code != 0:
        return {"status": "unavailable",
                "reason": "adb devices failed", "devices": []}
    return {"status": "ok", "reason": "",
            "devices": parse_adb_devices(output)}


def _truthy(value: str) -> Optional[bool]:
    if str(value or "").strip().lower() in ("null", ""):
        return None
    return parse_bool_strict(value)


def audit_own_device(ownership_confirmed: bool,
                     serial: Optional[str] = None,
                     tcp_target: Optional[str] = None,
                     runner: Optional[Callable] = None,
                     which: Callable = shutil.which,
                     today: Optional[date] = None) -> dict[str, Any]:
    """Audit the user's own device over ADB, read-only.

    ``ownership_confirmed`` must be True or nothing runs at all.
    ``serial`` picks one attached device; ``tcp_target`` is a
    user-supplied private/LAN ``IP:port``.  Returns a structured
    result whose ``status`` is one of ``ok``, ``declined``,
    ``unavailable``, ``needs_selection``, ``unauthorized`` or
    ``invalid_target``.  The full serial never appears in the
    result (masked to the last 4 characters).
    """
    base: dict[str, Any] = {
        "status": "unavailable", "reason": "", "device": {},
        "properties": {}, "settings": {}, "checks": [],
        "findings": [], "score": 0, "grade": INCONCLUSIVE,
        "verdict": INCONCLUSIVE, "package_count": None,
        "unknown_count": 0, "incomplete": True,
    }
    if parse_bool_strict(ownership_confirmed) is not True:
        base.update(status="declined",
                    reason="Ownership was not confirmed; no ADB command ran.")
        return base
    target = None
    if tcp_target:
        try:
            target = validate_tcp_target(tcp_target)
        except ValueError as exc:
            base.update(status="invalid_target", reason=str(exc))
            return base
    if serial and not _SERIAL_RE.match(str(serial)):
        base.update(status="invalid_target",
                    reason="Device serial contains unexpected characters.")
        return base
    adb_path = which("adb")
    if not adb_path:
        base.update(status="unavailable",
                    reason="adb binary not found on this system; "
                           "install Android platform-tools to use this audit.")
        return base
    adb = _Adb(adb_path, runner or _default_runner)
    if target:
        code, output = adb.run(["connect", target])
        if code != 0 or "connected" not in output.lower():
            base.update(status="unavailable",
                        reason="Could not connect to the LAN device you "
                               "supplied ({}).".format(target))
            return base
        serial = target
    code, output = adb.run(["devices", "-l"])
    devices = parse_adb_devices(output) if code == 0 else []
    if not devices:
        base.update(status="unavailable",
                    reason="No ADB device is attached. Connect your own "
                           "device with USB debugging on and accept the "
                           "authorization prompt on the device.")
        return base
    if serial:
        chosen = next((d for d in devices if d["serial"] == serial), None)
        if chosen is None:
            base.update(status="unavailable",
                        reason="The selected device is not in the attached "
                               "device list.")
            return base
    elif len(devices) == 1:
        chosen = devices[0]
    else:
        base.update(
            status="needs_selection",
            reason="{} devices are attached; pick your own device by "
                   "serial.".format(len(devices)),
            devices=[{"serial_masked": mask_serial(d["serial"]),
                      "state": d["state"], "model": d["model"]}
                     for d in devices])
        return base
    chosen_serial = chosen["serial"]
    base["device"] = {
        "serial_masked": mask_serial(chosen_serial),
        "state": chosen["state"],
        "model": chosen["model"],
        "transport": "tcp" if target else "usb",
    }
    if chosen["state"] != "device":
        finding = make_finding(
            "Device is not authorized for ADB",
            severity="medium", confidence=95,
            evidence="adb reports state '{}' for device {}".format(
                chosen["state"], mask_serial(chosen_serial)),
            remediation="Unlock your device and accept the USB debugging "
                        "authorization prompt, then run the audit again.",
            status="configuration")
        base.update(status="unauthorized",
                    reason="Device state is '{}'; accept the authorization "
                           "prompt on your device.".format(chosen["state"]),
                    findings=[finding])
        return base

    properties = {key: adb.shell_readonly(chosen_serial, ["getprop", prop])
                  for key, prop in _PROPERTIES.items()}
    settings = {key: adb.shell_readonly(
                    chosen_serial, ["settings", "get", namespace, name])
                for key, (namespace, name) in _SETTINGS.items()}
    lock_disabled = adb.shell_readonly(
        chosen_serial, ["cmd", "locksettings", "get-disabled"])
    packages_output = adb.shell_readonly(
        chosen_serial, ["pm", "list", "packages"])
    package_count = None
    if packages_output:
        package_count = sum(
            1 for line in packages_output.splitlines()
            if line.strip().startswith("package:"))
    base["properties"] = properties
    base["settings"] = settings
    base["package_count"] = package_count
    base["device"].update(
        model=properties.get("model") or chosen["model"],
        manufacturer=properties.get("manufacturer", ""),
        android_version=properties.get("android_version", ""),
        sdk_level=properties.get("sdk_level", ""),
        security_patch=properties.get("security_patch", ""),
    )

    checks: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    score = 0

    def check(name: str, status: str, detail: str, weight: int = 0,
              severity: str = "medium", confidence: int = 90,
              remediation: str = "", cwe: Optional[str] = None) -> None:
        nonlocal score
        checks.append({"check": name, "status": status,
                       "detail": detail, "weight": weight})
        if status == "FAIL":
            score += weight
            findings.append(make_finding(
                name, severity=severity, confidence=confidence,
                evidence=detail, remediation=remediation, cwe=cwe,
                status="configuration"))

    # Verified boot + bootloader lock.
    boot_state = properties.get("verified_boot_state", "").lower()
    if boot_state == "green":
        check("Verified boot", "PASS",
              "Verified boot state is green (locked, manufacturer keys)")
    elif boot_state in ("yellow", "orange"):
        check("Verified boot", "FAIL",
              "Verified boot state is {} (custom keys or unlocked "
              "bootloader)".format(boot_state), 15, "high",
              remediation="Re-lock the bootloader and restore stock "
                          "verified boot if this device holds sensitive data.")
    elif boot_state == "red":
        check("Verified boot", "FAIL",
              "Verified boot state is red (verification failed)", 25,
              "critical",
              remediation="Do not trust this device until stock firmware "
                          "is restored and verified boot is green.")
    else:
        check("Verified boot", "UNKNOWN",
              "Verified boot state was not readable")
    locked = _truthy(properties.get("flash_locked", ""))
    vbmeta = properties.get("vbmeta_device_state", "").lower()
    if locked is True or vbmeta == "locked":
        check("Bootloader lock", "PASS", "Bootloader reports locked")
    elif locked is False or vbmeta == "unlocked":
        check("Bootloader lock", "FAIL",
              "Bootloader reports unlocked", 15, "high",
              remediation="Re-lock the bootloader to restore verified "
                          "boot protection.")
    else:
        check("Bootloader lock", "UNKNOWN",
              "Bootloader lock state was not readable")

    # Security patch age.
    patch = properties.get("security_patch", "")
    patch_date = None
    try:
        patch_date = datetime.strptime(patch, "%Y-%m-%d").date()
    except (ValueError, TypeError):
        patch_date = None
    if patch_date:
        age_days = ((today or date.today()) - patch_date).days
        if age_days > 365:
            check("Security patch level", "FAIL",
                  "Security patch {} is {} days old".format(patch, age_days),
                  15, "high",
                  remediation="Install the latest system update for this "
                              "device.")
        elif age_days > 180:
            check("Security patch level", "FAIL",
                  "Security patch {} is {} days old".format(patch, age_days),
                  8, "medium",
                  remediation="Install the latest system update for this "
                              "device.")
        else:
            check("Security patch level", "PASS",
                  "Security patch {} ({} days old)".format(patch, age_days))
    else:
        check("Security patch level", "UNKNOWN",
              "Security patch level was not readable")

    # Debugging exposure.
    tcp_port = properties.get("adb_tcp_port", "").strip()
    persist_port = properties.get("adb_tcp_port_persist", "").strip()
    exposed = [p for p in (tcp_port, persist_port)
               if p and p not in ("-1", "0")]
    if exposed:
        check("ADB over TCP", "FAIL",
              "ADB TCP port property is set ({}) — the device may accept "
              "network ADB connections".format(", ".join(exposed)),
              20, "high", cwe="CWE-489",
              remediation="Disable ADB over network / wireless debugging "
                          "and clear persist.adb.tcp.port.")
    else:
        check("ADB over TCP", "PASS",
              "No ADB TCP port property is set")
    if _truthy(settings.get("wireless_debugging", "")) is True:
        check("Wireless debugging", "FAIL",
              "Wireless debugging is enabled", 12, "medium",
              remediation="Turn off Wireless debugging in Developer "
                          "options when not in use.")
    elif settings.get("wireless_debugging", ""):
        check("Wireless debugging", "PASS", "Wireless debugging is off")
    else:
        check("Wireless debugging", "UNKNOWN",
              "Wireless debugging state was not readable")
    if _truthy(settings.get("adb_enabled", "")) is True:
        check("USB debugging", "FAIL",
              "USB debugging (ADB) is enabled", 8, "low",
              remediation="Disable USB debugging when you are not "
                          "actively developing or auditing.")
    elif settings.get("adb_enabled", ""):
        check("USB debugging", "PASS", "USB debugging is off")
    else:
        check("USB debugging", "UNKNOWN",
              "USB debugging state was not readable")
    if _truthy(settings.get("developer_options", "")) is True:
        check("Developer options", "FAIL",
              "Developer options are enabled", 5, "low",
              remediation="Turn off Developer options when not in use.")
    elif settings.get("developer_options", ""):
        check("Developer options", "PASS", "Developer options are off")
    else:
        check("Developer options", "UNKNOWN",
              "Developer options state was not readable")
    if _truthy(properties.get("debuggable_build", "")) is True:
        check("Debuggable build", "FAIL",
              "ro.debuggable=1 (userdebug/eng build)", 10, "medium",
              remediation="Use a production (user) build for daily use.")
    if "test-keys" in properties.get("build_tags", ""):
        check("Build signing keys", "FAIL",
              "Build tags contain test-keys", 10, "medium",
              remediation="Use firmware signed with release keys.")

    # Screen lock + encryption + unknown sources.
    lock_state = _truthy(lock_disabled)
    if lock_state is True:
        check("Screen lock", "FAIL",
              "Lock screen is disabled (locksettings get-disabled=true)",
              15, "high",
              remediation="Set a PIN, pattern or password screen lock.")
    elif lock_state is False:
        check("Screen lock", "PASS", "A screen lock is set")
    else:
        check("Screen lock", "UNKNOWN",
              "Screen lock state was not readable without privileges")
    crypto = properties.get("crypto_state", "").lower()
    if crypto == "encrypted":
        check("Storage encryption", "PASS",
              "Storage encryption is on ({})".format(
                  properties.get("crypto_type") or "file-based"))
    elif crypto == "unencrypted":
        check("Storage encryption", "FAIL",
              "Storage is not encrypted", 15, "high",
              remediation="Enable storage encryption in security settings.")
    else:
        check("Storage encryption", "UNKNOWN",
              "Encryption state was not readable")
    if _truthy(settings.get("unknown_sources", "")) is True:
        check("Unknown-source installs", "FAIL",
              "Legacy unknown-source installs are allowed", 8, "medium",
              remediation="Block installs from unknown sources.")
    elif settings.get("unknown_sources", ""):
        check("Unknown-source installs", "PASS",
              "Legacy unknown-source installs are blocked")
    else:
        check("Unknown-source installs", "UNKNOWN",
              "Unknown-source setting was not readable")

    if package_count is not None:
        checks.append({"check": "Installed packages", "status": "PASS",
                       "detail": "{} package(s) installed (count only; "
                                 "names are not stored)".format(package_count),
                       "weight": 0})

    score = max(0, min(100, score))
    unknown_count = sum(1 for c in checks if c["status"] == "UNKNOWN")
    if unknown_count:
        # Incomplete evidence is never a clean bill of health:
        # the score and findings stand, the grade does not.
        grade = verdict = INCONCLUSIVE
    else:
        grade = grade_risk(score)
        verdict = verdict_for_score(score)
    base.update(status="ok", checks=checks, findings=findings,
                score=score, grade=grade, verdict=verdict,
                unknown_count=unknown_count,
                incomplete=bool(unknown_count))
    logger.info("ADB audit for device %s: score %s",
                mask_serial(chosen_serial), score)
    return base
