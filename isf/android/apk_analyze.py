"""APK Security Analysis Engine (defensive, static analysis only).

Inspects an APK file *without executing it*: ZIP integrity, SHA-256,
file inventory, AndroidManifest inspection, permission risk
classification, cryptographic signature verification (v1 JAR and
v2/v3/v3.1 APK Signing Block) and suspicious components.

Both manifest forms are parsed in full: a plain-text
``AndroidManifest.xml`` through the XML parser, and a compiled
binary (AXML) manifest through :mod:`isf.android.axml` — string
pools, namespaces, typed attribute values and the complete
element tree, giving package, version, SDK levels, permissions,
application flags and every declared component with its exported
state and intent filters.
"""

from __future__ import annotations

import hashlib
import logging
import re
import zipfile
from pathlib import Path
from typing import Any, Optional
from xml.etree import ElementTree

from isf.android import grade_risk, verdict_for_score
from isf.android.axml import AXMLError, attribute_value, extract_strings, parse_axml
from isf.android.apk_signature import verify_apk_signature
from isf.android.rat_detect import classify_permission

logger = logging.getLogger("isf")

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
ANDROID_NS_URI = "http://schemas.android.com/apk/res/android"
MAX_APK_SIZE = 500 * 1024 * 1024  # 500 MB sanity cap
MAX_MANIFEST_BYTES = 20 * 1024 * 1024  # decompressed manifest cap
MAX_APK_ENTRIES = 100_000
MAX_TOTAL_UNCOMPRESSED_BYTES = 1 * 1024 * 1024 * 1024  # 1 GB total cap
AXML_MAGIC = b"\x03\x00\x08\x00"
_COMPONENT_TAGS = {
    "activity": "activities",
    "activity-alias": "activities",
    "service": "services",
    "receiver": "receivers",
    "provider": "providers",
}

# Permission -> risk level used for the APK report.
PERMISSION_LEVELS: dict[str, str] = {
    "android.permission.SEND_SMS": "dangerous",
    "android.permission.RECEIVE_SMS": "dangerous",
    "android.permission.READ_SMS": "dangerous",
    "android.permission.CALL_PHONE": "dangerous",
    "android.permission.READ_CALL_LOG": "dangerous",
    "android.permission.RECORD_AUDIO": "dangerous",
    "android.permission.CAMERA": "dangerous",
    "android.permission.ACCESS_FINE_LOCATION": "dangerous",
    "android.permission.ACCESS_BACKGROUND_LOCATION": "dangerous",
    "android.permission.READ_CONTACTS": "dangerous",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "dangerous",
    "android.permission.BIND_DEVICE_ADMIN": "dangerous",
    "android.permission.SYSTEM_ALERT_WINDOW": "dangerous",
    "android.permission.REQUEST_INSTALL_PACKAGES": "dangerous",
    "android.permission.INTERNET": "normal",
    "android.permission.ACCESS_NETWORK_STATE": "normal",
    "android.permission.VIBRATE": "normal",
    "android.permission.WAKE_LOCK": "normal",
    "android.permission.RECEIVE_BOOT_COMPLETED": "normal",
    "android.permission.FOREGROUND_SERVICE": "normal",
}

SUSPICIOUS_FILE_PATTERNS = (
    (r"\.so$", "Native library present"),
    (r"classes2\.dex$", "Multiple DEX files"),
    (r"classes3\.dex$", "Multiple DEX files"),
    (r"\.apk$", "Nested APK file"),
    (r"payload", "File named like a payload"),
)


def sha256_file(path: Path) -> str:
    """Return the SHA-256 hex digest of a file (streamed)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def extract_axml_strings(data: bytes) -> list[str]:
    """Return the string-pool strings of a binary AndroidManifest.

    Supports UTF-8 and UTF-16 string pools. Raises ValueError on
    malformed data.
    """
    return extract_strings(data)


def _empty_manifest() -> dict[str, Any]:
    return {
        "package": "",
        "version_code": None,
        "version_name": "",
        "compile_sdk": "",
        "permissions": [],
        "uses_features": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "components": [],
        "application_label": "",
        "application": {},
        "debuggable": False,
        "allow_backup": None,
        "min_sdk": "",
        "target_sdk": "",
        "binary_manifest": False,
        "attributes_parsed": True,
    }


def _as_bool(value: Any) -> Optional[bool]:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1"):
            return True
        if lowered in ("false", "0"):
            return False
    if isinstance(value, int):
        return value != 0
    return None


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def _component_detail(tag: str, name: str, exported: Optional[bool],
                      intent_filters: list[dict[str, Any]],
                      extra: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    if exported is not None:
        effective: Optional[bool] = exported
    elif tag in ("activity", "activity-alias", "service", "receiver"):
        # Android's default: a component with an intent filter is
        # reachable from other apps unless exported is set.
        effective = bool(intent_filters)
    else:
        effective = None
    detail: dict[str, Any] = {
        "type": tag,
        "name": name,
        "exported": exported,
        "exported_effective": effective,
        "intent_filters": intent_filters,
    }
    if extra:
        detail.update(extra)
    return detail


def _add_component(manifest: dict[str, Any], detail: dict[str, Any]) -> None:
    manifest["components"].append(detail)
    bucket = _COMPONENT_TAGS.get(detail["type"])
    if bucket and detail["name"] not in manifest[bucket]:
        manifest[bucket].append(detail["name"])


def _add_permission(manifest: dict[str, Any], name: str) -> None:
    if name and name not in manifest["permissions"]:
        manifest["permissions"].append(name)


def parse_manifest_xml_text(text: str) -> dict[str, Any]:
    """Parse a plain-text AndroidManifest.xml into a manifest dict.

    Returns package, version, permissions, components (with exported
    flags and intent filters), application flags and SDK levels.
    Raises ValueError on bad XML.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Empty manifest text")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid AndroidManifest XML: {}".format(exc)) from exc
    if root.tag.split("}")[-1] != "manifest":
        raise ValueError("Root element is not <manifest>")

    def attr(elem: Any, name: str) -> Optional[str]:
        value = elem.get(ANDROID_NS + name)
        return value if value is not None else elem.get(name)

    manifest = _empty_manifest()
    manifest["package"] = root.get("package", "")
    version_code = attr(root, "versionCode")
    manifest["version_code"] = int(version_code) if version_code and version_code.lstrip("-").isdigit() else None
    manifest["version_name"] = attr(root, "versionName") or ""
    manifest["compile_sdk"] = attr(root, "compileSdkVersion") or ""
    for child in root:
        tag = child.tag.split("}")[-1]
        if tag in ("uses-permission", "uses-permission-sdk-23"):
            _add_permission(manifest, attr(child, "name") or "")
        elif tag == "uses-feature":
            feature = attr(child, "name") or ""
            if feature and feature not in manifest["uses_features"]:
                manifest["uses_features"].append(feature)
        elif tag == "uses-sdk":
            manifest["min_sdk"] = attr(child, "minSdkVersion") or ""
            manifest["target_sdk"] = attr(child, "targetSdkVersion") or ""
        elif tag == "application":
            manifest["application_label"] = attr(child, "label") or ""
            manifest["debuggable"] = _as_bool(attr(child, "debuggable")) is True
            manifest["allow_backup"] = _as_bool(attr(child, "allowBackup"))
            manifest["application"] = {
                "label": manifest["application_label"],
                "name": attr(child, "name") or "",
                "debuggable": manifest["debuggable"],
                "allow_backup": manifest["allow_backup"],
                "uses_cleartext_traffic": _as_bool(attr(child, "usesCleartextTraffic")),
                "network_security_config": attr(child, "networkSecurityConfig") or "",
                "extract_native_libs": _as_bool(attr(child, "extractNativeLibs")),
            }
            for comp in child:
                ctag = comp.tag.split("}")[-1]
                if ctag not in _COMPONENT_TAGS:
                    continue
                name = attr(comp, "name") or ""
                if not name:
                    continue
                filters = []
                for sub in comp:
                    if sub.tag.split("}")[-1] != "intent-filter":
                        continue
                    filters.append({
                        "actions": [attr(a, "name") or "" for a in sub
                                    if a.tag.split("}")[-1] == "action"],
                        "categories": [attr(c, "name") or "" for c in sub
                                       if c.tag.split("}")[-1] == "category"],
                    })
                extra = {}
                if ctag == "provider":
                    extra["authorities"] = attr(comp, "authorities") or ""
                if attr(comp, "permission"):
                    extra["permission"] = attr(comp, "permission")
                _add_component(manifest, _component_detail(
                    ctag, name, _as_bool(attr(comp, "exported")), filters, extra))
    return manifest


def parse_binary_manifest(data: bytes) -> dict[str, Any]:
    """Parse a compiled binary AndroidManifest.xml (AXML) in full.

    Returns the same manifest dict shape as
    :func:`parse_manifest_xml_text`, with ``binary_manifest`` set.
    Raises ValueError on malformed binary XML or a root element
    that is not ``<manifest>``.
    """
    document = parse_axml(data)
    root = document["root"]
    if root["name"] != "manifest":
        raise ValueError("Root element is not <manifest>")

    def attr(elem: dict[str, Any], name: str) -> Any:
        return attribute_value(elem, name, ANDROID_NS_URI)

    manifest = _empty_manifest()
    manifest["binary_manifest"] = True
    manifest["package"] = _as_text(attr(root, "package"))
    version_code = attr(root, "versionCode")
    manifest["version_code"] = version_code if isinstance(version_code, int) and not isinstance(version_code, bool) else None
    manifest["version_name"] = _as_text(attr(root, "versionName"))
    manifest["compile_sdk"] = _as_text(attr(root, "compileSdkVersion"))
    for child in root["children"]:
        tag = child["name"]
        if tag in ("uses-permission", "uses-permission-sdk-23"):
            _add_permission(manifest, _as_text(attr(child, "name")))
        elif tag == "uses-feature":
            feature = _as_text(attr(child, "name"))
            if feature and feature not in manifest["uses_features"]:
                manifest["uses_features"].append(feature)
        elif tag == "uses-sdk":
            manifest["min_sdk"] = _as_text(attr(child, "minSdkVersion"))
            manifest["target_sdk"] = _as_text(attr(child, "targetSdkVersion"))
        elif tag == "application":
            manifest["application_label"] = _as_text(attr(child, "label"))
            manifest["debuggable"] = _as_bool(attr(child, "debuggable")) is True
            manifest["allow_backup"] = _as_bool(attr(child, "allowBackup"))
            manifest["application"] = {
                "label": manifest["application_label"],
                "name": _as_text(attr(child, "name")),
                "debuggable": manifest["debuggable"],
                "allow_backup": manifest["allow_backup"],
                "uses_cleartext_traffic": _as_bool(attr(child, "usesCleartextTraffic")),
                "network_security_config": _as_text(attr(child, "networkSecurityConfig")),
                "extract_native_libs": _as_bool(attr(child, "extractNativeLibs")),
            }
            for comp in child["children"]:
                ctag = comp["name"]
                if ctag not in _COMPONENT_TAGS:
                    continue
                name = _as_text(attr(comp, "name"))
                if not name:
                    continue
                filters = []
                for sub in comp["children"]:
                    if sub["name"] != "intent-filter":
                        continue
                    filters.append({
                        "actions": [_as_text(attr(a, "name")) for a in sub["children"]
                                    if a["name"] == "action"],
                        "categories": [_as_text(attr(c, "name")) for c in sub["children"]
                                       if c["name"] == "category"],
                    })
                extra = {}
                if ctag == "provider":
                    extra["authorities"] = _as_text(attr(comp, "authorities"))
                if attr(comp, "permission"):
                    extra["permission"] = _as_text(attr(comp, "permission"))
                _add_component(manifest, _component_detail(
                    ctag, name, _as_bool(attr(comp, "exported")), filters, extra))
    return manifest


def manifest_from_axml_strings(strings: list[str]) -> dict[str, Any]:
    """Classify a bare list of manifest strings into a manifest dict.

    Kept for callers that already hold extracted strings; APK
    analysis itself parses the binary manifest in full through
    :func:`parse_binary_manifest`.
    """
    manifest = _empty_manifest()
    manifest["binary_manifest"] = True
    manifest["attributes_parsed"] = False
    pkg_re = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")

    def _looks_like_component(value: str, suffix: str) -> bool:
        # Suffix match on the last name segment only: a substring
        # test misclassifies names like "ServiceHelper".
        return value.rsplit(".", 1)[-1].endswith(suffix)

    for value in strings:
        if value.startswith("android.permission."):
            _add_permission(manifest, value)
        elif _looks_like_component(value, "Service"):
            if value not in manifest["services"]:
                manifest["services"].append(value)
        elif _looks_like_component(value, "Receiver"):
            if value not in manifest["receivers"]:
                manifest["receivers"].append(value)
        elif _looks_like_component(value, "Activity"):
            if value not in manifest["activities"]:
                manifest["activities"].append(value)
        elif not manifest["package"] and pkg_re.match(value) and "permission" not in value:
            manifest["package"] = value
    return manifest


def classify_permissions(permissions: list[str]) -> dict[str, Any]:
    """Classify permissions into dangerous/normal/other with a score."""
    dangerous: list[str] = []
    normal: list[str] = []
    other: list[str] = []
    for perm in permissions:
        level = PERMISSION_LEVELS.get(perm)
        if level == "dangerous":
            dangerous.append(perm)
        elif level == "normal":
            normal.append(perm)
        else:
            # Unlisted permissions: use the RAT engine weight as a guide.
            weight = classify_permission(perm)["weight"]
            if weight >= 10:
                dangerous.append(perm)
            else:
                other.append(perm)
    return {
        "dangerous": dangerous,
        "normal": normal,
        "other": other,
        "dangerous_count": len(dangerous),
    }


def analyze_apk(apk_path: str | Path) -> dict[str, Any]:
    """Analyse an APK file without executing it (pure file analysis).

    Returns file metadata (size, SHA-256), ZIP integrity, the file
    inventory, the fully parsed manifest (plain XML or binary AXML),
    permission classification, signature verification results with
    signer certificates, a risk score
    and findings.
    Raises FileNotFoundError / ValueError for missing or bad input.
    """
    path = Path(apk_path)
    if not str(apk_path):
        raise ValueError("No APK path given")
    if not path.exists():
        raise FileNotFoundError("APK not found: {}".format(path))
    if not path.is_file():
        raise ValueError("APK path is not a file: {}".format(path))
    size = path.stat().st_size
    if size == 0:
        raise ValueError("APK file is empty: {}".format(path))
    if size > MAX_APK_SIZE:
        raise ValueError("APK file exceeds the 500 MB limit: {}".format(path))
    if path.suffix.lower() not in (".apk", ".zip"):
        raise ValueError("Not an APK file (expected .apk): {}".format(path))

    result: dict[str, Any] = {
        "path": str(path),
        "file_name": path.name,
        "size_bytes": size,
        "sha256": sha256_file(path),
        "zip_ok": False,
        "manifest": None,
        "manifest_source": "missing",
        "files": [],
        "dex_count": 0,
        "native_libs": [],
        "cert_files": [],
        "findings": [],
        "score": 0,
    }
    findings: list[dict[str, Any]] = result["findings"]
    score = 0
    try:
        with zipfile.ZipFile(path, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_APK_ENTRIES:
                raise ValueError(
                    "APK has {} entries, over the {}-entry limit".format(
                        len(infos), MAX_APK_ENTRIES))
            if sum(info.file_size for info in infos) > MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError(
                    "APK decompresses over the {}-byte limit "
                    "(possible ZIP bomb)".format(MAX_TOTAL_UNCOMPRESSED_BYTES))
            bad = zf.testzip()
            if bad is not None:
                findings.append({"type": "integrity", "detail": "Corrupt entry in APK: {}".format(bad), "weight": 25})
                score += 25
            else:
                result["zip_ok"] = True
            names = zf.namelist()
            result["files"] = names
            result["dex_count"] = sum(1 for n in names if re.search(r"classes\d*\.dex$", n))
            result["native_libs"] = [n for n in names if n.endswith(".so")]
            result["cert_files"] = [n for n in names if n.startswith("META-INF/") and n.rsplit(".", 1)[-1].upper() in ("RSA", "DSA", "EC", "SF")]
            for name in names:
                for pattern, label in SUSPICIOUS_FILE_PATTERNS:
                    if re.search(pattern, name):
                        findings.append({"type": "file", "detail": "{}: {}".format(label, name), "weight": 5})
                        score += 5
                        break
            manifest_bytes = None
            manifest_oversized = False
            if "AndroidManifest.xml" in names:
                info = zf.getinfo("AndroidManifest.xml")
                if info.file_size > MAX_MANIFEST_BYTES:
                    manifest_oversized = True
                else:
                    manifest_bytes = zf.read("AndroidManifest.xml")
            if manifest_oversized:
                result["manifest_source"] = "unreadable"
                findings.append({"type": "manifest", "detail": "AndroidManifest.xml exceeds the {}-byte parse limit and was not parsed".format(MAX_MANIFEST_BYTES), "weight": 20})
                score += 20
            elif manifest_bytes is None:
                findings.append({"type": "manifest", "detail": "AndroidManifest.xml missing from APK", "weight": 30})
                score += 30
            elif manifest_bytes[:4] == AXML_MAGIC:
                try:
                    result["manifest"] = parse_binary_manifest(manifest_bytes)
                    result["manifest_source"] = "binary-axml"
                    findings.append({"type": "manifest", "detail": "Binary AndroidManifest parsed in full: {} permission(s), {} component(s)".format(
                        len(result["manifest"]["permissions"]),
                        len(result["manifest"]["components"])), "weight": 0})
                except (AXMLError, ValueError) as exc:
                    result["manifest_source"] = "unreadable"
                    findings.append({"type": "manifest", "detail": "Manifest could not be parsed: {}".format(exc), "weight": 20})
                    score += 20
            else:
                try:
                    text = manifest_bytes.decode("utf-8")
                    result["manifest"] = parse_manifest_xml_text(text)
                    result["manifest_source"] = "plain-xml"
                except (UnicodeDecodeError, ValueError) as exc:
                    result["manifest_source"] = "unreadable"
                    findings.append({"type": "manifest", "detail": "Manifest could not be parsed: {}".format(exc), "weight": 20})
                    score += 20
    except zipfile.BadZipFile as exc:
        raise ValueError("Not a valid APK/ZIP file: {}".format(exc)) from exc

    manifest = result["manifest"]
    if manifest:
        classified = classify_permissions(manifest.get("permissions", []))
        result["permission_classification"] = classified
        dangerous = classified["dangerous_count"]
        score += min(dangerous * 8, 40)
        if dangerous:
            findings.append({"type": "permissions", "detail": "{} dangerous permission(s): {}".format(dangerous, ", ".join(classified["dangerous"][:6])), "weight": min(dangerous * 8, 40)})
        if manifest.get("debuggable"):
            score += 10
            findings.append({"type": "manifest", "detail": "App is debuggable (android:debuggable=true)", "weight": 10})
        if manifest.get("allow_backup") is True:
            score += 5
            findings.append({"type": "manifest", "detail": "App allows backup (android:allowBackup=true)", "weight": 5})
        target = manifest.get("target_sdk", "")
        if target and target.isdigit() and int(target) < 30:
            score += 8
            findings.append({"type": "manifest", "detail": "Old target SDK ({}): missing modern protections".format(target), "weight": 8})
        exported = [c for c in manifest.get("components", [])
                    if c.get("exported_effective") is True]
        if exported:
            findings.append({"type": "manifest", "detail": "{} exported component(s): {}".format(
                len(exported), ", ".join(c["name"] for c in exported[:6])), "weight": 0})
        if (manifest.get("application") or {}).get("uses_cleartext_traffic") is True:
            score += 5
            findings.append({"type": "manifest", "detail": "App allows cleartext traffic (android:usesCleartextTraffic=true)", "weight": 5})
        if result["dex_count"] > 1:
            score += 5
            findings.append({"type": "file", "detail": "Multiple DEX files ({})".format(result["dex_count"]), "weight": 5})
    signature = verify_apk_signature(path)
    result["signature"] = signature
    scheme_text = ", ".join(
        "{} {}".format(name.upper().replace("_", "."),
                       scheme["status"])
        for name, scheme in signature["schemes"].items()
        if scheme["present"]) or "no signature scheme"
    if signature["status"] == "VERIFIED":
        findings.append({"type": "certificate", "detail": "APK signature VERIFIED ({}); signer SHA-256: {}".format(
            scheme_text,
            ", ".join(c["fingerprint_sha256"] for c in signature["signers"])), "weight": 0})
    elif signature["status"] == "FAILED":
        score += 25
        reasons = "; ".join(
            "{}: {}".format(name.upper().replace("_", "."), scheme["reason"])
            for name, scheme in signature["schemes"].items()
            if scheme["present"] and scheme["status"] == "FAILED")
        findings.append({"type": "certificate", "detail": "APK signature verification FAILED ({})".format(reasons), "weight": 25})
    else:
        score += 10
        findings.append({"type": "certificate", "detail": "APK is unsigned (no v1/v2/v3 signature scheme)", "weight": 10})
    for cert in signature["signers"]:
        if cert["expired"]:
            score += 5
            findings.append({"type": "certificate", "detail": "Signer certificate expired on {}: {}".format(cert["not_after"][:10], cert["subject"]), "weight": 5})
        elif cert["not_yet_valid"]:
            score += 5
            findings.append({"type": "certificate", "detail": "Signer certificate is not valid before {}: {}".format(cert["not_before"][:10], cert["subject"]), "weight": 5})

    score = max(0, min(100, score))
    result["score"] = score
    result["grade"] = grade_risk(score)
    result["verdict"] = verdict_for_score(score)
    logger.info("APK analysis scored %s/100 for %s", score, path.name)
    return result
