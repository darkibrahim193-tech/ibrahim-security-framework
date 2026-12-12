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
import zlib
from pathlib import Path
from typing import Any, Optional
from xml.etree import ElementTree

from isf.android import grade_risk, verdict_for_score
from isf.android.axml import AXMLError, attribute_value, extract_strings, parse_axml
from isf.android.apk_signature import verify_apk_signature
from isf.android.rat_detect import classify_permission
from isf.core.report import make_finding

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


_DATA_ATTRS = ("scheme", "host", "port", "path", "pathPrefix",
               "pathPattern", "pathAdvancedPattern", "mimeType")
_DATA_KEYS = {"pathPrefix": "path_prefix", "pathPattern": "path_pattern",
              "pathAdvancedPattern": "path_advanced_pattern",
              "mimeType": "mime_type"}


def _data_entry(values: dict[str, Any]) -> dict[str, str]:
    entry = {}
    for attr_name in _DATA_ATTRS:
        value = _as_text(values.get(attr_name))
        if value:
            entry[_DATA_KEYS.get(attr_name, attr_name)] = value
    return entry


def _component_extras(values: dict[str, Any],
                      meta_data: list[str]) -> dict[str, Any]:
    """Protection / provider / admin signals for one component."""
    extra: dict[str, Any] = {}
    for attr_name, key in (("permission", "permission"),
                           ("readPermission", "read_permission"),
                           ("writePermission", "write_permission"),
                           ("authorities", "authorities"),
                           ("targetActivity", "target_activity")):
        value = _as_text(values.get(attr_name))
        if value:
            extra[key] = value
    grant = _as_bool(values.get("grantUriPermissions"))
    if grant is not None:
        extra["grant_uri_permissions"] = grant
    enabled = _as_bool(values.get("enabled"))
    if enabled is not None:
        extra["enabled"] = enabled
    if meta_data:
        extra["meta_data"] = meta_data
    if "android.app.device_admin" in meta_data:
        extra["device_admin"] = True
    if "android.accessibilityservice" in meta_data:
        extra["accessibility_service"] = True
    return extra


def parse_manifest_xml_text(text: str) -> dict[str, Any]:
    """Parse a plain-text AndroidManifest.xml into a manifest dict.

    Returns package, version, permissions, components (with exported
    flags and intent filters), application flags and SDK levels.
    Raises ValueError on bad XML.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Empty manifest text")
    # Phase 6 audit: a real AndroidManifest never needs a DOCTYPE.
    # Refusing it closes XML entity-expansion ("billion laughs")
    # against the parser before any parsing happens.
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError(
            "Manifest XML with DOCTYPE/ENTITY declarations is refused")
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
                "request_legacy_external_storage": _as_bool(
                    attr(child, "requestLegacyExternalStorage")),
                "test_only": _as_bool(attr(child, "testOnly")),
            }
            for comp in child:
                ctag = comp.tag.split("}")[-1]
                if ctag not in _COMPONENT_TAGS:
                    continue
                name = attr(comp, "name") or ""
                if not name:
                    continue
                filters = []
                meta_data = []
                for sub in comp:
                    stag = sub.tag.split("}")[-1]
                    if stag == "meta-data":
                        meta_name = attr(sub, "name") or ""
                        if meta_name:
                            meta_data.append(meta_name)
                        continue
                    if stag != "intent-filter":
                        continue
                    filters.append({
                        "actions": [attr(a, "name") or "" for a in sub
                                    if a.tag.split("}")[-1] == "action"],
                        "categories": [attr(c, "name") or "" for c in sub
                                       if c.tag.split("}")[-1] == "category"],
                        "data": [_data_entry({a: attr(d, a) for a in _DATA_ATTRS})
                                 for d in sub
                                 if d.tag.split("}")[-1] == "data"],
                        "auto_verify": _as_bool(attr(sub, "autoVerify")),
                    })
                values = {a: attr(comp, a) for a in (
                    "permission", "readPermission", "writePermission",
                    "authorities", "targetActivity", "grantUriPermissions",
                    "enabled")}
                extra = _component_extras(values, meta_data)
                if ctag == "provider" and "authorities" not in extra:
                    extra["authorities"] = ""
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
                "request_legacy_external_storage": _as_bool(
                    attr(child, "requestLegacyExternalStorage")),
                "test_only": _as_bool(attr(child, "testOnly")),
            }
            for comp in child["children"]:
                ctag = comp["name"]
                if ctag not in _COMPONENT_TAGS:
                    continue
                name = _as_text(attr(comp, "name"))
                if not name:
                    continue
                filters = []
                meta_data = []
                for sub in comp["children"]:
                    if sub["name"] == "meta-data":
                        meta_name = _as_text(attr(sub, "name"))
                        if meta_name:
                            meta_data.append(meta_name)
                        continue
                    if sub["name"] != "intent-filter":
                        continue
                    filters.append({
                        "actions": [_as_text(attr(a, "name")) for a in sub["children"]
                                    if a["name"] == "action"],
                        "categories": [_as_text(attr(c, "name")) for c in sub["children"]
                                       if c["name"] == "category"],
                        "data": [_data_entry({a: attr(d, a) for a in _DATA_ATTRS})
                                 for d in sub["children"]
                                 if d["name"] == "data"],
                        "auto_verify": _as_bool(attr(sub, "autoVerify")),
                    })
                values = {a: attr(comp, a) for a in (
                    "permission", "readPermission", "writePermission",
                    "authorities", "targetActivity", "grantUriPermissions",
                    "enabled")}
                extra = _component_extras(values, meta_data)
                if ctag == "provider" and "authorities" not in extra:
                    extra["authorities"] = ""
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


# Dangerous permission combinations (Phase 3). Each entry:
# (title, required-any groups, severity, confidence, remediation).
# A combination is a review candidate, never proof of malware.
_PERMISSION_COMBINATIONS = (
    ("Accessibility service with overlay capability",
     (("android.permission.BIND_ACCESSIBILITY_SERVICE",),
      ("android.permission.SYSTEM_ALERT_WINDOW",)), "high", 60,
     "Confirm the app genuinely needs both accessibility and overlay; "
     "this pair can observe and draw over other apps."),
    ("SMS access with internet access",
     (("android.permission.READ_SMS", "android.permission.RECEIVE_SMS",
       "android.permission.SEND_SMS"),
      ("android.permission.INTERNET",)), "high", 55,
     "Confirm SMS data cannot leave the device; review why both SMS "
     "and network access are required."),
    ("Device-admin capability",
     (("android.permission.BIND_DEVICE_ADMIN",),), "medium", 60,
     "Device-admin apps can enforce lock/wipe policy; confirm the "
     "publisher and the admin policies requested."),
    ("Package installation with internet access",
     (("android.permission.REQUEST_INSTALL_PACKAGES",),
      ("android.permission.INTERNET",)), "high", 55,
     "Confirm downloaded packages are signature-checked before "
     "installation prompts are shown."),
    ("Background location with internet access",
     (("android.permission.ACCESS_BACKGROUND_LOCATION",),
      ("android.permission.INTERNET",)), "medium", 50,
     "Confirm background location collection is disclosed and "
     "necessary."),
    ("Contacts or call-log access with internet access",
     (("android.permission.READ_CONTACTS",
       "android.permission.READ_CALL_LOG"),
      ("android.permission.INTERNET",)), "medium", 45,
     "Confirm contacts/call data cannot be uploaded without consent."),
    ("Microphone or camera with internet access",
     (("android.permission.RECORD_AUDIO", "android.permission.CAMERA"),
      ("android.permission.INTERNET",)), "medium", 40,
     "Confirm recording only happens with visible user action."),
    ("All-packages visibility with internet access",
     (("android.permission.QUERY_ALL_PACKAGES",),
      ("android.permission.INTERNET",)), "low", 45,
     "Confirm the app needs visibility of every installed package."),
)


def _deep_link_text(entry: dict[str, str]) -> str:
    scheme = entry.get("scheme", "")
    host = entry.get("host", "")
    path = (entry.get("path") or entry.get("path_prefix")
            or entry.get("path_pattern")
            or entry.get("path_advanced_pattern") or "")
    if scheme and host:
        return "{}://{}{}".format(scheme, host, path)
    if scheme:
        return "{}:{}".format(scheme, path)
    return host + path


def analyze_manifest_deep(manifest: dict[str, Any]) -> dict[str, Any]:
    """Deep manifest inventory + unified-schema findings (Phase 3).

    Exported components with their permission protection, browsable
    deep links, provider authorities, application flags and
    dangerous permission combinations.  Pure function over a parsed
    manifest dict; combinations are candidates with confidence,
    never presented as proof of malware.
    """
    permissions = set(manifest.get("permissions", []) or [])
    components = manifest.get("components", []) or []
    application = manifest.get("application", {}) or {}
    target_sdk = manifest.get("target_sdk", "")
    target_int = int(target_sdk) if str(target_sdk).isdigit() else None

    exported: list[dict[str, Any]] = []
    deep_links: list[dict[str, Any]] = []
    providers: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    for comp in components:
        effective = comp.get("exported_effective")
        if comp.get("type") == "provider" and effective is None:
            # Providers default to exported only on very old targets.
            effective = bool(target_int is not None and target_int <= 16)
        protection = (comp.get("permission") or comp.get("read_permission")
                      or comp.get("write_permission") or "")
        if comp.get("type") == "provider":
            providers.append({
                "name": comp.get("name", ""),
                "authorities": comp.get("authorities", ""),
                "exported_effective": effective,
                "grant_uri_permissions": comp.get("grant_uri_permissions"),
                "read_permission": comp.get("read_permission", ""),
                "write_permission": comp.get("write_permission", ""),
            })
            if effective is True and not protection:
                findings.append(make_finding(
                    "Exported content provider without permission protection",
                    severity="high", confidence=80,
                    evidence="Provider {} (authorities: {}) is exported "
                             "with no read/write permission".format(
                                 comp.get("name", ""),
                                 comp.get("authorities", "") or "-"),
                    remediation="Set android:exported=false or protect the "
                                "provider with signature-level permissions.",
                    cwe="CWE-862", status="configuration"))
            if comp.get("grant_uri_permissions") is True:
                findings.append(make_finding(
                    "Content provider grants URI permissions",
                    severity="low", confidence=70,
                    evidence="Provider {} sets "
                             "android:grantUriPermissions=true".format(
                                 comp.get("name", "")),
                    remediation="Confirm granted URIs are scoped and "
                                "time-limited.",
                    cwe="CWE-862", status="configuration"))
        if effective is True:
            exported.append({
                "type": comp.get("type", ""),
                "name": comp.get("name", ""),
                "exported": comp.get("exported"),
                "permission_protection": protection,
                "intent_filter_count": len(comp.get("intent_filters", [])),
            })
            if not protection and comp.get("type") != "provider":
                findings.append(make_finding(
                    "Exported {} without permission protection".format(
                        comp.get("type", "component")),
                    severity="medium", confidence=75,
                    evidence="{} {} is reachable from other apps with no "
                             "android:permission guard".format(
                                 comp.get("type", "component"),
                                 comp.get("name", "")),
                    remediation="Set android:exported=false, or guard the "
                                "component with a signature-level "
                                "permission and validate caller input.",
                    cwe="CWE-862", status="configuration"))
        for intent_filter in comp.get("intent_filters", []) or []:
            actions = intent_filter.get("actions", []) or []
            categories = intent_filter.get("categories", []) or []
            browsable = ("android.intent.action.VIEW" in actions
                         and "android.intent.category.BROWSABLE" in categories)
            for entry in intent_filter.get("data", []) or []:
                if not entry:
                    continue
                link = {
                    "component": comp.get("name", ""),
                    "uri_pattern": _deep_link_text(entry),
                    "scheme": entry.get("scheme", ""),
                    "host": entry.get("host", ""),
                    "browsable": browsable,
                    "auto_verify": intent_filter.get("auto_verify"),
                }
                deep_links.append(link)
                if browsable and entry.get("scheme") == "http":
                    findings.append(make_finding(
                        "Browsable deep link over cleartext HTTP",
                        severity="medium", confidence=70,
                        evidence="{} handles {}".format(
                            comp.get("name", ""), link["uri_pattern"]),
                        remediation="Use verified HTTPS App Links "
                                    "(autoVerify) for browsable links.",
                        cwe="CWE-319", status="configuration"))
                elif (browsable and entry.get("scheme") not in ("https", "")
                      and intent_filter.get("auto_verify") is not True):
                    findings.append(make_finding(
                        "Browsable custom-scheme deep link",
                        severity="low", confidence=55,
                        evidence="{} handles {} without autoVerify; any "
                                 "app or web page can invoke it".format(
                                     comp.get("name", ""),
                                     link["uri_pattern"]),
                        remediation="Validate all deep-link parameters as "
                                    "untrusted input; prefer verified "
                                    "HTTPS App Links.",
                        cwe="CWE-20", status="potential_candidate"))

    flags = {
        "debuggable": bool(manifest.get("debuggable")),
        "allow_backup": manifest.get("allow_backup"),
        "uses_cleartext_traffic": application.get("uses_cleartext_traffic"),
        "network_security_config": application.get(
            "network_security_config", ""),
        "request_legacy_external_storage": application.get(
            "request_legacy_external_storage"),
        "extract_native_libs": application.get("extract_native_libs"),
        "test_only": application.get("test_only"),
    }
    if flags["request_legacy_external_storage"] is True:
        findings.append(make_finding(
            "Legacy external storage requested",
            severity="low", confidence=80,
            evidence="android:requestLegacyExternalStorage=true opts out "
                     "of scoped storage",
            remediation="Migrate to scoped storage / MediaStore APIs.",
            cwe="CWE-552", status="configuration"))
    if flags["test_only"] is True:
        findings.append(make_finding(
            "Test-only application flag set",
            severity="low", confidence=85,
            evidence="android:testOnly=true",
            remediation="Remove testOnly from release builds.",
            status="configuration"))
    if (flags["uses_cleartext_traffic"] is None
            and not flags["network_security_config"]
            and target_int is not None and target_int < 28
            and "android.permission.INTERNET" in permissions):
        findings.append(make_finding(
            "Cleartext traffic allowed by old target SDK default",
            severity="low", confidence=60,
            evidence="targetSdk {} predates the cleartext-off default "
                     "and no network security config is declared".format(
                         target_int),
            remediation="Raise targetSdk and declare a network security "
                        "config that blocks cleartext.",
            cwe="CWE-319", status="configuration"))

    combinations: list[dict[str, Any]] = []
    for title, groups, severity, confidence, remediation in \
            _PERMISSION_COMBINATIONS:
        matched: list[str] = []
        for group in groups:
            hit = [p for p in group if p in permissions]
            if not hit:
                matched = []
                break
            matched.extend(hit)
        if matched:
            combinations.append({"title": title, "permissions": matched})
            findings.append(make_finding(
                title, severity=severity, confidence=confidence,
                evidence="Permissions present: {}".format(
                    ", ".join(matched)),
                remediation=remediation, status="potential_candidate"))
    # Device-admin / accessibility component signals strengthen review.
    for comp in components:
        if comp.get("device_admin"):
            findings.append(make_finding(
                "Device-admin receiver declared",
                severity="medium", confidence=85,
                evidence="{} declares android.app.device_admin "
                         "meta-data".format(comp.get("name", "")),
                remediation="Confirm the requested admin policies match "
                            "the app's stated purpose.",
                status="potential_candidate"))
        if comp.get("accessibility_service"):
            findings.append(make_finding(
                "Accessibility service declared",
                severity="medium", confidence=85,
                evidence="{} declares android.accessibilityservice "
                         "meta-data".format(comp.get("name", "")),
                remediation="Confirm accessibility use is disclosed and "
                            "limited to its stated purpose.",
                status="potential_candidate"))

    return {
        "exported_components": exported,
        "exported_count": len(exported),
        "unprotected_exported_count": sum(
            1 for item in exported if not item["permission_protection"]),
        "deep_links": deep_links,
        "browsable_deep_link_count": sum(
            1 for link in deep_links if link["browsable"]),
        "providers": providers,
        "application_flags": flags,
        "permission_combinations": combinations,
        "findings": findings,
    }


def _read_entry_capped(zf: zipfile.ZipFile, info: zipfile.ZipInfo,
                       cap: int) -> bytes:
    """Stream one entry under a hard cap (declared size checked
    first, cap enforced again while reading)."""
    if info.file_size > cap:
        raise ValueError("entry exceeds the {}-byte cap".format(cap))
    chunks: list[bytes] = []
    total = 0
    with zf.open(info) as handle:
        while True:
            chunk = handle.read(min(1024 * 1024, cap + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                raise ValueError("entry exceeds the {}-byte cap".format(cap))
            chunks.append(chunk)
    return b"".join(chunks)


def _check_zip_integrity_capped(zf: zipfile.ZipFile,
                                infos: list[zipfile.ZipInfo]) -> Optional[str]:
    """Opt-in full integrity pass, streamed under the total cap.

    Returns the first corrupt entry name, or None.  Reading each
    entry to its end makes zipfile verify its CRC; the running
    total is capped while reading, never after allocation.
    """
    total = 0
    for info in infos:
        if info.is_dir():
            continue
        try:
            with zf.open(info) as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    total += len(chunk)
                    if total > MAX_TOTAL_UNCOMPRESSED_BYTES:
                        return info.filename
        except (zipfile.BadZipFile, zlib.error, EOFError, OSError,
                RuntimeError, NotImplementedError):
            return info.filename
    return None


def analyze_apk(apk_path: str | Path,
                verify_zip_integrity: bool = False) -> dict[str, Any]:
    """Analyse an APK file without executing it (pure file analysis).

    Returns file metadata (size, SHA-256), ZIP integrity, the file
    inventory, the fully parsed manifest (plain XML or binary AXML),
    permission classification, signature verification results with
    signer certificates, a risk score
    and findings.
    Raises FileNotFoundError / ValueError for missing or bad input.
    Full ZIP integrity inflation is opt-in
    (``verify_zip_integrity=True``); by default the archive
    structure is checked without decompressing every entry, and
    signature verification streams only the entries it digests.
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
        "zip_integrity_checked": bool(verify_zip_integrity),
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
            if verify_zip_integrity:
                bad = _check_zip_integrity_capped(zf, infos)
                if bad is not None:
                    findings.append({"type": "integrity", "detail": "Corrupt entry in APK: {}".format(bad), "weight": 25})
                    score += 25
                else:
                    result["zip_ok"] = True
            else:
                # Structure (central directory) is readable and
                # within caps; entries are not inflated here.
                result["zip_ok"] = True
            names = zf.namelist()
            result["files"] = names
            if len(set(names)) != len(names):
                duplicates = sorted({n for n in names
                                       if names.count(n) > 1})
                findings.append({"type": "integrity", "detail": "Duplicate ZIP entr{} in APK: {}".format(
                    "y" if len(duplicates) == 1 else "ies",
                    ", ".join(duplicates[:6])), "weight": 25})
                score += 25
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
            manifest_infos = [i for i in infos
                              if i.filename == "AndroidManifest.xml"]
            if len(manifest_infos) > 1:
                manifest_oversized = True
                result["manifest_source"] = "unreadable"
                findings.append({"type": "manifest", "detail": "Duplicate AndroidManifest.xml entries; manifest was not parsed", "weight": 20})
                score += 20
            elif manifest_infos:
                info = manifest_infos[0]
                if info.file_size > MAX_MANIFEST_BYTES:
                    manifest_oversized = True
                else:
                    try:
                        manifest_bytes = _read_entry_capped(
                            zf, info, MAX_MANIFEST_BYTES)
                    except (ValueError, zipfile.BadZipFile, zlib.error,
                            EOFError, OSError, RuntimeError,
                            NotImplementedError) as exc:
                        manifest_oversized = True
                        result["manifest_source"] = "unreadable"
                        findings.append({"type": "manifest", "detail": "Manifest could not be read: {}".format(exc), "weight": 20})
                        score += 20
            if manifest_oversized:
                if result["manifest_source"] != "unreadable":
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
    except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError,
            NotImplementedError) as exc:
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
        deep = analyze_manifest_deep(manifest)
        result["manifest_deep"] = deep
        result["findings_unified"] = list(deep["findings"])
        unprotected = deep["unprotected_exported_count"]
        if unprotected:
            weight = min(unprotected * 2, 10)
            score += weight
            findings.append({"type": "manifest", "detail": "{} exported component(s) without permission protection".format(unprotected), "weight": weight})
        if deep["browsable_deep_link_count"]:
            findings.append({"type": "manifest", "detail": "{} browsable deep link(s): {}".format(
                deep["browsable_deep_link_count"],
                ", ".join(link["uri_pattern"] for link in deep["deep_links"]
                          if link["browsable"])[:160]), "weight": 0})
        for combo in deep["permission_combinations"]:
            findings.append({"type": "permissions", "detail": "Permission combination candidate: {} ({})".format(
                combo["title"], ", ".join(combo["permissions"])), "weight": 0})
        if deep["application_flags"].get(
                "request_legacy_external_storage") is True:
            score += 5
            findings.append({"type": "manifest", "detail": "App requests legacy external storage (android:requestLegacyExternalStorage=true)", "weight": 5})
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
    elif signature["status"] == "WEAK":
        score += 15
        reasons = "; ".join(
            "{}: {}".format(name.upper().replace("_", "."), scheme["reason"])
            for name, scheme in signature["schemes"].items()
            if scheme["present"] and scheme["status"] == "WEAK")
        findings.append({"type": "certificate", "detail": "APK signature WEAK ({}): {}".format(scheme_text, reasons), "weight": 15})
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
        if cert.get("is_debug_certificate"):
            score += 10
            findings.append({"type": "certificate", "detail": "Signed with the well-known Android debug certificate ({}): debug builds must not ship to users".format(cert["subject"]), "weight": 10})
        if cert.get("weak_signature_algorithm"):
            score += 5
            findings.append({"type": "certificate", "detail": "Signer certificate uses a weak signature algorithm ({}): {}".format(cert.get("signature_algorithm"), cert["subject"]), "weight": 5})
        key_bits = cert.get("key_size_bits")
        if (cert.get("public_key_algorithm") == "RSA"
                and isinstance(key_bits, int) and key_bits < 2048):
            score += 5
            findings.append({"type": "certificate", "detail": "Signer RSA key is {}-bit (below the 2048-bit baseline): {}".format(key_bits, cert["subject"]), "weight": 5})
    if signature.get("signer_count", 0) > 1:
        findings.append({"type": "certificate", "detail": "APK has {} signers: {}".format(
            signature["signer_count"],
            "; ".join(c["subject"] for c in signature["signers"])), "weight": 0})
    if signature.get("signer_history"):
        findings.append({"type": "certificate", "detail": "Signer history (proof of rotation): {} previous signer(s): {}".format(
            len(signature["signer_history"]),
            "; ".join(c["subject"] for c in signature["signer_history"])), "weight": 0})

    score = max(0, min(100, score))
    result["score"] = score
    result["grade"] = grade_risk(score)
    result["verdict"] = verdict_for_score(score)
    logger.info("APK analysis scored %s/100 for %s", score, path.name)
    return result
