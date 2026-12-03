"""APK Security Analysis Engine (defensive, static analysis only).

Inspects an APK file *without executing it*: ZIP integrity, SHA-256,
file inventory, AndroidManifest inspection, permission risk
classification, certificate metadata and suspicious components.

Manifest handling is honest about its limits: a plain-text
``AndroidManifest.xml`` is parsed fully; a real binary (AXML)
manifest is handled by extracting its string pool and classifying
the strings found (permissions, component names, package name).
Full binary-AXML attribute parsing is out of scope and is reported
as such — never guessed.
"""

from __future__ import annotations

import hashlib
import logging
import re
import struct
import zipfile
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from isf.android import grade_risk, verdict_for_score
from isf.android.rat_detect import classify_permission

logger = logging.getLogger("isf")

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
MAX_APK_SIZE = 500 * 1024 * 1024  # 500 MB sanity cap
#: Largest total decompressed size of all ZIP entries (1 GB). Checked
#: from the central directory *before* anything is decompressed, so
#: a ZIP bomb (tiny file, gigabytes of zeros) is refused instead of
#: exhausting memory/disk time in testzip()/read().
MAX_TOTAL_UNCOMPRESSED_BYTES = 1 * 1024 * 1024 * 1024
#: Largest number of entries in the APK archive.
MAX_APK_ENTRIES = 100_000
#: Largest AndroidManifest.xml accepted for parsing (20 MB).
MAX_MANIFEST_BYTES = 20 * 1024 * 1024
AXML_MAGIC = b"\x03\x00\x08\x00"


def _read_capped(zip_file: zipfile.ZipFile, name: str, max_bytes: int) -> bytes:
    """Read one ZIP entry, refusing it when it exceeds ``max_bytes``.

    Reads in chunks and stops as soon as the cap is passed, so a
    lying central-directory size can never force a huge allocation.
    """
    data = bytearray()
    with zip_file.open(name, "r") as handle:
        while True:
            chunk = handle.read(min(1024 * 1024, max_bytes + 1 - len(data)))
            if not chunk:
                break
            data += chunk
            if len(data) > max_bytes:
                raise ValueError(
                    "ZIP entry {} exceeds the {}-byte limit.".format(name, max_bytes)
                )
    return bytes(data)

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
    """Extract strings from a binary AndroidManifest (AXML) string pool.

    Parses the AXML header + string-pool chunk (type 0x0001) and
    returns the decoded strings. Supports UTF-16 (flag 0x000) and
    UTF-8 (flag 0x100) string pools. Raises ValueError on malformed
    data. This is a string-pool reader only — it does not decode
    binary XML attributes.
    """
    if len(data) < 8 or data[:4] != AXML_MAGIC:
        raise ValueError("Not a binary AndroidManifest (bad AXML magic)")
    if len(data) < 28:
        raise ValueError("Truncated AXML header")
    # String-pool chunk starts at offset 8.
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, 8)
    if chunk_type != 0x0001:
        raise ValueError("AXML string-pool chunk not found at offset 8")
    if header_size < 28 or chunk_size > len(data):
        raise ValueError("Invalid AXML string-pool chunk size")
    (string_count, style_count, flags, strings_start,
     styles_start) = struct.unpack_from("<IIIII", data, 16)
    if string_count > 100000:
        raise ValueError("Unreasonable AXML string count: {}".format(string_count))
    utf8 = bool(flags & 0x100)
    offsets_start = 8 + header_size
    strings: list[str] = []
    for index in range(string_count):
        offset_pos = offsets_start + index * 4
        if offset_pos + 4 > len(data):
            break
        (string_offset,) = struct.unpack_from("<I", data, offset_pos)
        pos = strings_start + string_offset
        if pos >= len(data):
            break
        try:
            if utf8:
                # UTF-8: u8 char length, u8 byte length, bytes, NUL.
                if pos + 2 > len(data):
                    break
                byte_len = data[pos + 1]
                raw = data[pos + 2: pos + 2 + byte_len]
                strings.append(raw.decode("utf-8", errors="ignore"))
            else:
                # UTF-16: u16 length, UTF-16LE chars, NUL terminator.
                if pos + 2 > len(data):
                    break
                (char_len,) = struct.unpack_from("<H", data, pos)
                raw = data[pos + 2: pos + 2 + char_len * 2]
                strings.append(raw.decode("utf-16-le", errors="ignore"))
        except (struct.error, UnicodeDecodeError):
            continue
    return strings


def parse_manifest_xml_text(text: str) -> dict[str, Any]:
    """Parse a plain-text AndroidManifest.xml into a manifest dict.

    Returns package, permissions, activities, services, receivers,
    providers, application label, min/target SDK and whether the app
    allows backup / is debuggable. Raises ValueError on bad XML.
    """
    if not isinstance(text, str) or not text.strip():
        raise ValueError("Empty manifest text")
    try:
        root = ElementTree.fromstring(text)
    except ElementTree.ParseError as exc:
        raise ValueError("Invalid AndroidManifest XML: {}".format(exc)) from exc
    if root.tag != "manifest":
        raise ValueError("Root element is not <manifest>")
    manifest: dict[str, Any] = {
        "package": root.get("package", ""),
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "application_label": "",
        "debuggable": False,
        "allow_backup": None,
        "min_sdk": "",
        "target_sdk": "",
    }
    for child in root:
        tag = child.tag.split("}")[-1]
        if tag == "uses-permission":
            name = child.get(ANDROID_NS + "name") or child.get("name", "")
            if name:
                manifest["permissions"].append(name)
        elif tag == "uses-sdk":
            manifest["min_sdk"] = child.get(ANDROID_NS + "minSdkVersion") or ""
            manifest["target_sdk"] = child.get(ANDROID_NS + "targetSdkVersion") or ""
        elif tag == "application":
            manifest["application_label"] = child.get(ANDROID_NS + "label") or ""
            manifest["debuggable"] = (child.get(ANDROID_NS + "debuggable") == "true")
            backup = child.get(ANDROID_NS + "allowBackup")
            manifest["allow_backup"] = None if backup is None else backup == "true"
            for comp in child:
                ctag = comp.tag.split("}")[-1]
                name = comp.get(ANDROID_NS + "name") or comp.get("name", "")
                if not name:
                    continue
                if ctag == "activity":
                    manifest["activities"].append(name)
                elif ctag == "service":
                    manifest["services"].append(name)
                elif ctag == "receiver":
                    manifest["receivers"].append(name)
                elif ctag == "provider":
                    manifest["providers"].append(name)
    return manifest


def manifest_from_axml_strings(strings: list[str]) -> dict[str, Any]:
    """Build a best-effort manifest dict from AXML string-pool strings.

    Permissions and component names are recovered by pattern; the
    package name is the first dotted string that looks like one.
    The result is marked ``binary_manifest: True`` and
    ``attributes_parsed: False`` so callers never mistake it for a
    full parse.
    """
    manifest: dict[str, Any] = {
        "package": "",
        "permissions": [],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
        "application_label": "",
        "debuggable": False,
        "allow_backup": None,
        "min_sdk": "",
        "target_sdk": "",
        "binary_manifest": True,
        "attributes_parsed": False,
    }
    pkg_re = re.compile(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$")
    # A component name must look like one: either a bare class name
    # ending in the component suffix, or a dotted name whose last
    # segment ends with it. A bare substring test ("Service" in
    # value) misclassified unrelated strings such as
    # "ServiceHelper" or "MyServiceManager" as services.
    def _looks_like_component(value: str, suffix: str) -> bool:
        if value.endswith(suffix):
            return True
        if "." in value:
            return value.rsplit(".", 1)[-1].endswith(suffix)
        return False

    for value in strings:
        if value.startswith("android.permission."):
            if value not in manifest["permissions"]:
                manifest["permissions"].append(value)
        elif _looks_like_component(value, "Service"):
            manifest["services"].append(value)
        elif _looks_like_component(value, "Receiver"):
            manifest["receivers"].append(value)
        elif _looks_like_component(value, "Activity"):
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
    inventory, manifest data, permission classification, certificate
    metadata (file names + hashes only — signature verification
    needs a keystore and is NOT claimed), a risk score and findings.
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
            # ZIP-bomb guard: the central directory lists every
            # entry's *decompressed* size, so the total can be
            # checked before any data is inflated. testzip() below
            # then only ever decompresses a bounded total.
            infos = zf.infolist()
            if len(infos) > MAX_APK_ENTRIES:
                raise ValueError(
                    "APK has {} entries, over the {}-entry limit.".format(
                        len(infos), MAX_APK_ENTRIES
                    )
                )
            total_uncompressed = sum(info.file_size for info in infos)
            if total_uncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES:
                raise ValueError(
                    "APK decompresses to {} bytes, over the {}-byte limit "
                    "(possible ZIP bomb).".format(
                        total_uncompressed, MAX_TOTAL_UNCOMPRESSED_BYTES
                    )
                )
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
                try:
                    manifest_bytes = _read_capped(
                        zf, "AndroidManifest.xml", MAX_MANIFEST_BYTES
                    )
                except ValueError:
                    # An oversized manifest is reported once and not
                    # parsed at all (no unbounded allocation, no
                    # second "could not be parsed" finding).
                    manifest_oversized = True
                    findings.append({"type": "manifest", "detail": "AndroidManifest.xml exceeds the {}-byte parse limit and was not parsed".format(MAX_MANIFEST_BYTES), "weight": 20})
                    score += 20
            if manifest_oversized:
                pass  # already reported above; skip manifest parsing
            elif manifest_bytes is None:
                findings.append({"type": "manifest", "detail": "AndroidManifest.xml missing from APK", "weight": 30})
                score += 30
            elif manifest_bytes[:4] == AXML_MAGIC:
                strings = extract_axml_strings(manifest_bytes)
                result["manifest"] = manifest_from_axml_strings(strings)
                result["manifest_source"] = "binary-axml-strings"
                findings.append({"type": "manifest", "detail": "Binary manifest: string-pool only, attributes not parsed", "weight": 5})
                score += 5
            else:
                try:
                    text = manifest_bytes.decode("utf-8")
                    result["manifest"] = parse_manifest_xml_text(text)
                    result["manifest_source"] = "plain-xml"
                except (UnicodeDecodeError, ValueError) as exc:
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
        if result["dex_count"] > 1:
            score += 5
            findings.append({"type": "file", "detail": "Multiple DEX files ({})".format(result["dex_count"]), "weight": 5})
    if not result["cert_files"]:
        score += 10
        findings.append({"type": "certificate", "detail": "No certificate/signature file found in META-INF", "weight": 10})
    else:
        findings.append({"type": "certificate", "detail": "Signature file(s) present: {} (presence only — signature NOT verified, verification needs a keystore)".format(", ".join(result["cert_files"])), "weight": 0})

    score = max(0, min(100, score))
    result["score"] = score
    result["grade"] = grade_risk(score)
    result["verdict"] = verdict_for_score(score)
    logger.info("APK analysis scored %s/100 for %s", score, path.name)
    return result
