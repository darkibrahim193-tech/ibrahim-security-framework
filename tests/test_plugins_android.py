"""Tests for ISF v7.9.0 Android Security & Malware Intelligence.

Covers the seven new engines (isf/android/*) and their plugin
wrappers (isf/plugins/android.py), plus the 32-tool registry and
CLI smoke tests. All tests are offline: sample APKs, logs, device
reports and connection lists are built in tmp_path fixtures.
"""

import hashlib
import json
import struct
import zipfile

import pytest

from isf import __version__
from isf.android import grade_risk, verdict_for_score
from isf.android import apk_analyze, c2_ioc, device_audit, forensic_log, net_monitor, quarantine, rat_detect
from isf.main import build_parser, main, validate_plugin_cli_flags
from isf.plugins import get_plugin, get_plugins
from tests.conftest import make_ctx

CLEAN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cleanapp">
  <uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34" />
  <uses-permission android:name="android.permission.INTERNET" />
  <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
  <application android:label="Clean App" android:allowBackup="false">
    <activity android:name=".MainActivity" />
  </application>
</manifest>
"""

DIRTY_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.eaglespy.client">
  <uses-sdk android:minSdkVersion="21" android:targetSdkVersion="28" />
  <uses-permission android:name="android.permission.SEND_SMS" />
  <uses-permission android:name="android.permission.READ_SMS" />
  <uses-permission android:name="android.permission.RECORD_AUDIO" />
  <uses-permission android:name="android.permission.CAMERA" />
  <uses-permission android:name="android.permission.ACCESS_FINE_LOCATION" />
  <uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE" />
  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW" />
  <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />
  <uses-permission android:name="android.permission.RECEIVE_BOOT_COMPLETED" />
  <application android:label="EagleSpy" android:debuggable="true" android:allowBackup="true">
    <activity android:name=".MainActivity" />
    <service android:name=".AccessibilityService" />
    <receiver android:name=".SmsReceiver" />
    <receiver android:name=".DeviceAdminReceiver" />
  </application>
</manifest>
"""


@pytest.fixture
def _isolated_config(monkeypatch, home_dir):
    import isf.core.config as config_mod

    reports = home_dir / "reports"
    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir", str(reports))
    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", True)
    return home_dir


def make_apk(path, manifest_text, with_cert=True, extra=None):
    """Build a small test APK (a ZIP) at ``path``."""
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest_text)
        zf.writestr("classes.dex", b"\x64\x65\x78\x0a" + b"\x00" * 32)
        if with_cert:
            zf.writestr("META-INF/CERT.RSA", b"fake-cert-bytes")
            zf.writestr("META-INF/CERT.SF", b"fake-sig-bytes")
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return path


def build_axml(strings):
    """Build a minimal binary AXML string pool (UTF-16) for testing."""
    encoded = []
    for value in strings:
        raw = value.encode("utf-16-le")
        encoded.append(struct.pack("<H", len(value)) + raw + b"\x00\x00")
    header_size = 28
    strings_start = header_size + 4 * len(strings)  # relative to chunk start
    offsets = []
    pos = 0
    for blob in encoded:
        offsets.append(pos)
        pos += len(blob)
        # 4-byte alignment
        while pos % 4:
            pos += 1
    body = b"".join(
        blob + b"\x00" * ((4 - len(blob) % 4) % 4) for blob in encoded
    )
    chunk_size = header_size + 4 * len(strings) + len(body)
    total = 8 + chunk_size
    header = struct.pack("<HHI", 0x0001, header_size, chunk_size)
    header += struct.pack("<IIIII", len(strings), 0, 0, strings_start, 0)
    header += b"".join(struct.pack("<I", o) for o in offsets)
    return b"\x03\x00\x08\x00" + struct.pack("<I", total) + header + body


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

def test_grade_and_verdict_boundaries():
    assert grade_risk(0) == "A+"
    assert grade_risk(9) == "A+"
    assert grade_risk(10) == "A"
    assert grade_risk(49) == "B"
    assert grade_risk(50) == "C"
    assert grade_risk(89) == "D"
    assert grade_risk(90) == "F"
    assert grade_risk(100) == "F"
    assert grade_risk(-5) == "A+"
    assert grade_risk(500) == "F"
    assert verdict_for_score(0) == "CLEAN"
    assert verdict_for_score(25) == "LOW RISK"
    assert verdict_for_score(45) == "MEDIUM RISK"
    assert verdict_for_score(65) == "HIGH RISK"
    assert verdict_for_score(95) == "CRITICAL"


# ---------------------------------------------------------------------------
# 1. RAT Detection Engine
# ---------------------------------------------------------------------------

def test_classify_permission_known_and_unknown():
    assert rat_detect.classify_permission("android.permission.CAMERA")["category"] == "Camera"
    assert rat_detect.classify_permission("android.permission.CAMERA")["weight"] == 12
    assert rat_detect.classify_permission("android.permission.INTERNET")["weight"] == 0
    assert rat_detect.classify_permission("com.example.WEIRD")["category"] == "Other"


def test_classify_permission_rejects_non_string():
    with pytest.raises(TypeError):
        rat_detect.classify_permission(123)


def test_rat_detect_clean_app_scores_zero():
    result = rat_detect.analyze_rat_indicators(
        permissions=["android.permission.INTERNET"],
        components=[".MainActivity"], package_name="com.example.cleanapp")
    assert result["score"] == 0
    assert result["grade"] == "A+"
    assert result["verdict"] == "CLEAN"
    assert result["findings"] == []


def test_rat_detect_spyware_profile_scores_high():
    result = rat_detect.analyze_rat_indicators(
        permissions=[
            "android.permission.SEND_SMS", "android.permission.READ_SMS",
            "android.permission.RECORD_AUDIO", "android.permission.CAMERA",
            "android.permission.BIND_ACCESSIBILITY_SERVICE",
            "android.permission.SYSTEM_ALERT_WINDOW",
        ],
        components=[".AccessibilityService", ".SmsReceiver"],
        package_name="com.example.spyapp")
    assert result["score"] >= 70
    assert result["verdict"] in ("HIGH RISK", "CRITICAL")
    assert any(f["type"] == "combination" for f in result["findings"])
    assert "Accessibility" in result["categories"]


def test_rat_detect_known_package_fragment():
    clean = rat_detect.analyze_rat_indicators(package_name="com.example.app")
    dirty = rat_detect.analyze_rat_indicators(package_name="com.eaglespy.client")
    assert dirty["score"] > clean["score"]
    assert any("eaglespy" in f["detail"] for f in dirty["findings"])


def test_rat_detect_suspicious_port_indicator():
    result = rat_detect.analyze_rat_indicators(
        network_indicators=[{"host": "203.0.113.10", "port": 4444}])
    assert result["score"] >= 10
    assert any(f["type"] == "network" for f in result["findings"])


def test_rat_detect_rejects_bad_input():
    with pytest.raises(ValueError):
        rat_detect.analyze_rat_indicators(package_name="not a package!!")
    with pytest.raises(TypeError):
        rat_detect.analyze_rat_indicators(permissions="SEND_SMS")
    with pytest.raises(TypeError):
        rat_detect.analyze_rat_indicators(components=[123])


# ---------------------------------------------------------------------------
# 2. APK Security Analysis Engine
# ---------------------------------------------------------------------------

def test_parse_manifest_xml_clean():
    manifest = apk_analyze.parse_manifest_xml_text(CLEAN_MANIFEST)
    assert manifest["package"] == "com.example.cleanapp"
    assert "android.permission.INTERNET" in manifest["permissions"]
    assert manifest["target_sdk"] == "34"
    assert manifest["debuggable"] is False
    assert manifest["allow_backup"] is False
    assert ".MainActivity" in manifest["activities"]


def test_parse_manifest_xml_rejects_bad_input():
    with pytest.raises(ValueError):
        apk_analyze.parse_manifest_xml_text("")
    with pytest.raises(ValueError):
        apk_analyze.parse_manifest_xml_text("<not-xml")
    with pytest.raises(ValueError):
        apk_analyze.parse_manifest_xml_text("<other></other>")


def test_classify_permissions():
    classified = apk_analyze.classify_permissions(
        ["android.permission.SEND_SMS", "android.permission.INTERNET", "com.example.ODD"])
    assert "android.permission.SEND_SMS" in classified["dangerous"]
    assert "android.permission.INTERNET" in classified["normal"]
    assert classified["dangerous_count"] == 1


def test_extract_axml_strings_roundtrip():
    strings = ["com.example.app", "android.permission.INTERNET", "MainActivity"]
    blob = build_axml(strings)
    assert apk_analyze.extract_axml_strings(blob) == strings


def test_extract_axml_strings_rejects_bad_magic():
    with pytest.raises(ValueError):
        apk_analyze.extract_axml_strings(b"not-axml-data-at-all")


def test_manifest_from_axml_strings():
    manifest = apk_analyze.manifest_from_axml_strings(
        ["com.example.app", "android.permission.CAMERA", "MyService", "SmsReceiver"])
    assert manifest["package"] == "com.example.app"
    assert "android.permission.CAMERA" in manifest["permissions"]
    assert manifest["binary_manifest"] is True
    assert manifest["attributes_parsed"] is False


def test_analyze_apk_clean(tmp_path):
    apk_path = make_apk(tmp_path / "clean.apk", CLEAN_MANIFEST)
    result = apk_analyze.analyze_apk(apk_path)
    assert result["zip_ok"] is True
    assert result["sha256"] == hashlib.sha256(apk_path.read_bytes()).hexdigest()
    assert result["manifest"]["package"] == "com.example.cleanapp"
    assert result["manifest_source"] == "plain-xml"
    assert result["dex_count"] == 1
    assert result["cert_files"]
    assert result["score"] < 30
    assert result["verdict"] in ("CLEAN", "LOW RISK")


def test_analyze_apk_dirty(tmp_path):
    apk_path = make_apk(tmp_path / "dirty.apk", DIRTY_MANIFEST)
    result = apk_analyze.analyze_apk(apk_path)
    assert result["score"] >= 60
    assert result["verdict"] in ("HIGH RISK", "CRITICAL")
    assert result["manifest"]["debuggable"] is True
    assert result["permission_classification"]["dangerous_count"] >= 5


def test_analyze_apk_missing_cert_flagged(tmp_path):
    apk_path = make_apk(tmp_path / "nocert.apk", CLEAN_MANIFEST, with_cert=False)
    result = apk_analyze.analyze_apk(apk_path)
    assert result["cert_files"] == []
    assert any("certificate" in f["type"] for f in result["findings"])


def test_analyze_apk_rejects_bad_input(tmp_path):
    with pytest.raises(FileNotFoundError):
        apk_analyze.analyze_apk(tmp_path / "nope.apk")
    bad = tmp_path / "bad.apk"
    bad.write_bytes(b"this is not a zip")
    with pytest.raises(ValueError):
        apk_analyze.analyze_apk(bad)
    empty = tmp_path / "empty.apk"
    empty.write_bytes(b"")
    with pytest.raises(ValueError):
        apk_analyze.analyze_apk(empty)
    txt = tmp_path / "note.txt"
    txt.write_text("hello")
    with pytest.raises(ValueError):
        apk_analyze.analyze_apk(txt)


def test_analyze_apk_binary_manifest(tmp_path):
    from tests.test_axml import build_manifest_axml

    with zipfile.ZipFile(tmp_path / "bin.apk", "w") as zf:
        zf.writestr("AndroidManifest.xml", build_manifest_axml())
        zf.writestr("classes.dex", b"\x64\x65\x78\x0a")
        zf.writestr("META-INF/CERT.RSA", b"cert")
    result = apk_analyze.analyze_apk(tmp_path / "bin.apk")
    assert result["manifest_source"] == "binary-axml"
    assert result["manifest"]["package"] == "com.example.axmlapp"
    assert result["manifest"]["version_code"] == 42
    assert "android.permission.CAMERA" in result["manifest"]["permissions"]
    assert result["manifest"]["activities"] == [".MainActivity"]


def test_sha256_file(tmp_path):
    path = tmp_path / "f.bin"
    path.write_bytes(b"hello")
    assert apk_analyze.sha256_file(path) == hashlib.sha256(b"hello").hexdigest()


# ---------------------------------------------------------------------------
# 3. Network Threat Monitor
# ---------------------------------------------------------------------------

def test_is_valid_domain_and_ip():
    assert net_monitor.is_valid_domain("example.com") is True
    assert net_monitor.is_valid_domain("not a domain") is False
    assert net_monitor.is_valid_ip("8.8.8.8") is True
    assert net_monitor.is_valid_ip("2001:db8::1") is True
    assert net_monitor.is_valid_ip("999.1.1.1") is False


def test_domain_entropy_random_vs_word():
    assert net_monitor.domain_entropy("xkqz9v2m4p7w") > net_monitor.domain_entropy("google")
    assert net_monitor.domain_entropy("") == 0.0
    with pytest.raises(TypeError):
        net_monitor.domain_entropy(123)


def test_check_domain_clean_and_ioc():
    clean = net_monitor.check_domain("example.com")
    assert clean["valid"] is True
    assert clean["score"] == 0
    ioc = net_monitor.check_domain("evil.example", ["evil.example"])
    assert ioc["score"] >= 40
    assert any(f["type"] == "ioc" for f in ioc["findings"])


def test_check_domain_dga_like():
    result = net_monitor.check_domain("xkqz9v2m4p7w3n8d1a.example")
    assert result["score"] >= 15
    assert any(f["type"] == "dga" for f in result["findings"])


def test_check_domain_rejects_empty():
    with pytest.raises(ValueError):
        net_monitor.check_domain("")


def test_parse_connection_formats():
    conn = net_monitor.parse_connection({"host": "example.com", "port": 443, "protocol": "tcp"})
    assert conn == {"host": "example.com", "port": 443, "protocol": "tcp", "state": ""}
    conn = net_monitor.parse_connection("TCP 192.168.1.5:4444 ESTABLISHED")
    assert conn["host"] == "192.168.1.5" and conn["port"] == 4444
    conn = net_monitor.parse_connection("example.com:8080")
    assert conn["port"] == 8080
    with pytest.raises(ValueError):
        net_monitor.parse_connection("not a connection")
    with pytest.raises(ValueError):
        net_monitor.parse_connection({"host": "example.com", "port": 99999})


def test_analyze_connections_mixed():
    result = net_monitor.analyze_connections([
        "example.com:443",
        "203.0.113.10:4444",
        "bad.evil.example:7777",
        "not-a-connection",
    ])
    assert result["total"] == 4
    assert result["suspicious"] >= 2
    assert result["errors"] == 1
    assert result["score"] > 0
    with pytest.raises(TypeError):
        net_monitor.analyze_connections("example.com:443")


def test_load_connections_file(tmp_path):
    json_path = tmp_path / "conns.json"
    json_path.write_text(json.dumps([{"host": "example.com", "port": 443}]))
    assert len(net_monitor.load_connections_file(str(json_path))) == 1
    txt_path = tmp_path / "conns.txt"
    txt_path.write_text("example.com:443\n8.8.8.8:53\n")
    assert len(net_monitor.load_connections_file(str(txt_path))) == 2
    with pytest.raises(FileNotFoundError):
        net_monitor.load_connections_file(str(tmp_path / "nope.txt"))
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(ValueError):
        net_monitor.load_connections_file(str(bad))


# ---------------------------------------------------------------------------
# 4. C2 Indicator Intelligence
# ---------------------------------------------------------------------------

def test_validate_rules_drops_invalid():
    rules, warnings = c2_ioc.validate_rules({
        "domains": ["evil.example", "not a domain"],
        "ips": ["8.8.8.8", "999.1.1.1"],
        "hashes": ["a" * 64, "short"],
        "ports": [4444, 99999, "abc"],
        "url_patterns": ["/gate\\.php", "["],
        "user_agents": ["AndroRAT", ""],
    })
    assert rules["domains"] == ["evil.example"]
    assert rules["ips"] == ["8.8.8.8"]
    assert rules["hashes"] == ["a" * 64]
    assert rules["ports"] == [4444]
    assert rules["url_patterns"] == ["/gate\\.php"]
    assert rules["user_agents"] == ["AndroRAT"]
    assert len(warnings) >= 6
    with pytest.raises(TypeError):
        c2_ioc.validate_rules(["not", "a", "dict"])


def test_load_default_rules():
    rules, warnings = c2_ioc.load_rules()
    assert 4444 in rules["ports"]
    assert "/gate\\.php" in rules["url_patterns"]
    assert isinstance(warnings, list)
    with pytest.raises(FileNotFoundError):
        c2_ioc.load_rules("/no/such/rules.json")


def test_match_ioc_types():
    rules, _ = c2_ioc.validate_rules({
        "domains": ["evil.example"], "ips": ["8.8.8.8"],
        "hashes": ["b" * 64], "ports": [4444],
        "url_patterns": ["/gate\\.php"], "user_agents": ["AndroRAT"],
    })
    assert any(m["type"] == "domain" for m in c2_ioc.match_ioc("evil.example", rules))
    assert any(m["type"] == "ip" for m in c2_ioc.match_ioc("8.8.8.8", rules))
    assert any(m["type"] == "hash" for m in c2_ioc.match_ioc("b" * 64, rules))
    assert any(m["type"] == "port" for m in c2_ioc.match_ioc("host:4444", rules))
    assert any(m["type"] == "url_pattern" for m in c2_ioc.match_ioc("https://x.example/gate.php?id=1", rules))
    assert c2_ioc.match_ioc("clean.example.com", rules) == []
    with pytest.raises(ValueError):
        c2_ioc.match_ioc("", rules)


def test_match_indicators_counts():
    rules, _ = c2_ioc.validate_rules({"domains": ["evil.example"], "ports": [4444]})
    result = c2_ioc.match_indicators(["evil.example", "clean.example.com", "host:4444"], rules)
    assert result["total"] == 3
    assert result["matched"] == 2
    assert result["score"] == 40  # 30 high + 10 medium
    with pytest.raises(TypeError):
        c2_ioc.match_indicators("evil.example", rules)


def test_hash_file_sha256(tmp_path):
    path = tmp_path / "sample.bin"
    path.write_bytes(b"abc")
    assert c2_ioc.hash_file_sha256(path) == hashlib.sha256(b"abc").hexdigest()
    with pytest.raises(FileNotFoundError):
        c2_ioc.hash_file_sha256(tmp_path / "nope.bin")


# ---------------------------------------------------------------------------
# 5. Device Security Auditor
# ---------------------------------------------------------------------------

CLEAN_DEVICE = {
    "rooted": False, "su_files": [], "build_tags": "release-keys",
    "adb_enabled": False, "developer_options": False,
    "screen_lock": True, "encryption": True, "unknown_sources": False,
    "api_level": 34, "installed_apps": [
        {"package": "com.example.app", "permissions": ["android.permission.INTERNET"]},
    ],
}

DIRTY_DEVICE = {
    "rooted": True, "su_files": ["/system/bin/su"], "root_apps": ["com.topjohnwu.magisk"],
    "build_tags": "test-keys", "adb_enabled": True, "developer_options": True,
    "screen_lock": False, "encryption": False, "unknown_sources": True,
    "api_level": 28, "installed_apps": [
        {"package": "com.evil.app", "permissions": [
            "android.permission.SEND_SMS", "android.permission.RECORD_AUDIO",
            "android.permission.CAMERA", "android.permission.READ_SMS"]},
    ],
}


def test_load_device_report(tmp_path):
    path = tmp_path / "device.json"
    path.write_text(json.dumps(CLEAN_DEVICE))
    assert device_audit.load_device_report(path)["api_level"] == 34
    bad = tmp_path / "bad.json"
    bad.write_text("{oops")
    with pytest.raises(ValueError):
        device_audit.load_device_report(bad)
    with pytest.raises(FileNotFoundError):
        device_audit.load_device_report(tmp_path / "nope.json")


def test_audit_device_clean():
    result = device_audit.audit_device(dict(CLEAN_DEVICE))
    assert result["failed"] == 0
    assert result["score"] == 0
    assert result["verdict"] == "CLEAN"


def test_audit_device_dirty():
    result = device_audit.audit_device(dict(DIRTY_DEVICE))
    assert result["failed"] >= 7
    assert result["score"] >= 70
    assert result["verdict"] in ("HIGH RISK", "CRITICAL")
    assert any(c["check"] == "Root status" and c["status"] == "FAIL" for c in result["checks"])


def test_audit_device_unknown_fields():
    result = device_audit.audit_device({})
    assert result["unknown"] == len(result["checks"])
    assert result["failed"] == 0


def test_audit_device_rejects_bad_input():
    with pytest.raises(TypeError):
        device_audit.audit_device("not a dict")
    with pytest.raises(TypeError):
        device_audit.audit_device({"installed_apps": "not a list"})


# ---------------------------------------------------------------------------
# 6. Forensic Log Analysis Engine
# ---------------------------------------------------------------------------

LOG_LINES = [
    "01-02 03:04:05.678  1234  5678 I System : Boot completed",
    "01-02 03:05:10.111  1234  5678 W App : su granted root access",
    "01-02 03:06:20.222  1234  5678 E App : Frida instrumentation detected",
    "01-02 03:07:30.333  1234  5678 I App : Uploading contacts to server",
    "2026-01-02 03:08:00 Net : Connection to 203.0.113.10:4444",
    "plain line with no structure at all",
]


def test_parse_log_line_formats():
    logcat = forensic_log.parse_log_line(LOG_LINES[0])
    assert logcat["tag"] == "System" and logcat["level"] == "I"
    assert logcat["timestamp"] == "01-02 03:04:05.678"
    syslog = forensic_log.parse_log_line(LOG_LINES[4])
    assert syslog["timestamp"] == "2026-01-02 03:08:00"
    plain = forensic_log.parse_log_line(LOG_LINES[5])
    assert plain["level"] == "U" and plain["message"] == LOG_LINES[5]
    with pytest.raises(TypeError):
        forensic_log.parse_log_line(123)


def test_analyze_logs_clean_and_dirty():
    clean = forensic_log.analyze_logs(["01-02 03:04:05.678  1  1 I System : Boot completed"])
    assert clean["suspicious_count"] == 0
    assert clean["score"] == 0
    dirty = forensic_log.analyze_logs(LOG_LINES)
    assert dirty["suspicious_count"] >= 4
    assert dirty["score"] >= 50
    assert len(dirty["timeline"]) == dirty["suspicious_count"]
    assert all("evidence" in e for e in dirty["suspicious_events"])
    with pytest.raises(TypeError):
        forensic_log.analyze_logs("not a list")


def test_analyze_log_file_preserves_evidence(tmp_path):
    path = tmp_path / "logcat.txt"
    path.write_text("\n".join(LOG_LINES) + "\n")
    result = forensic_log.analyze_log_file(path)
    assert result["evidence"]["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert result["evidence"]["line_count"] == len(LOG_LINES)
    assert result["evidence"]["file_name"] == "logcat.txt"
    assert result["suspicious_count"] >= 4
    with pytest.raises(FileNotFoundError):
        forensic_log.analyze_log_file(tmp_path / "nope.txt")


# ---------------------------------------------------------------------------
# 7. Malware Sample Quarantine Manager
# ---------------------------------------------------------------------------

def test_quarantine_copy_and_verify(tmp_path):
    sample = tmp_path / "sample.apk"
    sample.write_bytes(b"fake-apk-bytes")
    qdir = tmp_path / "quarantine"
    record = quarantine.quarantine_file(sample, qdir)
    assert record["sha256"] == hashlib.sha256(b"fake-apk-bytes").hexdigest()
    assert record["moved"] is False
    assert sample.exists()  # copy, not move: original untouched
    assert (qdir / record["stored_name"]).exists()
    assert (qdir / (record["stored_name"] + ".json")).exists()
    assert (qdir / "quarantine.log").exists()
    verification = quarantine.verify_quarantine(qdir, record["stored_name"])
    assert verification["ok"] is True


def test_quarantine_move_and_duplicate(tmp_path):
    sample = tmp_path / "sample.apk"
    sample.write_bytes(b"move-me")
    qdir = tmp_path / "q"
    record = quarantine.quarantine_file(sample, qdir, move=True)
    assert record["moved"] is True
    assert not sample.exists()
    sample2 = tmp_path / "sample.apk"
    sample2.write_bytes(b"move-me")
    with pytest.raises(ValueError):
        quarantine.quarantine_file(sample2, qdir)


def test_quarantine_list_and_tamper(tmp_path):
    sample = tmp_path / "s.bin"
    sample.write_bytes(b"data")
    qdir = tmp_path / "q"
    record = quarantine.quarantine_file(sample, qdir)
    records = quarantine.list_quarantine(qdir)
    assert len(records) == 1
    assert records[0]["present"] is True
    assert quarantine.list_quarantine(tmp_path / "nope") == []
    # Tamper with the stored copy: verification must fail.
    (qdir / record["stored_name"]).write_bytes(b"tampered")
    assert quarantine.verify_quarantine(qdir, record["stored_name"])["ok"] is False
    with pytest.raises(FileNotFoundError):
        quarantine.verify_quarantine(qdir, "no-such-file")


def test_quarantine_restore(tmp_path):
    sample = tmp_path / "s.apk"
    sample.write_bytes(b"restore-me")
    qdir = tmp_path / "q"
    record = quarantine.quarantine_file(sample, qdir)
    dest = tmp_path / "restored"
    dest.mkdir()
    result = quarantine.restore_file(qdir, record["stored_name"], dest)
    assert result["ok"] is True
    assert (dest / "s.apk").read_bytes() == b"restore-me"
    with pytest.raises(ValueError):
        quarantine.restore_file(qdir, record["stored_name"], dest)  # dest exists
    with pytest.raises(ValueError):
        quarantine.restore_file(qdir, record["stored_name"], tmp_path / "nope-dir")


def test_quarantine_rejects_bad_input(tmp_path):
    with pytest.raises(FileNotFoundError):
        quarantine.quarantine_file(tmp_path / "nope.bin", tmp_path / "q")
    link = tmp_path / "link.bin"
    target = tmp_path / "real.bin"
    target.write_bytes(b"x")
    link.symlink_to(target)
    with pytest.raises(ValueError):
        quarantine.quarantine_file(link, tmp_path / "q")


# ---------------------------------------------------------------------------
# Registry, CLI and plugin wrappers
# ---------------------------------------------------------------------------

ANDROID_SLUGS = (
    "rat-detect", "apk-analyze", "net-monitor", "c2-ioc",
    "device-audit", "forensic-log", "quarantine",
)


def test_android_tools_registered_in_new_category():
    assert len(get_plugins()) == 41
    for slug in ANDROID_SLUGS:
        plugin = get_plugin(slug)
        assert plugin is not None, slug
        assert plugin.category == "Android Security & Malware Intelligence", slug
        assert plugin.name and plugin.description
        assert isinstance(plugin.cli_flags, list)


def test_android_cli_flags_all_defined():
    assert validate_plugin_cli_flags(build_parser()) == []


def test_list_flag_includes_android_tools(capsys):
    assert main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "ISF v7.9.0" in out
    for slug in ANDROID_SLUGS:
        assert slug in out


def test_plugin_run_apk_analyze_clean(tmp_path):
    apk_path = make_apk(tmp_path / "clean.apk", CLEAN_MANIFEST)
    ctx = make_ctx(options={"file": str(apk_path)})
    from isf.plugins.android import run_apk_analyze

    result = run_apk_analyze(ctx)
    assert result is not None
    assert result.tool == "apk-analyze"
    assert result.extra["score"] < 30


def test_plugin_run_rat_detect_dirty(tmp_path):
    apk_path = make_apk(tmp_path / "dirty.apk", DIRTY_MANIFEST)
    ctx = make_ctx(options={"file": str(apk_path)})
    from isf.plugins.android import run_rat_detect

    result = run_rat_detect(ctx)
    assert result is not None
    assert result.extra["score"] >= 70


def test_plugin_run_apk_analyze_missing_file(capsys):
    ctx = make_ctx(options={"file": "/no/such/file.apk"})
    from isf.plugins.android import run_apk_analyze

    assert run_apk_analyze(ctx) is None


def test_plugin_run_net_monitor_single_host():
    ctx = make_ctx(target="example.com:443")
    from isf.plugins.android import run_net_monitor

    result = run_net_monitor(ctx)
    assert result is not None
    assert "0" in result.rows[2]["value"]  # suspicious count


def test_plugin_run_net_monitor_from_file(tmp_path):
    path = tmp_path / "conns.txt"
    path.write_text("example.com:443\n203.0.113.10:4444\n")
    ctx = make_ctx(options={"file": str(path)})
    from isf.plugins.android import run_net_monitor

    result = run_net_monitor(ctx)
    assert result is not None
    assert result.extra["score"] > 0


def test_plugin_run_c2_ioc_custom_rules(tmp_path):
    rules = tmp_path / "rules.json"
    rules.write_text(json.dumps({"domains": ["evil.example"], "ports": [4444]}))
    ctx = make_ctx(target="evil.example", options={"ioc_file": str(rules)})
    from isf.plugins.android import run_c2_ioc

    result = run_c2_ioc(ctx)
    assert result is not None
    assert result.extra["score"] >= 30


def test_plugin_run_c2_ioc_default_rules_clean():
    ctx = make_ctx(target="example.com")
    from isf.plugins.android import run_c2_ioc

    result = run_c2_ioc(ctx)
    assert result is not None
    assert result.extra["score"] == 0


def test_plugin_run_device_audit(tmp_path):
    path = tmp_path / "device.json"
    path.write_text(json.dumps(CLEAN_DEVICE))
    ctx = make_ctx(options={"file": str(path)})
    from isf.plugins.android import run_device_audit

    result = run_device_audit(ctx)
    assert result is not None
    assert result.extra["score"] == 0


def test_plugin_run_forensic_log(tmp_path):
    path = tmp_path / "log.txt"
    path.write_text("\n".join(LOG_LINES) + "\n")
    ctx = make_ctx(options={"file": str(path)})
    from isf.plugins.android import run_forensic_log

    result = run_forensic_log(ctx)
    assert result is not None
    assert result.extra["score"] >= 50
    assert result.extra["evidence"]["line_count"] == len(LOG_LINES)


def test_plugin_run_quarantine_full_cycle(tmp_path, _isolated_config):
    sample = tmp_path / "s.apk"
    sample.write_bytes(b"cycle")
    qdir = tmp_path / "q"
    ctx = make_ctx(options={"file": str(sample), "quarantine_dir": str(qdir), "mode": "quarantine"})
    from isf.plugins.android import run_quarantine

    result = run_quarantine(ctx)
    assert result is not None
    stored = result.extra["record"]["stored_name"]
    ctx2 = make_ctx(options={"quarantine_dir": str(qdir), "mode": "list"})
    listed = run_quarantine(ctx2)
    assert listed is not None and "1" in listed.rows[1]["value"]
    ctx3 = make_ctx(target=stored, options={"quarantine_dir": str(qdir), "mode": "verify"})
    verified = run_quarantine(ctx3)
    assert verified is not None and "OK" in verified.rows[-1]["value"]
    dest = tmp_path / "out"
    dest.mkdir()
    ctx4 = make_ctx(target=stored, options={"file": str(dest), "quarantine_dir": str(qdir), "mode": "restore"})
    restored = run_quarantine(ctx4)
    assert restored is not None
    assert (dest / "s.apk").read_bytes() == b"cycle"


def test_plugin_run_quarantine_bad_mode():
    ctx = make_ctx(options={"mode": "explode"})
    from isf.plugins.android import run_quarantine

    assert run_quarantine(ctx) is None


def test_cli_apk_analyze(_isolated_config, tmp_path, capsys):
    apk_path = make_apk(tmp_path / "clean.apk", CLEAN_MANIFEST)
    assert main(["--tool", "apk-analyze", "--file", str(apk_path)]) == 0
    out = capsys.readouterr().out
    assert "clean.apk" in out


def test_cli_c2_ioc(_isolated_config, capsys):
    assert main(["--tool", "c2-ioc", "-t", "example.com"]) == 0
    assert "Observables checked" in capsys.readouterr().out


def test_cli_android_net_monitor(_isolated_config, capsys):
    assert main(["--tool", "net-monitor", "-t", "example.com:443"]) == 0
    assert "Connections checked" in capsys.readouterr().out


def test_cli_quarantine_list_empty(_isolated_config, tmp_path, capsys):
    assert main(["--tool", "quarantine", "--mode", "list",
                 "--quarantine-dir", str(tmp_path / "q")]) == 0
    assert "Samples" in capsys.readouterr().out


def test_version_is_7_9_0():
    assert __version__ == "7.9.0"
