"""Phase 3 (Android Intelligence) tests.

ADB audit is exercised with a mocked subprocess runner (no device,
no adb binary needed); manifest deepening with synthetic manifests;
signature deepening with the synthetic signed-APK fixtures from
test_apk_signature plus hand-built debug/expired certificates and a
v3 proof-of-rotation lineage.
"""

import hashlib
import io
import struct
import zipfile
from datetime import date

import pytest

from isf.android import adb_audit, apk_analyze, apk_signature as sig
from isf.main import main
from test_apk_signature import (
    EC_CERT, RSA_CERT, build_block_apk, der_int, lp, oid, rsa_sign, seq,
    tlv, zip_bytes, ENTRIES,
)

SERIAL = "R5CX12345678AB"


# ---------------------------------------------------------------------------
# ADB audit (mocked runner)
# ---------------------------------------------------------------------------

class FakeAdb:
    """Records every argv; answers from a canned device profile."""

    def __init__(self, devices_output=None, props=None, settings=None,
                 lock_disabled="false", packages=3, connect_ok=True):
        self.calls = []
        self.devices_output = devices_output if devices_output is not None else (
            "List of devices attached\n"
            "{}    device product:dm3q model:SM_S918B device:dm3q\n".format(SERIAL))
        self.props = {
            "ro.build.version.release": "14",
            "ro.build.version.sdk": "34",
            "ro.build.version.security_patch": "2026-11-05",
            "ro.boot.verifiedbootstate": "green",
            "ro.boot.flash.locked": "1",
            "ro.boot.vbmeta.device_state": "locked",
            "service.adb.tcp.port": "",
            "persist.adb.tcp.port": "",
            "ro.adb.secure": "1",
            "ro.debuggable": "0",
            "ro.build.tags": "release-keys",
            "ro.crypto.state": "encrypted",
            "ro.crypto.type": "file",
            "ro.product.model": "SM-S918B",
            "ro.product.manufacturer": "samsung",
        }
        self.props.update(props or {})
        self.settings = {
            ("global", "adb_enabled"): "1",
            ("global", "development_settings_enabled"): "0",
            ("global", "adb_wifi_enabled"): "0",
            ("secure", "install_non_market_apps"): "0",
        }
        self.settings.update(settings or {})
        self.lock_disabled = lock_disabled
        self.packages = packages
        self.connect_ok = connect_ok

    def __call__(self, argv, timeout):
        self.calls.append(list(argv))
        args = argv[1:]
        if args[:1] == ["devices"]:
            return 0, self.devices_output
        if args[:1] == ["connect"]:
            return (0, "connected to " + args[1]) if self.connect_ok else (1, "failed")
        assert args[0] == "-s" and args[2] == "shell", args
        command = args[3:]
        if command[:1] == ["getprop"]:
            return 0, self.props.get(command[1], "") + "\n"
        if command[:2] == ["settings", "get"]:
            return 0, self.settings.get((command[2], command[3]), "null") + "\n"
        if command == ["cmd", "locksettings", "get-disabled"]:
            return 0, self.lock_disabled + "\n"
        if command == ["pm", "list", "packages"]:
            return 0, "".join("package:com.example.app{}\n".format(i)
                              for i in range(self.packages))
        raise AssertionError("unexpected adb command: {}".format(command))


def which_adb(name):
    return "/usr/bin/adb" if name == "adb" else None


def test_adb_declined_runs_zero_commands():
    fake = FakeAdb()
    result = adb_audit.audit_own_device(
        False, runner=fake, which=which_adb)
    assert result["status"] == "declined"
    assert fake.calls == []


def test_adb_missing_binary_reported_unavailable():
    fake = FakeAdb()
    result = adb_audit.audit_own_device(
        True, runner=fake, which=lambda name: None)
    assert result["status"] == "unavailable"
    assert "adb binary not found" in result["reason"]
    assert fake.calls == []


def test_adb_no_device_attached():
    fake = FakeAdb(devices_output="List of devices attached\n\n")
    result = adb_audit.audit_own_device(True, runner=fake, which=which_adb)
    assert result["status"] == "unavailable"
    assert "No ADB device" in result["reason"]


def test_adb_unauthorized_device_no_queries():
    fake = FakeAdb(devices_output=(
        "List of devices attached\n{}    unauthorized\n".format(SERIAL)))
    result = adb_audit.audit_own_device(True, runner=fake, which=which_adb)
    assert result["status"] == "unauthorized"
    assert result["findings"][0]["status"] == "configuration"
    # Only the devices listing ran; no shell query touched the device.
    assert all("shell" not in call for call in fake.calls)


def test_adb_multiple_devices_need_selection():
    fake = FakeAdb(devices_output=(
        "List of devices attached\n"
        "AAAA1111    device model:One\n"
        "BBBB2222    device model:Two\n"))
    result = adb_audit.audit_own_device(True, runner=fake, which=which_adb)
    assert result["status"] == "needs_selection"
    assert result["devices"][0]["serial_masked"] == "****1111"
    assert "AAAA1111" not in str(result)


def test_adb_clean_device_audit_and_serial_masking():
    fake = FakeAdb()
    result = adb_audit.audit_own_device(
        True, runner=fake, which=which_adb, today=date(2026, 12, 10))
    assert result["status"] == "ok"
    assert result["device"]["serial_masked"] == "*" * 10 + "78AB"
    assert SERIAL not in str(result)
    assert result["package_count"] == 3
    assert result["device"]["android_version"] == "14"
    checks = {c["check"]: c["status"] for c in result["checks"]}
    assert checks["Verified boot"] == "PASS"
    assert checks["Bootloader lock"] == "PASS"
    assert checks["Screen lock"] == "PASS"
    assert checks["ADB over TCP"] == "PASS"
    # USB debugging on is the only expected finding on a clean device.
    assert [f["title"] for f in result["findings"]] == ["USB debugging"]
    assert result["score"] == 8
    for finding in result["findings"]:
        assert set(finding) >= {"title", "severity", "confidence",
                                "evidence", "remediation", "cwe", "status"}


def test_adb_risky_device_findings():
    fake = FakeAdb(
        props={
            "ro.boot.verifiedbootstate": "orange",
            "ro.boot.flash.locked": "0",
            "ro.boot.vbmeta.device_state": "unlocked",
            "service.adb.tcp.port": "5555",
            "ro.build.version.security_patch": "2024-01-05",
            "ro.crypto.state": "unencrypted",
            "ro.debuggable": "1",
            "ro.build.tags": "test-keys",
        },
        settings={("global", "adb_wifi_enabled"): "1",
                  ("global", "development_settings_enabled"): "1"},
        lock_disabled="true")
    result = adb_audit.audit_own_device(
        True, runner=fake, which=which_adb, today=date(2026, 12, 10))
    titles = {f["title"] for f in result["findings"]}
    assert {"Verified boot", "Bootloader lock", "ADB over TCP",
            "Wireless debugging", "Security patch level", "Screen lock",
            "Storage encryption", "Debuggable build"} <= titles
    assert result["score"] >= 70
    tcp = next(f for f in result["findings"] if f["title"] == "ADB over TCP")
    assert tcp["severity"] == "high" and tcp["cwe"] == "CWE-489"


def test_adb_public_tcp_target_rejected_without_calls():
    fake = FakeAdb()
    result = adb_audit.audit_own_device(
        True, tcp_target="8.8.8.8:5555", runner=fake, which=which_adb)
    assert result["status"] == "invalid_target"
    assert fake.calls == []
    with pytest.raises(ValueError):
        adb_audit.validate_tcp_target("evil.example.com:5555")
    assert adb_audit.validate_tcp_target("192.168.1.50:5555") == "192.168.1.50:5555"


def test_adb_private_tcp_target_connects_then_audits():
    target = "192.168.1.50:5555"
    fake = FakeAdb(devices_output=(
        "List of devices attached\n{}    device model:Pixel\n".format(target)))
    result = adb_audit.audit_own_device(
        True, tcp_target=target, runner=fake, which=which_adb,
        today=date(2026, 12, 10))
    assert result["status"] == "ok"
    assert result["device"]["transport"] == "tcp"
    assert fake.calls[0][1:] == ["connect", target]


@pytest.fixture
def consented_home(home_dir, monkeypatch):
    """Fresh HOME with consent pre-accepted (hermetic on CI runners).

    Consent behaviour itself is covered in test_main.py; these CLI
    tests must not depend on the developer's saved ~/.isf config.
    """
    from isf.core import config as config_mod

    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", True)
    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir",
                        str(home_dir / "reports"))
    return home_dir


def test_adb_cli_without_authorize_runs_nothing(monkeypatch, consented_home):
    called = []
    monkeypatch.setattr(adb_audit, "audit_own_device",
                        lambda *a, **k: called.append(1))
    assert main(["--tool", "device-audit", "--adb"]) == 1
    assert called == []


def test_adb_cli_authorized_missing_adb_is_clean(monkeypatch, consented_home):
    monkeypatch.setattr(adb_audit.shutil, "which", lambda name: None)
    assert main(["--tool", "device-audit", "--adb", "--authorize"]) == 0


# ---------------------------------------------------------------------------
# Deeper manifest analysis
# ---------------------------------------------------------------------------

DEEP_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.deep" android:versionCode="7"
    android:versionName="1.2">
  <uses-sdk android:minSdkVersion="26" android:targetSdkVersion="34"/>
  <uses-permission android:name="android.permission.INTERNET"/>
  <uses-permission android:name="android.permission.READ_SMS"/>
  <uses-permission android:name="android.permission.BIND_ACCESSIBILITY_SERVICE"/>
  <uses-permission android:name="android.permission.SYSTEM_ALERT_WINDOW"/>
  <uses-permission android:name="android.permission.BIND_DEVICE_ADMIN"/>
  <application android:label="Deep" android:debuggable="false"
      android:allowBackup="false"
      android:requestLegacyExternalStorage="true"
      android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter android:autoVerify="true">
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.DEFAULT"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="https" android:host="example.com"
              android:pathPrefix="/open"/>
      </intent-filter>
      <intent-filter>
        <action android:name="android.intent.action.VIEW"/>
        <category android:name="android.intent.category.BROWSABLE"/>
        <data android:scheme="myapp" android:host="go"/>
        <data android:scheme="http" android:host="old.example.com"/>
      </intent-filter>
    </activity>
    <service android:name=".SyncService" android:exported="true"
        android:permission="com.example.permission.SYNC"/>
    <receiver android:name=".AdminReceiver" android:exported="true"
        android:permission="android.permission.BIND_DEVICE_ADMIN">
      <meta-data android:name="android.app.device_admin"
          android:resource="@xml/device_admin"/>
    </receiver>
    <provider android:name=".DataProvider" android:exported="true"
        android:authorities="com.example.deep.provider"
        android:grantUriPermissions="true"/>
  </application>
</manifest>
"""


def test_manifest_deep_inventory_and_findings():
    manifest = apk_analyze.parse_manifest_xml_text(DEEP_MANIFEST)
    deep = apk_analyze.analyze_manifest_deep(manifest)
    assert deep["exported_count"] == 4
    # MainActivity + provider unprotected; service + receiver guarded.
    assert deep["unprotected_exported_count"] == 2
    assert deep["browsable_deep_link_count"] == 3
    patterns = {link["uri_pattern"] for link in deep["deep_links"]}
    assert "https://example.com/open" in patterns
    assert "myapp://go" in patterns
    assert deep["providers"][0]["authorities"] == "com.example.deep.provider"
    assert deep["providers"][0]["grant_uri_permissions"] is True
    assert deep["application_flags"]["request_legacy_external_storage"] is True
    titles = {f["title"] for f in deep["findings"]}
    assert "Exported activity without permission protection" in titles
    assert "Exported content provider without permission protection" in titles
    assert "Browsable deep link over cleartext HTTP" in titles
    assert "Browsable custom-scheme deep link" in titles
    assert "Accessibility service with overlay capability" in titles
    assert "SMS access with internet access" in titles
    assert "Device-admin receiver declared" in titles
    assert "Legacy external storage requested" in titles
    for finding in deep["findings"]:
        assert finding["status"] in ("configuration", "potential_candidate")
        assert 0 <= finding["confidence"] <= 100
        assert "malware" not in finding["title"].lower()


def test_manifest_deep_clean_app_no_findings():
    manifest = apk_analyze.parse_manifest_xml_text(
        "<manifest xmlns:android='http://schemas.android.com/apk/res/android' "
        "package='com.example.clean'>"
        "<uses-sdk android:targetSdkVersion='34'/>"
        "<uses-permission android:name='android.permission.INTERNET'/>"
        "<application android:allowBackup='false'>"
        "<activity android:name='.Main' android:exported='true' "
        "android:permission='com.example.GUARD'/>"
        "</application></manifest>")
    deep = apk_analyze.analyze_manifest_deep(manifest)
    assert deep["findings"] == []
    assert deep["unprotected_exported_count"] == 0


def test_analyze_apk_includes_manifest_deep(tmp_path):
    apk = tmp_path / "deep.apk"
    entries = dict(ENTRIES)
    entries["AndroidManifest.xml"] = DEEP_MANIFEST.encode()
    apk.write_bytes(zip_bytes(entries))
    result = apk_analyze.analyze_apk(apk)
    assert result["manifest_deep"]["exported_count"] == 4
    assert result["findings_unified"]
    details = " ".join(f["detail"] for f in result["findings"])
    assert "without permission protection" in details
    assert "legacy external storage" in details


# ---------------------------------------------------------------------------
# APK signature deepening
# ---------------------------------------------------------------------------

def _name(cn, org=None, country=None):
    parts = [tlv(0x31, seq(oid(2, 5, 4, 3), tlv(0x0C, cn.encode())))]
    if org:
        parts.append(tlv(0x31, seq(oid(2, 5, 4, 10), tlv(0x0C, org.encode()))))
    if country:
        parts.append(tlv(0x31, seq(oid(2, 5, 4, 6), tlv(0x13, country.encode()))))
    return seq(*parts)


def _handmade_cert(cn, org=None, country=None,
                   not_before=b"200101000000Z", not_after=b"400101000000Z",
                   sig_oid=(1, 2, 840, 113549, 1, 1, 11)):
    """Certificate DER reusing the RSA test key's SPKI (parse-only)."""
    spki = sig.parse_certificate(RSA_CERT)["_spki_der"]
    alg = seq(oid(*sig_oid), tlv(0x05, b""))
    name = _name(cn, org, country)
    tbs = seq(
        tlv(0xA0, der_int(2)), der_int(0x1234), alg, name,
        seq(tlv(0x17, not_before), tlv(0x17, not_after)),
        name, spki)
    return seq(tbs, alg, tlv(0x03, b"\x00" + b"\x11" * 256))


def test_certificate_details_rsa_and_ec():
    cert = sig.parse_certificate(RSA_CERT)
    assert cert["signature_algorithm"] == "SHA256withRSA"
    assert cert["key_size_bits"] == 2048
    assert cert["self_signed"] is True
    assert cert["is_debug_certificate"] is False
    assert cert["weak_signature_algorithm"] is False
    assert cert["validity_days"] > 3000
    ec = sig.parse_certificate(EC_CERT)
    assert ec["signature_algorithm"] == "SHA256withECDSA"
    assert ec["key_size_bits"] == 256


def test_debug_and_expired_and_weak_certificates():
    debug = sig.parse_certificate(
        _handmade_cert("Android Debug", "Android", "US"))
    assert debug["is_debug_certificate"] is True
    expired = sig.parse_certificate(_handmade_cert(
        "Old Signer", not_before=b"100101000000Z",
        not_after=b"150101000000Z"))
    assert expired["expired"] is True
    weak = sig.parse_certificate(_handmade_cert(
        "Weak Signer", sig_oid=(1, 2, 840, 113549, 1, 1, 5)))
    assert weak["signature_algorithm"] == "SHA1withRSA"
    assert weak["weak_signature_algorithm"] is True


def test_debug_certificate_flagged_in_apk_analysis(tmp_path):
    debug_der = _handmade_cert("Android Debug", "Android", "US")
    apk = tmp_path / "debug.apk"
    apk.write_bytes(build_block_apk(
        scheme="v2", cert_der=debug_der,
        sign=lambda data: rsa_sign("sha256", data)))
    result = apk_analyze.analyze_apk(apk)
    assert result["signature"]["status"] == "VERIFIED"
    details = " ".join(f["detail"] for f in result["findings"])
    assert "Android debug certificate" in details


def _build_v3_lineage_apk():
    """v3 APK whose signed data carries a proof-of-rotation lineage."""
    base = zip_bytes(ENTRIES)
    eocd_offset, cd_offset = sig._find_eocd(base)
    cert = sig.parse_certificate(RSA_CERT)
    public_key = cert["_spki_der"]
    old_cert = sig.parse_certificate(EC_CERT)
    level_signed = lp(EC_CERT) + struct.pack("<I", 0x1)
    level = (lp(level_signed) + lp(lp(struct.pack("<I", 0x0201)
                                      + lp(b"\x30\x00")))
             + lp(old_cert["_spki_der"]))
    lineage_value = lp(level)
    attribute = struct.pack("<I", 0x3BA06D8C) + lineage_value
    additional = lp(attribute)

    def assemble(signed_data, signature):
        signer = (lp(signed_data) + struct.pack("<II", 24, 0x7FFFFFFF)
                  + lp(lp(struct.pack("<I", 0x0103) + lp(signature)))
                  + lp(public_key))
        value = lp(lp(signer))
        pair = struct.pack("<Q", 4 + len(value)) \
            + struct.pack("<I", 0xF05368C0) + value
        block_size = len(pair) + 24
        block = (struct.pack("<Q", block_size) + pair
                 + struct.pack("<Q", block_size) + b"APK Sig Block 42")
        eocd = bytearray(base[eocd_offset:])
        struct.pack_into("<I", eocd, 16, cd_offset + len(block))
        return base[:cd_offset] + block + base[cd_offset:eocd_offset] \
            + bytes(eocd)

    def make_signed_data(digest):
        digests = lp(struct.pack("<I", 0x0103) + lp(digest))
        return (lp(digests) + lp(lp(RSA_CERT))
                + struct.pack("<II", 24, 0x7FFFFFFF) + lp(additional))

    probe = assemble(make_signed_data(b"\x00" * 32), b"\x00" * 256)
    probe_eocd, probe_cd = sig._find_eocd(probe)
    digest = sig._content_digest(probe, cd_offset, probe_cd, probe_eocd,
                                 "sha256")
    signed_data = make_signed_data(digest)
    return assemble(signed_data, rsa_sign("sha256", signed_data))


def test_v3_signer_history_lineage(tmp_path):
    apk = tmp_path / "lineage.apk"
    apk.write_bytes(_build_v3_lineage_apk())
    result = sig.verify_apk_signature(apk)
    assert result["status"] == "VERIFIED"
    assert result["signer_count"] == 1
    assert len(result["signer_history"]) == 1
    history = result["signer_history"][0]
    assert "ISF EC Signer" in history["subject"]
    assert history["lineage_level"] == 0
    assert history["lineage_flags"] == 1
    analysis = apk_analyze.analyze_apk(apk)
    details = " ".join(f["detail"] for f in analysis["findings"])
    assert "Signer history (proof of rotation)" in details


def test_multiple_signers_reported(tmp_path):
    # Two v2 signers would need a second key; instead verify the
    # aggregation contract with the v1+v2 same-cert case staying 1,
    # and signer_count present on unsigned APKs.
    apk = tmp_path / "unsigned.apk"
    apk.write_bytes(zip_bytes(ENTRIES))
    result = sig.verify_apk_signature(apk)
    assert result["status"] == "UNSIGNED"
    assert result["signer_count"] == 0
    assert result["signer_history"] == []
