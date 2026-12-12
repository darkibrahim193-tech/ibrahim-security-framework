"""Batch 4 stabilization regressions (Android resource safety).

H-5 AXML string-pool amplification, H-6 APK double-decompress /
read-before-cap, M-21 v1 duplicate entries + weak digests +
corrupt deflate, M-22 quarantine move/symlink/permissions,
M-23 ADB bounded capture + UNKNOWN verdicts, M-24 plugin
crashes / verdict parsing / duplicate indicators.

All offline: crafted fixtures in tmp dirs, mocked ADB runner.
"""

import base64
import hashlib
import io
import os
import stat
import struct
import sys
import warnings
import zipfile

import pytest

from isf.android import (
    adb_audit,
    apk_analyze,
    apk_signature as sig,
    axml,
    c2_ioc,
    device_audit,
    net_monitor,
    quarantine,
    rat_detect,
)
from isf.android.axml import AXMLError, extract_strings
from isf.plugins.android import run_net_monitor, run_rat_detect
from tests.conftest import make_ctx
from test_apk_signature import (
    ENTRIES,
    RSA_CERT,
    build_v1_apk,
    der_int,
    der_set,
    oid,
    octet,
    rsa_sign,
    seq,
    tlv,
    zip_bytes,
)


# ---------------------------------------------------------------------------
# H-5: AXML string-pool memory amplification
# ---------------------------------------------------------------------------

def _aliased_pool(string, count):
    """AXML whose ``count`` pool offsets all alias one UTF-16 string."""
    blob = struct.pack("<H", len(string)) + string.encode("utf-16-le") + b"\x00\x00"
    header_size = 28
    strings_start = header_size + 4 * count
    chunk_size = strings_start + len(blob)
    header = struct.pack("<HHI", 0x0001, header_size, chunk_size)
    header += struct.pack("<IIIII", count, 0, 0, strings_start, 0)
    header += b"".join(struct.pack("<I", 0) for _ in range(count))
    total = 8 + chunk_size
    return struct.pack("<HHI", 0x0003, 8, total) + header + blob


def test_axml_aliased_offsets_hit_cumulative_cap():
    # ~28 KB input logically decoding to 20M characters.
    data = _aliased_pool("A" * 10_000, 2_000)
    assert len(data) < 64 * 1024
    with pytest.raises(AXMLError, match="decoded size exceeds"):
        extract_strings(data)


def test_axml_aliased_offsets_share_cached_string():
    strings = extract_strings(_aliased_pool("shared", 3))
    assert strings == ["shared"] * 3
    assert strings[0] is strings[1] is strings[2]


def test_axml_extract_strings_enforces_input_size_cap(monkeypatch):
    monkeypatch.setattr(axml, "MAX_AXML_SIZE", 16)
    with pytest.raises(AXMLError, match="cap"):
        extract_strings(_aliased_pool("x", 1))


# ---------------------------------------------------------------------------
# H-6 / M-21: APK caps, duplicates, weak digests, corrupt deflate
# ---------------------------------------------------------------------------

def test_apk_analyze_does_not_testzip_by_default(tmp_path, monkeypatch):
    def explode(self):  # pragma: no cover - must not be called
        raise AssertionError("testzip() inflated the whole APK")

    monkeypatch.setattr(zipfile.ZipFile, "testzip", explode)
    path = tmp_path / "plain.apk"
    path.write_bytes(zip_bytes(ENTRIES))
    result = apk_analyze.analyze_apk(path)
    assert result["zip_ok"] is True
    assert result["zip_integrity_checked"] is False


def test_apk_zip_integrity_opt_in_catches_corrupt_entry(tmp_path):
    path = tmp_path / "corrupt.apk"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as zf:
        zf.writestr("AndroidManifest.xml",
                    "<manifest package='com.example.app'/>")
        zf.writestr("data.bin", b"D" * 64)
    data = bytearray(path.read_bytes())
    data[data.find(b"D" * 64)] ^= 0xFF
    path.write_bytes(bytes(data))
    checked = apk_analyze.analyze_apk(path, verify_zip_integrity=True)
    assert checked["zip_ok"] is False
    assert checked["zip_integrity_checked"] is True
    assert any("Corrupt entry" in f["detail"] for f in checked["findings"])


def test_signature_oversized_manifest_refused_before_read(tmp_path, monkeypatch):
    monkeypatch.setattr(sig, "MAX_MANIFEST_BYTES", 1024)
    entries = dict(ENTRIES)
    entries["META-INF/MANIFEST.MF"] = b"Manifest-Version: 1.0\r\n" + b"X" * 5000
    entries["META-INF/CERT.SF"] = b"Signature-Version: 1.0\r\n\r\n"
    path = tmp_path / "big-manifest.apk"
    path.write_bytes(zip_bytes(entries))
    result = sig.verify_apk_signature(path)
    assert result["schemes"]["v1"]["status"] == "FAILED"
    assert "exceeds the size cap" in result["schemes"]["v1"]["reason"]


def test_read_entry_capped_checks_declared_size_first(tmp_path):
    path = tmp_path / "entry.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.bin", b"\x00" * 100_000)
    with zipfile.ZipFile(path) as zf:
        info = zf.infolist()[0]
        with pytest.raises(sig.SignatureError, match="size cap"):
            sig._read_entry_capped(zf, info, 1024, "big.bin")


def _with_duplicate_entry(data, name="classes.dex"):
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(data)) as zin, \
            zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        for item in zin.infolist():
            zout.writestr(item.filename, zin.read(item.filename))
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            zout.writestr(name, b"second copy")
    return out.getvalue()


def test_v1_duplicate_entry_not_verified(tmp_path):
    path = tmp_path / "dup.apk"
    path.write_bytes(_with_duplicate_entry(build_v1_apk()))
    result = sig.verify_apk_signature(path)
    assert result["status"] == "FAILED"
    assert "duplicate ZIP entry" in result["schemes"]["v1"]["reason"]
    analysis = apk_analyze.analyze_apk(path)
    assert any("Duplicate ZIP" in f["detail"] for f in analysis["findings"])


def _build_md5_v1_apk():
    sections = [b"Manifest-Version: 1.0\r\n\r\n"]
    for name, data in ENTRIES.items():
        digest = base64.b64encode(hashlib.md5(data).digest()).decode()
        sections.append("Name: {}\r\nMD5-Digest: {}\r\n\r\n".format(
            name, digest).encode())
    manifest = b"".join(sections)
    sf_sections = [("Signature-Version: 1.0\r\nMD5-Digest-Manifest: {}\r\n\r\n"
                    .format(base64.b64encode(
                        hashlib.md5(manifest).digest()).decode())).encode()]
    for raw, name in zip(sections[1:], ENTRIES):
        digest = base64.b64encode(hashlib.md5(raw).digest()).decode()
        sf_sections.append("Name: {}\r\nMD5-Digest: {}\r\n\r\n".format(
            name, digest).encode())
    sf = b"".join(sf_sections)
    cert = sig.parse_certificate(RSA_CERT)
    issuer_node, _ = sig._parse_der(RSA_CERT)
    issuer_der = issuer_node.children()[0].children()[3].raw
    signer_info = seq(
        der_int(1),
        seq(issuer_der, der_int(int(cert["serial"], 16))),
        seq(oid(1, 2, 840, 113549, 2, 5), tlv(0x05, b"")),
        seq(oid(1, 2, 840, 113549, 1, 1, 1), tlv(0x05, b"")),
        octet(rsa_sign("md5", sf)),
    )
    pkcs7 = seq(
        oid(1, 2, 840, 113549, 1, 7, 2),
        tlv(0xA0, seq(
            der_int(1),
            der_set(seq(oid(1, 2, 840, 113549, 2, 5), tlv(0x05, b""))),
            seq(oid(1, 2, 840, 113549, 1, 7, 1)),
            tlv(0xA0, RSA_CERT),
            der_set(signer_info),
        )),
    )
    final = dict(ENTRIES)
    final["META-INF/MANIFEST.MF"] = manifest
    final["META-INF/CERT.SF"] = sf
    final["META-INF/CERT.RSA"] = pkcs7
    return zip_bytes(final)


def test_v1_md5_only_is_weak_not_verified(tmp_path):
    path = tmp_path / "md5.apk"
    path.write_bytes(_build_md5_v1_apk())
    result = sig.verify_apk_signature(path)
    assert result["status"] == "WEAK"
    assert result["schemes"]["v1"]["status"] == "WEAK"
    assert "MD5" in result["schemes"]["v1"]["reason"]
    assert result["signers"], "signer still reported for a WEAK verdict"
    analysis = apk_analyze.analyze_apk(path)
    assert any("WEAK" in f["detail"] for f in analysis["findings"])
    assert not any("unsigned" in f["detail"] for f in analysis["findings"])


def _corrupt_entry_deflate(data, name):
    with zipfile.ZipFile(io.BytesIO(data)) as zf:
        info = zf.getinfo(name)
    offset = info.header_offset
    name_len, extra_len = struct.unpack_from("<HH", data, offset + 26)
    start = offset + 30 + name_len + extra_len
    mutated = bytearray(data)
    for i in range(start, start + info.compress_size):
        mutated[i] = 0xFF
    return bytes(mutated)


def test_v1_corrupt_deflate_is_clean_failure(tmp_path):
    path = tmp_path / "corrupt-deflate.apk"
    path.write_bytes(_corrupt_entry_deflate(build_v1_apk(), "classes.dex"))
    result = sig.verify_apk_signature(path)  # must not raise
    assert result["status"] == "FAILED"
    assert result["schemes"]["v1"]["status"] == "FAILED"
    assert result["schemes"]["v1"]["reason"]


def test_analyze_corrupt_manifest_deflate_does_not_crash(tmp_path):
    entries = {
        "AndroidManifest.xml": b"<manifest package='com.example.app'/>"
        + b"<!-- pad -->" * 64,
        "classes.dex": b"dex\n035\x00",
    }
    path = tmp_path / "corrupt-manifest.apk"
    path.write_bytes(_corrupt_entry_deflate(zip_bytes(entries),
                                            "AndroidManifest.xml"))
    result = apk_analyze.analyze_apk(path)  # must not raise
    assert result["manifest"] is None
    assert result["manifest_source"] == "unreadable"


# ---------------------------------------------------------------------------
# M-22: quarantine
# ---------------------------------------------------------------------------

def test_quarantine_move_verify_failure_keeps_source(tmp_path, monkeypatch):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"only copy")
    monkeypatch.setattr(quarantine, "sha256_file", lambda path: "0" * 64)
    with pytest.raises(ValueError, match="verification"):
        quarantine.quarantine_file(sample, tmp_path / "q", move=True)
    assert sample.read_bytes() == b"only copy"


def test_quarantine_refuses_symlink_source_and_planted_dest(tmp_path):
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"victim")
    link = tmp_path / "link.bin"
    link.symlink_to(victim)
    with pytest.raises(ValueError, match="symlink"):
        quarantine.quarantine_file(link, tmp_path / "q")

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"payload")
    digest = hashlib.sha256(b"payload").hexdigest()
    qdir = tmp_path / "q2"
    qdir.mkdir()
    planted = qdir / "{}_sample.bin".format(digest[:12])
    planted.symlink_to(victim)
    with pytest.raises(ValueError):
        quarantine.quarantine_file(sample, qdir, move=True)
    assert victim.read_bytes() == b"victim"
    assert sample.read_bytes() == b"payload"


@pytest.mark.skipif(os.name != "posix", reason="POSIX permission bits")
def test_quarantine_restrictive_permissions(tmp_path):
    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"payload")
    qdir = tmp_path / "q"
    record = quarantine.quarantine_file(sample, qdir)
    assert stat.S_IMODE(qdir.stat().st_mode) == 0o700
    stored = qdir / record["stored_name"]
    assert stat.S_IMODE(stored.stat().st_mode) == 0o600
    assert stat.S_IMODE((qdir / (record["stored_name"] + ".json"))
                         .stat().st_mode) == 0o600
    assert stat.S_IMODE((qdir / "quarantine.log").stat().st_mode) == 0o600
    dest = tmp_path / "out"
    dest.mkdir()
    quarantine.restore_file(qdir, record["stored_name"], dest)
    assert stat.S_IMODE((dest / "sample.bin").stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# M-23: ADB bounded capture + UNKNOWN verdicts; device audit strings
# ---------------------------------------------------------------------------

def test_adb_default_runner_capture_is_bounded():
    code, output = adb_audit._default_runner(
        [sys.executable, "-c",
         "import sys; sys.stdout.write('x' * (8 * 1024 * 1024))"], 10)
    assert len(output) <= adb_audit.MAX_PACKAGE_OUTPUT_BYTES
    assert code != 0  # stopped at the cap, not a clean full capture


def _adb_runner_empty(argv, timeout):
    if argv[1:2] == ["devices"]:
        return 0, "List of devices attached\nSERIAL1234\tdevice model:Pixel\n"
    return 0, "\n"


def test_adb_unknown_checks_are_inconclusive_not_clean():
    result = adb_audit.audit_own_device(
        True, runner=_adb_runner_empty,
        which=lambda name: "/usr/bin/adb")
    assert result["status"] == "ok"
    assert result["unknown_count"] > 0
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["grade"] == "INCONCLUSIVE"


def test_adb_false_string_ownership_runs_nothing():
    calls = []

    def runner(argv, timeout):
        calls.append(argv)
        return 0, ""

    result = adb_audit.audit_own_device(
        "false", runner=runner, which=lambda name: "/usr/bin/adb")
    assert result["status"] == "declined"
    assert result["verdict"] == "INCONCLUSIVE"
    assert calls == []


CLEAN_DEVICE = {
    "rooted": False, "su_files": [], "build_tags": "release-keys",
    "adb_enabled": False, "developer_options": False,
    "screen_lock": True, "encryption": True, "unknown_sources": False,
    "api_level": 34, "installed_apps": [
        {"package": "com.example.app",
         "permissions": ["android.permission.INTERNET"]}],
}


def test_device_audit_false_strings_not_parsed_as_true():
    data = dict(CLEAN_DEVICE, rooted="false", adb_enabled="false",
                developer_options="false", screen_lock="true",
                encryption="true", unknown_sources="false")
    result = device_audit.audit_device(data)
    assert result["failed"] == 0
    assert result["verdict"] == "CLEAN"
    # "false" screen lock must FAIL, not pass as truthy.
    result = device_audit.audit_device(dict(CLEAN_DEVICE, screen_lock="false"))
    checks = {c["check"]: c["status"] for c in result["checks"]}
    assert checks["Screen lock"] == "FAIL"


def test_device_audit_unknown_is_inconclusive():
    result = device_audit.audit_device({})
    assert result["unknown"] == len(result["checks"])
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["grade"] == "INCONCLUSIVE"


# ---------------------------------------------------------------------------
# M-24: plugin crashes, verdict parsing, duplicate indicators
# ---------------------------------------------------------------------------

def test_net_monitor_bare_domain_is_not_a_parse_error():
    result = net_monitor.analyze_connections(["example.com"])
    assert result["errors"] == 0
    assert result["verdict"] == "CLEAN"
    plugin_result = run_net_monitor(make_ctx(target="example.com"))
    assert plugin_result is not None
    assert plugin_result.extra["score"] == 0


def test_net_monitor_bad_input_is_inconclusive():
    result = net_monitor.analyze_connections(["not-a-connection"])
    assert result["errors"] == 1
    assert result["verdict"] == "INCONCLUSIVE"
    assert result["grade"] == "INCONCLUSIVE"
    assert net_monitor.check_domain("not a domain")["verdict"] == "INCONCLUSIVE"
    plugin_result = run_net_monitor(make_ctx(target="not-a-connection"))
    assert plugin_result is not None
    assert any(row["value"] == "INCONCLUSIVE" for row in plugin_result.rows)


def test_duplicate_indicators_do_not_inflate_scores():
    single = rat_detect.analyze_rat_indicators(
        permissions=["android.permission.SEND_SMS"],
        components=[".SmsReceiver"],
        network_indicators=[{"host": "203.0.113.10", "port": 4444}])
    repeated = rat_detect.analyze_rat_indicators(
        permissions=["android.permission.SEND_SMS"] * 10,
        components=[".SmsReceiver"] * 10,
        network_indicators=[{"host": "203.0.113.10", "port": 4444}] * 10)
    assert repeated["score"] == single["score"]
    assert repeated["dangerous_permission_count"] == 1

    rules, _ = c2_ioc.validate_rules({"domains": ["evil.example"]})
    once = c2_ioc.match_indicators(["evil.example"], rules)
    many = c2_ioc.match_indicators(["evil.example"] * 10, rules)
    assert many["score"] == once["score"] == 30
    assert many["matched"] == 1

    conn_once = net_monitor.analyze_connections(["203.0.113.10:4444"])
    conn_many = net_monitor.analyze_connections(["203.0.113.10:4444"] * 10)
    assert conn_many["score"] == conn_once["score"]
    assert conn_many["suspicious"] == 1


def test_c2_bad_observable_is_inconclusive_not_crash():
    rules, _ = c2_ioc.validate_rules({"domains": ["evil.example"]})
    result = c2_ioc.match_indicators(["", "evil.example"], rules)
    assert result["errors"] == 1
    assert result["verdict"] == "INCONCLUSIVE"


def test_plugin_rat_invalid_package_is_inconclusive(tmp_path):
    path = tmp_path / "badpkg.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml",
                    "<manifest package='not a package!!'/>")
        zf.writestr("classes.dex", b"dex\n035\x00")
    result = run_rat_detect(make_ctx(options={"file": str(path)}))
    assert result is not None
    assert result.extra["verdict"] == "INCONCLUSIVE"
