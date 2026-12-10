"""Regression tests for the 2026-12-03 security hardening pass.

Every test here pins one fixed vulnerability (or one audited
behaviour) so a future change cannot silently reintroduce it.
All tests are offline: fixtures are built in tmp_path.
"""

import json
import runpy
import zipfile

import pytest

from isf.android import (
    MAX_OBSERVABLE_LENGTH,
    is_safe_stored_name,
    read_text_capped,
)
from isf.android import apk_analyze, c2_ioc, device_audit, forensic_log, net_monitor, quarantine
from isf.android.apk_analyze import manifest_from_axml_strings
from isf.core import utils as utils_mod
from tests.conftest import make_ctx

CLEAN_MANIFEST = """<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.cleanapp">
  <uses-sdk android:minSdkVersion="30" android:targetSdkVersion="34" />
  <uses-permission android:name="android.permission.INTERNET" />
  <application android:label="Clean App" android:allowBackup="false">
    <activity android:name=".MainActivity" />
  </application>
</manifest>
"""


def _make_apk(path, manifest_text=CLEAN_MANIFEST, extra=None):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("AndroidManifest.xml", manifest_text)
        zf.writestr("classes.dex", b"\x64\x65\x78\x0a" + b"\x00" * 32)
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return path


def _quarantine_sample(tmp_path, name="sample.apk"):
    src = tmp_path / name
    src.write_bytes(b"fake-sample-bytes")
    qdir = tmp_path / "quarantine"
    record = quarantine.quarantine_file(src, qdir)
    return src, qdir, record


# ---------------------------------------------------------------------------
# Shared helpers: read_text_capped / is_safe_stored_name
# ---------------------------------------------------------------------------

def test_read_text_capped_ok(tmp_path):
    path = tmp_path / "a.txt"
    path.write_text("hello", encoding="utf-8")
    assert read_text_capped(path, 100) == "hello"


def test_read_text_capped_missing(tmp_path):
    with pytest.raises(FileNotFoundError):
        read_text_capped(tmp_path / "nope.txt", 100)


def test_read_text_capped_over_limit(tmp_path):
    path = tmp_path / "big.txt"
    path.write_bytes(b"x" * 200)
    with pytest.raises(ValueError, match="over the 100-byte limit"):
        read_text_capped(path, 100)


def test_is_safe_stored_name():
    assert is_safe_stored_name("abc123def_sample.apk")
    assert is_safe_stored_name("a.json")
    for bad in ("../etc/passwd", "a/b", "a\\b", "", "..", ".hidden",
                "a..b", "/abs/path", "C:\\evil", "name with space"):
        assert not is_safe_stored_name(bad), bad


# ---------------------------------------------------------------------------
# HIGH — quarantine path traversal (stored name is user input)
# ---------------------------------------------------------------------------

def test_quarantine_verify_rejects_traversal(tmp_path):
    _src, qdir, _record = _quarantine_sample(tmp_path)
    for bad in ("../victim", "..\\victim", "sub/evil", "/etc/passwd", ".."):
        with pytest.raises(ValueError, match="Unsafe quarantine stored name"):
            quarantine.verify_quarantine(qdir, bad)


def test_quarantine_restore_rejects_traversal(tmp_path):
    _src, qdir, _record = _quarantine_sample(tmp_path)
    dest = tmp_path / "out"
    dest.mkdir()
    with pytest.raises(ValueError, match="Unsafe quarantine stored name"):
        quarantine.restore_file(qdir, "../../outside", dest)


def test_quarantine_restore_never_writes_outside(tmp_path):
    """A crafted record must not let restore copy an arbitrary file.

    Plant a record whose stored_name escapes the quarantine dir and
    whose file exists outside it: restore must refuse before any
    copy happens.
    """
    _src, qdir, _record = _quarantine_sample(tmp_path)
    outside = tmp_path / "secret.txt"
    outside.write_text("secret")
    dest = tmp_path / "out"
    dest.mkdir()
    assert not (dest / "secret.txt").exists()
    with pytest.raises(ValueError):
        quarantine.restore_file(qdir, "../secret.txt", dest)
    assert not (dest / "secret.txt").exists()


def test_quarantine_list_skips_crafted_traversal_metadata(tmp_path):
    _src, qdir, record = _quarantine_sample(tmp_path)
    crafted = qdir / "evil.json"
    crafted.write_text(json.dumps({
        "stored_name": "../../etc/passwd",
        "sha256": "0" * 64,
        "original_name": "evil",
        "size_bytes": 1,
    }), encoding="utf-8")
    records = quarantine.list_quarantine(qdir)
    assert [r["stored_name"] for r in records] == [record["stored_name"]]


def test_quarantine_refuses_symlinked_directory(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    src = tmp_path / "sample.apk"
    src.write_bytes(b"x")
    with pytest.raises(ValueError, match="symlinked quarantine"):
        quarantine.quarantine_file(src, link)


def test_quarantine_verify_refuses_symlinked_sample(tmp_path):
    _src, qdir, record = _quarantine_sample(tmp_path)
    stored = qdir / record["stored_name"]
    stored.unlink()
    stored.symlink_to(_src)
    result = quarantine.verify_quarantine(qdir, record["stored_name"])
    assert result["ok"] is False
    assert result["present"] is False


# ---------------------------------------------------------------------------
# MEDIUM — APK ZIP bomb / decompression limits
# ---------------------------------------------------------------------------

def test_apk_total_uncompressed_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(apk_analyze, "MAX_TOTAL_UNCOMPRESSED_BYTES", 1000)
    apk = _make_apk(tmp_path / "big.apk", extra={"big.bin": b"x" * 2000})
    with pytest.raises(ValueError, match="possible ZIP bomb"):
        apk_analyze.analyze_apk(apk)


def test_apk_entry_count_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(apk_analyze, "MAX_APK_ENTRIES", 2)
    apk = _make_apk(
        tmp_path / "many.apk",
        extra={"a.txt": b"a", "b.txt": b"b", "c.txt": b"c"},
    )
    with pytest.raises(ValueError, match="over the 2-entry limit"):
        apk_analyze.analyze_apk(apk)


def test_apk_oversized_manifest_reported_once(tmp_path, monkeypatch):
    monkeypatch.setattr(apk_analyze, "MAX_MANIFEST_BYTES", 10)
    apk = _make_apk(tmp_path / "huge-manifest.apk")
    result = apk_analyze.analyze_apk(apk)
    oversized = [f for f in result["findings"]
                 if "exceeds the 10-byte parse limit" in f["detail"]]
    assert len(oversized) == 1
    assert oversized[0]["weight"] == 20
    assert result["manifest"] is None


def test_axml_component_classification_no_substring_fp():
    manifest = manifest_from_axml_strings([
        "com.example.ServiceHelper",
        "com.example.MyServiceManager",
        "com.example.FooService",
        "com.example.SmsReceiver",
        "com.example.ReceiverHelper",
        "com.example.MainActivity",
    ])
    assert manifest["services"] == ["com.example.FooService"]
    assert manifest["receivers"] == ["com.example.SmsReceiver"]
    assert manifest["activities"] == ["com.example.MainActivity"]


# ---------------------------------------------------------------------------
# MEDIUM — unbounded file reads (log / device report / connections)
# ---------------------------------------------------------------------------

def test_forensic_log_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(forensic_log, "MAX_LOG_FILE_BYTES", 10)
    log = tmp_path / "huge.log"
    log.write_bytes(b"x" * 100)
    with pytest.raises(ValueError, match="over the 10-byte limit"):
        forensic_log.analyze_log_file(log)


def test_forensic_log_line_cap_streamed(tmp_path, monkeypatch):
    monkeypatch.setattr(forensic_log, "MAX_LOG_LINES", 3)
    log = tmp_path / "many.log"
    log.write_text("\n".join("line {}".format(i) for i in range(10)), encoding="utf-8")
    with pytest.raises(ValueError, match="line limit"):
        forensic_log.analyze_log_file(log)


def test_forensic_log_still_works_streamed(tmp_path):
    log = tmp_path / "a.log"
    log.write_text(
        "2026-01-02 03:04:05 App: su root granted\n"
        "2026-01-02 03:04:06 App: normal line\n",
        encoding="utf-8",
    )
    result = forensic_log.analyze_log_file(log)
    assert result["suspicious_count"] == 1
    assert result["evidence"]["sha256"]
    assert result["evidence"]["line_count"] == 2


def test_device_report_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(device_audit, "MAX_JSON_FILE_BYTES", 10)
    report = tmp_path / "report.json"
    report.write_text(json.dumps({"rooted": False}), encoding="utf-8")
    with pytest.raises(ValueError, match="over the 10-byte limit"):
        device_audit.load_device_report(report)


def test_connections_file_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(net_monitor, "MAX_CONNECTIONS_FILE_BYTES", 10)
    path = tmp_path / "conns.txt"
    path.write_bytes(b"x" * 100)
    with pytest.raises(ValueError, match="over the 10-byte limit"):
        net_monitor.load_connections_file(path)


# ---------------------------------------------------------------------------
# LOW — C2 IOC regex ReDoS + rule caps + observable caps
# ---------------------------------------------------------------------------

def test_ioc_long_pattern_dropped():
    rules, warnings = c2_ioc.validate_rules({
        "domains": [], "ips": [], "hashes": [], "ports": [],
        "url_patterns": ["a" * 600, "/gate\\.php"],
        "user_agents": [],
    })
    assert rules["url_patterns"] == ["/gate\\.php"]
    assert any("unsafe IOC URL pattern" in w for w in warnings)


def test_ioc_nested_quantifier_pattern_dropped():
    rules, warnings = c2_ioc.validate_rules({
        "domains": [], "ips": [], "hashes": [], "ports": [],
        "url_patterns": ["(a+)+$", "(?:\\w*)*evil", "/gate\\.php"],
        "user_agents": [],
    })
    assert rules["url_patterns"] == ["/gate\\.php"]
    assert sum("unsafe IOC URL pattern" in w for w in warnings) == 2


def test_ioc_rules_file_size_cap(tmp_path, monkeypatch):
    # load_rules() imports the cap from isf.android at call time.
    monkeypatch.setattr("isf.android.MAX_RULES_FILE_BYTES", 10)
    path = tmp_path / "rules.json"
    path.write_text(json.dumps({"domains": ["example.com"]}), encoding="utf-8")
    with pytest.raises(ValueError, match="over the 10-byte limit"):
        c2_ioc.load_rules(path)


def test_ioc_observable_length_cap():
    rules, _warnings = c2_ioc.validate_rules({
        "domains": [], "ips": [], "hashes": [], "ports": [],
        "url_patterns": [], "user_agents": [],
    })
    with pytest.raises(ValueError, match="over the"):
        c2_ioc.match_ioc("x" * (MAX_OBSERVABLE_LENGTH + 1), rules)


def test_ioc_observable_count_cap(monkeypatch):
    monkeypatch.setattr(c2_ioc, "MAX_OBSERVABLES", 2)
    rules, _warnings = c2_ioc.validate_rules({
        "domains": [], "ips": [], "hashes": [], "ports": [],
        "url_patterns": [], "user_agents": [],
    })
    with pytest.raises(ValueError, match="over the 2 limit"):
        c2_ioc.match_indicators(["a.com", "b.com", "c.com"], rules)


def test_ioc_hash_file_size_cap(tmp_path, monkeypatch):
    monkeypatch.setattr(c2_ioc, "MAX_HASH_FILE_BYTES", 10)
    path = tmp_path / "sample.bin"
    path.write_bytes(b"x" * 100)
    with pytest.raises(ValueError, match="hash limit"):
        c2_ioc.hash_file_sha256(path)


def test_c2_plugin_observables_file_size_cap(tmp_path, monkeypatch):
    from isf.plugins.android import run_c2_ioc

    monkeypatch.setattr("isf.android.MAX_JSON_FILE_BYTES", 10)
    path = tmp_path / "obs.json"
    path.write_text(json.dumps(["example.com"] * 50), encoding="utf-8")
    ctx = make_ctx(options={"file": str(path)})
    assert run_c2_ioc(ctx) is None


# ---------------------------------------------------------------------------
# LOW — ip_api_lookup validates the IP it interpolates into the URL
# ---------------------------------------------------------------------------

def test_ip_api_lookup_rejects_non_ipv4(monkeypatch):
    called = []

    class _ExplodingSession:
        def get(self, *args, **kwargs):
            called.append(args)
            raise AssertionError("network must not be reached")

    monkeypatch.setattr(
        utils_mod, "get_session", lambda timeout=10, retries=1: _ExplodingSession()
    )
    assert utils_mod.ip_api_lookup("8.8.8.8/../../etc", timeout=5) is None
    assert utils_mod.ip_api_lookup("not-an-ip", timeout=5) is None
    assert utils_mod.ip_api_lookup("2001:db8::1", timeout=5) is None
    assert called == []


# ---------------------------------------------------------------------------
# Plugin wrapper error paths (missing input must return None, never crash)
# ---------------------------------------------------------------------------

def test_plugin_wrappers_missing_input_return_none(tmp_path):
    from isf.plugins.android import (
        run_apk_analyze,
        run_c2_ioc,
        run_device_audit,
        run_forensic_log,
        run_net_monitor,
        run_quarantine,
        run_rat_detect,
    )

    missing = str(tmp_path / "does-not-exist.apk")
    assert run_rat_detect(make_ctx(options={"file": missing})) is None
    assert run_apk_analyze(make_ctx(options={"file": missing})) is None
    # net-monitor records an unparseable record as an error row
    # (by design) instead of returning None — it must not crash.
    net_result = run_net_monitor(make_ctx(target="not a valid record !!!"))
    assert net_result is not None
    assert net_result.extra["score"] == 0
    assert any(f["type"] == "error" for f in net_result.extra["findings"])
    assert run_device_audit(make_ctx(options={"file": missing})) is None
    assert run_forensic_log(make_ctx(options={"file": missing})) is None
    assert run_c2_ioc(make_ctx(options={"ioc_file": missing})) is None


def test_quarantine_unknown_mode_returns_none():
    from isf.plugins.android import run_quarantine

    assert run_quarantine(make_ctx(options={"mode": "explode"})) is None


def test_quarantine_list_mode_empty_dir(tmp_path):
    from isf.plugins.android import run_quarantine

    result = run_quarantine(make_ctx(options={
        "mode": "list", "quarantine_dir": str(tmp_path / "empty-q"),
    }))
    assert result is not None
    assert "0 sample(s)" in result.summary


def test_c2_ioc_plugin_bad_observables_json(tmp_path):
    from isf.plugins.android import run_c2_ioc

    path = tmp_path / "obs.json"
    path.write_text('{"not": "a list"}', encoding="utf-8")
    assert run_c2_ioc(make_ctx(options={"file": str(path)})) is None


# ---------------------------------------------------------------------------
# Coverage: python -m isf entry point
# ---------------------------------------------------------------------------

def test_python_m_isf_version(monkeypatch, capsys):
    monkeypatch.setattr("sys.argv", ["isf", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("isf", run_name="__main__")
    assert exc.value.code == 0
    assert "ISF 8.0.0" in capsys.readouterr().out
