"""ISF Android Security & Malware Intelligence (v8.0.0).

Seven defensive tools, built on the independent engines in
``isf/android/``. Analysis is static and offline over files the
user supplies — an APK, a log file, a connection list, a device
report, or a suspicious sample. Nothing executes code. The one
device-touching path is device-audit --adb: fixed read-only queries
on the user's own device after explicit ownership confirmation.

Tools:
  rat-detect    RAT / spyware behaviour indicators in an APK
  apk-analyze           APK manifest, permissions, certificate, integrity
  net-monitor   Suspicious connections and DNS indicators
  c2-ioc                Command-and-control IOC matching
  device-audit  Device posture from a report, or own-device ADB audit
  forensic-log  Forensic log analysis with evidence metadata
  quarantine    Safe sample isolation (copy, never execute)

Only test files, devices and systems you own or are authorized to test.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Optional

from isf.android import INCONCLUSIVE, adb_audit, apk_analyze, c2_ioc, device_audit, forensic_log, net_monitor, quarantine, rat_detect
from isf.android import parse_bool_strict
from isf.core.report import ToolResult
from isf.core.utils import escape_markup
from isf.plugins import Plugin, ToolContext

logger = logging.getLogger("isf")

CATEGORY = "Android Security & Malware Intelligence"


def _default_quarantine_dir() -> str:
    """``~/.isf/quarantine``, falling back to ``./.isf/quarantine``.

    ``Path.home()`` can raise ``RuntimeError`` when no home directory
    can be determined; that must not kill ISF at import time.
    """
    try:
        return str(Path.home() / ".isf" / "quarantine")
    except (RuntimeError, OSError):
        return str(Path.cwd() / ".isf" / "quarantine")


DEFAULT_QUARANTINE_DIR = _default_quarantine_dir()


def _prompt(prompt: str) -> Optional[str]:
    """Ask a menu question; None on EOF / Ctrl-C (clean cancel).

    Raw ``input()`` raised ``EOFError``/``KeyboardInterrupt`` out of
    the tool when stdin closed mid-question. Callers treat None as
    "cancelled" and return a clean result instead of a traceback.
    """
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        return None


def _input_file(ctx: ToolContext, prompt: str) -> Optional[str]:
    """Return the file path from --file / -t, or prompt in menu mode."""
    value = ctx.options.get("file") or ctx.target
    if value:
        return str(value)
    return ctx.ask(prompt, key="file")


def _label_rows(pairs: list[tuple[str, str]]) -> list[dict[str, str]]:
    return [{"label": label, "value": value} for label, value in pairs]


def _inconclusive(tool: str, name: str, target: str,
                  reason: str) -> ToolResult:
    """Classify bad input as INCONCLUSIVE, never as a clean result."""
    rows = _label_rows([
        ("Verdict", INCONCLUSIVE),
        ("Reason", reason),
    ])
    return ToolResult(
        tool, name, target, rows,
        "{} inconclusive: {}".format(name, reason),
        {"score": 0, "verdict": INCONCLUSIVE, "grade": INCONCLUSIVE,
         "incomplete": True})


# ---------------------------------------------------------------------------
# 1. Android RAT Detection Engine
# ---------------------------------------------------------------------------

def run_rat_detect(ctx: ToolContext) -> Optional[ToolResult]:
    """[26] Detect RAT / spyware indicators in an APK (static only)."""
    apk_path = _input_file(ctx, "\n[?] Enter APK path (e.g. sample.apk): ")
    if not apk_path:
        ctx.console.print("[red][!] No APK path entered.[/red]")
        return None
    try:
        apk = apk_analyze.analyze_apk(apk_path)
    except (FileNotFoundError, ValueError) as exc:
        ctx.console.print("[red][!] APK analysis failed: {}[/red]".format(escape_markup(exc)))
        return None
    manifest = apk.get("manifest") or {}
    components = (
        manifest.get("activities", []) + manifest.get("services", [])
        + manifest.get("receivers", []) + manifest.get("providers", [])
    )
    try:
        result = rat_detect.analyze_rat_indicators(
            permissions=manifest.get("permissions", []),
            components=components,
            package_name=manifest.get("package", ""),
        )
    except (ValueError, TypeError) as exc:
        return _inconclusive("rat-detect", "Android RAT Detection",
                             apk_path, str(exc))
    rows = _label_rows([
        ("APK", apk["file_name"]),
        ("Package", manifest.get("package", "(unknown)")),
        ("SHA-256", apk["sha256"]),
        ("Risk score", "{}/100 (Grade {})".format(result["score"], result["grade"])),
        ("Verdict", result["verdict"]),
        ("Dangerous permissions", str(result["dangerous_permission_count"])),
        ("Categories hit", ", ".join(result["categories"]) or "none"),
    ])
    for finding in result["findings"][:12]:
        rows.append({"label": "Finding (+{})".format(finding["weight"]), "value": finding["detail"]})
    if len(result["findings"]) > 12:
        rows.append({"label": "More findings", "value": "{} more (see JSON report)".format(len(result["findings"]) - 12)})
    summary = ("RAT detection for {}: risk {}/100 ({}). {} finding(s). "
               "Indicator evidence listed above with risk weights.".format(
                   apk["file_name"], result["score"], result["verdict"], len(result["findings"])))
    return ToolResult("rat-detect", "Android RAT Detection", apk_path, rows,
                      summary, {"score": result["score"], "findings": result["findings"]})


# ---------------------------------------------------------------------------
# 2. APK Security Analysis Engine
# ---------------------------------------------------------------------------

def _signature_text(apk: dict) -> str:
    signature = apk.get("signature") or {}
    schemes = ", ".join(
        "{} {}".format(name.upper().replace("_", "."), scheme["status"])
        for name, scheme in (signature.get("schemes") or {}).items()
        if scheme.get("present"))
    return "{} ({})".format(signature.get("status", "UNSIGNED"),
                            schemes or "no signature scheme")


def _signer_text(apk: dict) -> str:
    signers = (apk.get("signature") or {}).get("signers") or []
    if not signers:
        return "none"
    cert = signers[0]
    validity = "expired" if cert.get("expired") else (
        "not yet valid" if cert.get("not_yet_valid") else "valid")
    return "{} | SHA-256 {} | {} to {} ({})".format(
        cert.get("subject", ""), cert.get("fingerprint_sha256", ""),
        cert.get("not_before", "")[:10], cert.get("not_after", "")[:10],
        validity)


def run_apk_analyze(ctx: ToolContext) -> Optional[ToolResult]:
    """[27] Analyse an APK: manifest, permissions, certificate, integrity."""
    apk_path = _input_file(ctx, "\n[?] Enter APK path (e.g. sample.apk): ")
    if not apk_path:
        ctx.console.print("[red][!] No APK path entered.[/red]")
        return None
    try:
        apk = apk_analyze.analyze_apk(apk_path)
    except (FileNotFoundError, ValueError) as exc:
        ctx.console.print("[red][!] APK analysis failed: {}[/red]".format(escape_markup(exc)))
        return None
    manifest = apk.get("manifest") or {}
    classified = apk.get("permission_classification", {})
    rows = _label_rows([
        ("APK", apk["file_name"]),
        ("Size", "{} bytes".format(apk["size_bytes"])),
        ("SHA-256", apk["sha256"]),
        ("ZIP structure", "OK" if apk["zip_ok"] else "FAILED"),
        ("Package", manifest.get("package", "(unknown)")),
        ("Version", "{} ({})".format(manifest.get("version_name") or "-", manifest.get("version_code") if manifest.get("version_code") is not None else "-")),
        ("SDK", "min {} / target {}".format(manifest.get("min_sdk") or "-", manifest.get("target_sdk") or "-")),
        ("Manifest", "{} (parsed in full)".format(apk["manifest_source"])),
        ("Components", "{} declared, {} exported".format(
            len(manifest.get("components", [])),
            sum(1 for c in manifest.get("components", []) if c.get("exported_effective") is True))),
        ("Permissions", "{} total, {} dangerous".format(
            len(manifest.get("permissions", [])), classified.get("dangerous_count", 0))),
        ("Dangerous permissions", ", ".join(classified.get("dangerous", [])[:8]) or "none"),
        ("DEX files", str(apk["dex_count"])),
        ("Native libraries", str(len(apk["native_libs"]))),
        ("Certificate files", ", ".join(apk["cert_files"]) or "none"),
        ("Signature", _signature_text(apk)),
        ("Signer", _signer_text(apk)),
        ("Signers", str((apk.get("signature") or {}).get("signer_count", 0))),
        ("Signer history", "; ".join(
            c.get("subject", "") for c in
            (apk.get("signature") or {}).get("signer_history", [])) or "none"),
        ("Exported unprotected", str(
            (apk.get("manifest_deep") or {}).get(
                "unprotected_exported_count", 0))),
        ("Browsable deep links", str(
            (apk.get("manifest_deep") or {}).get(
                "browsable_deep_link_count", 0))),
        ("Permission combinations", "; ".join(
            c["title"] for c in
            (apk.get("manifest_deep") or {}).get(
                "permission_combinations", [])) or "none"),
        ("Risk score", "{}/100 (Grade {})".format(apk["score"], apk["grade"])),
        ("Verdict", apk["verdict"]),
    ])
    for finding in apk["findings"][:10]:
        rows.append({"label": "Finding (+{})".format(finding["weight"]), "value": finding["detail"]})
    summary = ("APK analysis for {}: risk {}/100 ({}). Manifest parsed "
               "in full from {}; signature {}.".format(
                   apk["file_name"], apk["score"], apk["verdict"], apk["manifest_source"],
                   (apk.get("signature") or {}).get("status", "UNSIGNED")))
    return ToolResult("apk-analyze", "APK Security Analysis", apk_path, rows,
                      summary, {"score": apk["score"], "sha256": apk["sha256"],
                      "signature": apk.get("signature")},
                      findings=list(apk.get("findings_unified") or []))


# ---------------------------------------------------------------------------
# 3. Android Network Threat Monitor
# ---------------------------------------------------------------------------

def run_net_monitor(ctx: ToolContext) -> Optional[ToolResult]:
    """[28] Analyse supplied connections / domains for C2 indicators."""
    source = ctx.options.get("file") or ctx.target
    if not source:
        source = ctx.ask("\n[?] Enter a connection file, domain or IP: ", key="file")
    if not source:
        ctx.console.print("[red][!] No input entered.[/red]")
        return None
    source = str(source)
    # An explicit --file that does not exist is a typo, not a
    # connection string to analyse as CLEAN.
    if ctx.options.get("file") and not Path(source).exists():
        ctx.console.print(
            "[red][!] File not found: {}[/red]".format(escape_markup(source)))
        return None
    try:
        if Path(source).exists():
            connections = net_monitor.load_connections_file(source)
            result = net_monitor.analyze_connections(connections)
            target = source
        else:
            result = net_monitor.analyze_connections([source])
            target = source
    except (FileNotFoundError, ValueError, TypeError) as exc:
        return _inconclusive("net-monitor",
                             "Android Network Threat Monitor",
                             source, str(exc))
    rows = _label_rows([
        ("Input", target),
        ("Connections checked", str(result["total"])),
        ("Suspicious", str(result["suspicious"])),
        ("Parse errors", str(result["errors"])),
        ("Risk score", "{}/100 (Grade {})".format(result["score"], result["grade"])),
        ("Verdict", result["verdict"]),
    ])
    for finding in result["findings"][:12]:
        rows.append({"label": "Finding (+{})".format(finding["weight"]), "value": finding["detail"]})
    summary = ("Network threat monitor: {}/{} connection(s) suspicious, "
               "risk {}/100 ({}).".format(result["suspicious"], result["total"],
                                          result["score"], result["verdict"]))
    return ToolResult("net-monitor", "Android Network Threat Monitor", target, rows,
                      summary, {"score": result["score"], "findings": result["findings"]})


# ---------------------------------------------------------------------------
# 4. Command-and-Control Indicator Intelligence
# ---------------------------------------------------------------------------

def run_c2_ioc(ctx: ToolContext) -> Optional[ToolResult]:
    """[29] Match observables (domains/IPs/hashes/URLs) against IOC rules."""
    rules_path = ctx.options.get("ioc_file")
    try:
        rules, warnings = c2_ioc.load_rules(rules_path)
    except (FileNotFoundError, ValueError) as exc:
        ctx.console.print("[red][!] IOC rules failed to load: {}[/red]".format(escape_markup(exc)))
        return None
    for warning in warnings:
        ctx.console.print("[yellow][!] {}[/yellow]".format(escape_markup(warning)))
    source = ctx.options.get("file") or ctx.target
    if not source:
        source = ctx.ask("\n[?] Enter an observable (domain, IP, hash or URL): ", key="file")
    if not source:
        ctx.console.print("[red][!] No observable entered.[/red]")
        return None
    source = str(source)
    try:
        if Path(source).exists():
            # Size-capped read (see isf.android.read_text_capped):
            # an unbounded read let a huge observables file exhaust
            # memory before matching started.
            from isf.android import MAX_JSON_FILE_BYTES, read_text_capped

            text = read_text_capped(
                Path(source), MAX_JSON_FILE_BYTES, errors="ignore"
            )
            if source.lower().endswith(".json"):
                data = json.loads(text)
                if not isinstance(data, list):
                    raise ValueError("Observables JSON must be a list")
                if not all(isinstance(item, str) for item in data):
                    raise ValueError("Observables JSON must be a list of strings")
                observables = list(data)
            else:
                observables = [line.strip() for line in text.splitlines() if line.strip()]
        else:
            observables = [source]
    except (ValueError, OSError) as exc:
        ctx.console.print("[red][!] Could not read observables: {}[/red]".format(escape_markup(exc)))
        return None
    if not observables:
        ctx.console.print("[red][!] No observables to check.[/red]")
        return None
    try:
        result = c2_ioc.match_indicators(observables, rules)
    except (ValueError, TypeError) as exc:
        return _inconclusive("c2-ioc", "C2 Indicator Intelligence",
                             source, str(exc))
    rows = _label_rows([
        ("Observables checked", str(result["total"])),
        ("Matched", str(result["matched"])),
        ("Risk score", "{}/100".format(result["score"])),
        ("Verdict", result.get("verdict", INCONCLUSIVE)),
        ("Parse errors", str(result.get("errors", 0))),
        ("Rules loaded", "domains={}, ips={}, hashes={}, ports={}, url_patterns={}".format(
            len(rules["domains"]), len(rules["ips"]), len(rules["hashes"]),
            len(rules["ports"]), len(rules["url_patterns"]))),
    ])
    for item in result["matches"][:12]:
        for hit in item["matches"]:
            rows.append({"label": "Match ({})".format(hit["severity"]),
                         "value": "{} -> {} ({})".format(item["observable"], hit["type"], hit["value"])})
    summary = ("C2 IOC intelligence: {}/{} observable(s) matched known "
               "indicators, risk {}/100. Match evidence listed above.".format(
                   result["matched"], result["total"], result["score"]))
    return ToolResult("c2-ioc", "C2 Indicator Intelligence", source, rows,
                      summary, {"score": result["score"], "matches": result["matches"]})


# ---------------------------------------------------------------------------
# 5. Android Device Security Auditor
# ---------------------------------------------------------------------------

def _run_adb_audit(ctx: ToolContext) -> Optional[ToolResult]:
    """Read-only ADB audit of the user's OWN device (Phase 3).

    Ownership is confirmed before any adb command runs: in the menu
    the user types an explicit confirmation and picks the serial;
    in CLI mode --authorize is the confirmation.  Declining runs
    zero adb commands.
    """
    serial = ctx.options.get("adb_serial") or None
    tcp_target = ctx.options.get("adb_tcp") or None
    if ctx.interactive:
        ctx.console.print(
            "[yellow]ADB audit runs read-only checks on your OWN "
            "device only.[/yellow]")
        answer = _prompt(
            "Confirm this is your own device and you authorize the "
            "read-only audit? (yes/no): ")
        answer = (answer or "").lower()
        if answer not in ("yes", "y"):
            ctx.console.print("[red][!] Ownership not confirmed; "
                              "no ADB command ran.[/red]")
            return None
        if not serial and not tcp_target:
            listing = adb_audit.list_devices()
            devices = listing.get("devices", [])
            if listing.get("status") == "ok" and len(devices) > 1:
                for index, device in enumerate(devices, 1):
                    ctx.console.print("  {}. {} [{}] {}".format(
                        index, escape_markup(device["serial"]),
                        escape_markup(device["state"]),
                        escape_markup(device["model"])))
                pick = _prompt("Pick your device number: ") or ""
                if not pick.isdigit() or not 1 <= int(pick) <= len(devices):
                    ctx.console.print("[red][!] No device picked; "
                                      "audit cancelled.[/red]")
                    return None
                serial = devices[int(pick) - 1]["serial"]
        confirmed = True
    else:
        confirmed = parse_bool_strict(ctx.options.get("authorize")) is True
        if not confirmed:
            ctx.console.print(
                "[red][!] ADB audit needs --authorize to confirm the "
                "device is your own. No ADB command ran.[/red]")
            return None
    result = adb_audit.audit_own_device(
        confirmed, serial=serial, tcp_target=tcp_target)
    device = result.get("device", {})
    rows = _label_rows([
        ("ADB audit status", result["status"]),
        ("Device (masked)", device.get("serial_masked", "-")),
        ("Model", "{} {}".format(device.get("manufacturer", ""),
                                 device.get("model", "")).strip() or "-"),
        ("Android", "{} (SDK {}, patch {})".format(
            device.get("android_version") or "-",
            device.get("sdk_level") or "-",
            device.get("security_patch") or "-")),
        ("Installed packages", str(result.get("package_count")
                                   if result.get("package_count") is not None
                                   else "-")),
        ("Risk score", "{}/100 (Grade {})".format(result["score"],
                                                  result["grade"])),
        ("Verdict", result["verdict"]),
    ])
    if result.get("reason"):
        rows.append({"label": "Note", "value": result["reason"]})
    for check in result.get("checks", []):
        rows.append({"label": "{} [{}]".format(check["check"],
                                               check["status"]),
                     "value": check["detail"]})
    summary = ("ADB audit of your own device ({}): status {}, risk "
               "{}/100 ({}). Read-only checks only; serial masked in "
               "reports.".format(device.get("serial_masked", "-"),
                                 result["status"], result["score"],
                                 result["verdict"]))
    target = device.get("serial_masked") or "adb-device"
    return ToolResult("device-audit", "Android Device Security Audit",
                      target, rows, summary,
                      {"score": result["score"], "adb_audit": result},
                      findings=list(result.get("findings") or []))


def run_device_audit(ctx: ToolContext) -> Optional[ToolResult]:
    """[30] Audit device posture: supplied JSON report, or --adb own device."""
    if ctx.options.get("adb"):
        return _run_adb_audit(ctx)
    if ctx.interactive and not (ctx.options.get("file") or ctx.target):
        mode = _prompt(
            "\n[?] Audit source — 1) device report JSON  "
            "2) my own device via ADB (read-only): ")
        if mode is None:
            ctx.console.print("[yellow][!] Cancelled.[/yellow]")
            return None
        if mode == "2":
            return _run_adb_audit(ctx)
    report_path = _input_file(ctx, "\n[?] Enter device report JSON path: ")
    if not report_path:
        ctx.console.print("[red][!] No report path entered.[/red]")
        return None
    try:
        data = device_audit.load_device_report(report_path)
        result = device_audit.audit_device(data)
    except (FileNotFoundError, ValueError, TypeError) as exc:
        ctx.console.print("[red][!] Device audit failed: {}[/red]".format(escape_markup(exc)))
        return None
    rows = _label_rows([
        ("Report", report_path),
        ("Checks failed", str(result["failed"])),
        ("Checks passed", str(result["passed"])),
        ("Checks unknown", str(result["unknown"])),
        ("Risk score", "{}/100 (Grade {})".format(result["score"], result["grade"])),
        ("Verdict", result["verdict"]),
    ])
    for check in result["checks"]:
        rows.append({"label": "{} [{}]".format(check["check"], check["status"]),
                     "value": check["detail"]})
    summary = ("Device security audit: {} failed / {} passed / {} unknown, "
               "risk {}/100 ({}).".format(result["failed"], result["passed"],
                                          result["unknown"], result["score"], result["verdict"]))
    return ToolResult("device-audit", "Android Device Security Audit", report_path, rows,
                      summary, {"score": result["score"], "checks": result["checks"]})


# ---------------------------------------------------------------------------
# 6. Android Forensic Log Analysis Engine
# ---------------------------------------------------------------------------

def run_forensic_log(ctx: ToolContext) -> Optional[ToolResult]:
    """[31] Analyse a log file: suspicious events, timeline, evidence."""
    log_path = _input_file(ctx, "\n[?] Enter log file path: ")
    if not log_path:
        ctx.console.print("[red][!] No log path entered.[/red]")
        return None
    try:
        result = forensic_log.analyze_log_file(log_path)
    except (FileNotFoundError, ValueError, TypeError) as exc:
        ctx.console.print("[red][!] Log analysis failed: {}[/red]".format(escape_markup(exc)))
        return None
    evidence = result["evidence"]
    rows = _label_rows([
        ("Log file", evidence["file_name"]),
        ("SHA-256", evidence["sha256"]),
        ("Lines", str(evidence["line_count"])),
        ("Time range", "{} to {}".format(evidence["first_timestamp"] or "-", evidence["last_timestamp"] or "-")),
        ("Suspicious events", str(result["suspicious_count"])),
        ("Risk score", "{}/100 (Grade {})".format(result["score"], result["grade"])),
        ("Verdict", result["verdict"]),
    ])
    for event in result["suspicious_events"][:10]:
        rows.append({"label": "[{}] {}".format(event["severity"], event["label"]),
                     "value": "{} — {}".format(event["timestamp"] or "no timestamp", event["evidence"][:160])})
    if result["suspicious_count"] > 10:
        rows.append({"label": "More events", "value": "{} more (see JSON report)".format(result["suspicious_count"] - 10)})
    summary = ("Forensic log analysis: {} suspicious event(s) in {} lines, "
               "risk {}/100 ({}). Evidence SHA-256 preserved in the report.".format(
                   result["suspicious_count"], evidence["line_count"],
                   result["score"], result["verdict"]))
    return ToolResult("forensic-log", "Android Forensic Log Analysis", log_path, rows,
                      summary, {"score": result["score"], "evidence": evidence,
                                "timeline": result["timeline"]})


# ---------------------------------------------------------------------------
# 7. Malware Sample Quarantine Manager
# ---------------------------------------------------------------------------

def run_quarantine(ctx: ToolContext) -> Optional[ToolResult]:
    """[32] Quarantine / list / verify / restore a suspicious sample (never executes it)."""
    mode = str(ctx.options.get("mode") or "quarantine").strip().lower()
    qdir = str(ctx.options.get("quarantine_dir") or DEFAULT_QUARANTINE_DIR)
    if mode not in ("quarantine", "list", "verify", "restore"):
        ctx.console.print("[red][!] Unknown quarantine mode {!r}. Use: quarantine, list, verify, restore.[/red]".format(escape_markup(mode)))
        return None
    try:
        if mode == "list":
            records = quarantine.list_quarantine(qdir)
            rows = _label_rows([("Quarantine dir", qdir), ("Samples", str(len(records)))])
            for record in records:
                rows.append({"label": record["stored_name"],
                             "value": "{} | {} bytes | sha256 {}... | present: {}".format(
                                 record.get("original_name", "?"), record.get("size_bytes", "?"),
                                 str(record.get("sha256", ""))[:12], record.get("present"))})
            return ToolResult("quarantine", "Malware Sample Quarantine", qdir, rows,
                              "Quarantine holds {} sample(s).".format(len(records)),
                              {"records": records})
        if mode == "verify":
            stored = ctx.target or ctx.ask("\n[?] Enter stored name to verify: ", key="target")
            if not stored:
                ctx.console.print("[red][!] No stored name entered.[/red]")
                return None
            result = quarantine.verify_quarantine(qdir, str(stored))
            rows = _label_rows([
                ("Stored name", result["stored_name"]),
                ("Present", str(result["present"])),
                ("Expected SHA-256", result["expected_sha256"]),
                ("Actual SHA-256", result["actual_sha256"] or "-"),
                ("Integrity", "OK" if result["ok"] else "MISMATCH"),
            ])
            return ToolResult("quarantine", "Malware Sample Quarantine", str(stored), rows,
                              "Quarantine verification for {}: {}.".format(stored, "OK" if result["ok"] else "MISMATCH"),
                              {"verification": result})
        if mode == "restore":
            stored = ctx.target or ctx.ask("\n[?] Enter stored name to restore: ", key="target")
            dest = ctx.options.get("file") or ctx.ask("\n[?] Enter restore destination directory: ", key="file")
            if not stored or not dest:
                ctx.console.print("[red][!] Stored name and destination are both required.[/red]")
                return None
            result = quarantine.restore_file(qdir, str(stored), str(dest))
            rows = _label_rows([
                ("Stored name", result["stored_name"]),
                ("Restored to", result["destination"]),
                ("SHA-256", result["sha256"]),
                ("Integrity", "OK"),
            ])
            return ToolResult("quarantine", "Malware Sample Quarantine", str(stored), rows,
                              "Restored {} to {} (SHA-256 verified).".format(stored, result["destination"]),
                              {"restore": result})
        # mode == "quarantine"
        sample = _input_file(ctx, "\n[?] Enter sample file path to quarantine: ")
        if not sample:
            ctx.console.print("[red][!] No sample path entered.[/red]")
            return None
        move = False
        if ctx.interactive:
            answer = _prompt(
                "Move the original into quarantine instead of "
                "copying? (y/n): ")
            if answer is None:
                ctx.console.print("[yellow][!] Cancelled; nothing "
                                  "was quarantined.[/yellow]")
                return None
            move = answer.lower() in ("y", "yes")
        record = quarantine.quarantine_file(sample, qdir, move=move)
        rows = _label_rows([
            ("Original", record["original_path"]),
            ("Stored as", record["stored_name"]),
            ("SHA-256", record["sha256"]),
            ("Size", "{} bytes".format(record["size_bytes"])),
            ("Quarantine dir", qdir),
            ("Moved (not copied)", str(record["moved"])),
        ])
        return ToolResult("quarantine", "Malware Sample Quarantine", sample, rows,
                          "Sample quarantined as {} (SHA-256 verified, never executed).".format(record["stored_name"]),
                          {"record": record})
    except (FileNotFoundError, ValueError, OSError) as exc:
        ctx.console.print("[red][!] Quarantine failed: {}[/red]".format(escape_markup(exc)))
        return None


PLUGINS = [
    Plugin("rat-detect", "Android RAT Detection", CATEGORY,
           "Detect RAT / spyware indicators in an APK (static analysis).",
           run_rat_detect, ["-t/--target", "--file"]),
    Plugin("apk-analyze", "APK Security Analysis", CATEGORY,
           "Inspect an APK: manifest, permissions, certificate, integrity.",
           run_apk_analyze, ["-t/--target", "--file"]),
    Plugin("net-monitor", "Android Network Threat Monitor", CATEGORY,
           "Analyse connections and domains for C2 indicators.",
           run_net_monitor, ["-t/--target", "--file"]),
    Plugin("c2-ioc", "C2 Indicator Intelligence", CATEGORY,
           "Match observables against configurable C2 IOC rules.",
           run_c2_ioc, ["-t/--target", "--file", "--ioc-file"]),
    Plugin("device-audit", "Android Device Security Audit", CATEGORY,
           "Audit device posture from a JSON report, or read-only ADB "
           "audit of your own device (--adb).",
           run_device_audit, ["-t/--target", "--file", "--adb",
                              "--adb-serial", "--adb-tcp"]),
    Plugin("forensic-log", "Android Forensic Log Analysis", CATEGORY,
           "Analyse logs: suspicious events, timeline, evidence metadata.",
           run_forensic_log, ["-t/--target", "--file"]),
    Plugin("quarantine", "Malware Sample Quarantine", CATEGORY,
           "Safely isolate a sample (copy, SHA-256 verified, never executed).",
           run_quarantine, ["-t/--target", "--file", "--mode", "--quarantine-dir"]),
]
