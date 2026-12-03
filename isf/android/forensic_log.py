"""Android Forensic Log Analysis Engine (defensive, offline analysis).

Parses log files the analyst supplies (logcat-style or plain text),
identifies suspicious activity, builds a timeline, and preserves
evidence metadata (source file, SHA-256, line count, time range)
so the report can serve as a defensible record.

The log file is only read — never modified — and no conclusion is
drawn beyond the evidence: every suspicious event carries the raw
log line it came from.
"""

from __future__ import annotations

import hashlib
import logging
import re
from datetime import datetime
from pathlib import Path
from typing import Any

from isf.android import MAX_LOG_FILE_BYTES

logger = logging.getLogger("isf")

# logcat: "01-02 03:04:05.678  1234  5678 I Tag : message"
_LOGCAT_RE = re.compile(
    r"^(\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}(?:\.\d+)?)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+([^:]+?)\s*:\s*(.*)$"
)
# syslog-ish: "2026-01-02 03:04:05 Tag: message"
_SYSLOG_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})(?:\.\d+)?\s+([^:]+?)\s*:\s*(.*)$"
)

# (regex, label, severity, weight)
SUSPICIOUS_PATTERNS: tuple[tuple[str, str, str, int], ...] = (
    (r"\bsu\b.*\b(root|granted|allowed)\b", "su / root access granted", "high", 20),
    (r"root (access|granted|shell)", "Root access event", "high", 20),
    (r"frida", "Frida instrumentation detected", "high", 20),
    (r"magisk", "Magisk (root) activity", "high", 15),
    (r"accessibility.*(enabled|service)", "Accessibility service enabled", "medium", 10),
    (r"device (admin|administrator).*enabled", "Device admin enabled", "medium", 10),
    (r"install.*unknown (source|origin)", "Install from unknown source", "medium", 10),
    (r"package installed", "Package installed", "low", 3),
    (r"permission (granted|allowed).*sms", "SMS permission granted", "medium", 10),
    (r"permission (granted|allowed).*record_audio", "Microphone permission granted", "medium", 10),
    (r"permission (granted|allowed).*camera", "Camera permission granted", "medium", 8),
    (r"keylog", "Keylogging keyword in log", "high", 20),
    (r"sms.*(sent|exfiltrat|upload)", "SMS exfiltration keyword", "high", 15),
    (r"upload.*(contacts|sms|calls|photos)", "Data upload keyword (contacts/SMS/calls/photos)", "high", 15),
    (r"connect.*\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}:\d+", "Connection to IP address", "medium", 8),
    (r"failed (login|auth|password)", "Failed login / authentication", "low", 3),
    (r"crash|fatal exception|ANR", "Crash / fatal exception", "low", 2),
)

MAX_LOG_LINES = 200000  # sanity cap for a single analysis


def parse_log_line(line: str) -> dict[str, Any]:
    """Parse one log line into timestamp/tag/level/message (pure).

    Supports logcat and syslog-ish formats; anything else is kept
    as an unparsed message line with level "U". Raises TypeError
    for non-string input.
    """
    if not isinstance(line, str):
        raise TypeError("log line must be a string")
    raw = line.rstrip("\n")
    match = _LOGCAT_RE.match(raw)
    if match:
        timestamp, _pid, _tid, level, tag, message = match.groups()
        return {"timestamp": timestamp.strip(), "level": level,
                "tag": tag.strip(), "message": message.strip(), "raw": raw}
    match = _SYSLOG_RE.match(raw)
    if match:
        timestamp, tag, message = match.groups()
        return {"timestamp": timestamp.strip(), "level": "I",
                "tag": tag.strip(), "message": message.strip(), "raw": raw}
    return {"timestamp": "", "level": "U", "tag": "", "message": raw, "raw": raw}


def analyze_logs(lines: list[str]) -> dict[str, Any]:
    """Analyse log lines (pure function).

    Returns parsed event count, suspicious events (with the raw
    line as evidence), a timeline (suspicious events in file
    order with their timestamps) and a risk score.
    """
    if not isinstance(lines, list) or not all(isinstance(l, str) for l in lines):
        raise TypeError("lines must be a list of strings")
    if len(lines) > MAX_LOG_LINES:
        raise ValueError("Log exceeds the {}-line limit".format(MAX_LOG_LINES))
    events: list[dict[str, Any]] = []
    suspicious: list[dict[str, Any]] = []
    score = 0
    compiled = [(re.compile(p, re.IGNORECASE), label, sev, w)
                for p, label, sev, w in SUSPICIOUS_PATTERNS]
    for line in lines:
        if not line.strip():
            continue
        event = parse_log_line(line)
        events.append(event)
        searchable = "{} {} {}".format(event["tag"], event["message"], event["raw"])
        for pattern, label, severity, weight in compiled:
            if pattern.search(searchable):
                score += weight
                suspicious.append({
                    "timestamp": event["timestamp"],
                    "tag": event["tag"],
                    "level": event["level"],
                    "label": label,
                    "severity": severity,
                    "weight": weight,
                    "evidence": event["raw"][:500],
                })
                break  # one finding per line: the first (most specific) match
    score = max(0, min(100, score))
    from isf.android import grade_risk, verdict_for_score
    result = {
        "total_lines": len(lines),
        "parsed_events": len(events),
        "suspicious_count": len(suspicious),
        "score": score,
        "grade": grade_risk(score),
        "verdict": verdict_for_score(score),
        "suspicious_events": suspicious,
        "timeline": [
            {"timestamp": e["timestamp"], "label": e["label"], "severity": e["severity"]}
            for e in suspicious
        ],
    }
    logger.info("Forensic log analysis: %s suspicious events in %s lines, score %s",
                len(suspicious), len(lines), score)
    return result


def analyze_log_file(path: str | Path) -> dict[str, Any]:
    """Analyse a log file and preserve its evidence metadata.

    The file is only read. Returns the analysis plus metadata:
    file name, size, SHA-256, line count and first/last timestamps.
    Raises FileNotFoundError / ValueError for missing or bad input.
    """
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError("Log file not found: {}".format(path))
    if not file_path.is_file():
        raise ValueError("Log path is not a file: {}".format(path))
    # Resource guard: refuse an oversized log before reading it, and
    # stream it line by line afterwards. The old code read the whole
    # file into memory twice (hash pass + read_text), so a multi-GB
    # log could exhaust memory before the line cap was ever checked.
    size = file_path.stat().st_size
    if size > MAX_LOG_FILE_BYTES:
        raise ValueError(
            "Log file is {} bytes, over the {}-byte limit.".format(
                size, MAX_LOG_FILE_BYTES
            )
        )
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    lines: list[str] = []
    with open(file_path, "r", encoding="utf-8", errors="ignore") as handle:
        for line in handle:
            lines.append(line.rstrip("\n"))
            if len(lines) > MAX_LOG_LINES:
                raise ValueError("Log exceeds the {}-line limit".format(MAX_LOG_LINES))
    analysis = analyze_logs(lines)
    parsed = [parse_log_line(line) for line in lines if line.strip()]
    timestamps = [e["timestamp"] for e in parsed if e["timestamp"]]
    # Timestamps may be MM-DD (logcat) or full dates; sort as strings
    # only for display — the timeline keeps file order.
    analysis["evidence"] = {
        "file_name": file_path.name,
        "path": str(file_path),
        "size_bytes": file_path.stat().st_size,
        "sha256": digest.hexdigest(),
        "line_count": len(lines),
        "first_timestamp": timestamps[0] if timestamps else "",
        "last_timestamp": timestamps[-1] if timestamps else "",
    }
    analysis["analyzed_at"] = datetime.now().astimezone().isoformat(timespec="seconds")
    return analysis
