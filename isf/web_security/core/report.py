"""Console, JSON and HTML reporting with secret redaction.

A no-findings result is only described as matching the expected
secure behaviour when the scan coverage record proves full
coverage (baseline reachable and not blocked, every module
completed without blocked or failed requests). Incomplete or
unrecorded coverage is reported as inconclusive, never as a clean
result.
"""

import html
import json
import os
import re
from datetime import datetime, timezone

from .. import VERSION
from .coverage import coverage_complete, coverage_dict
from .finding import SEVERITIES, SEVERITY_ORDER, Finding
from .utils import redact

_COLORS = {
    "critical": "\033[1;41m",
    "high": "\033[1;31m",
    "medium": "\033[1;33m",
    "low": "\033[1;36m",
    "info": "\033[1;34m",
}
_RESET = "\033[0m"
_BOLD = "\033[1m"
_GREEN = "\033[1;32m"


def redact_findings(findings, secrets):
    # type: (List[Finding], Optional[List[str]]) -> List[Finding]
    """Return copies of the findings with every secret removed."""
    cleaned = []
    for finding in findings or []:
        data = finding.to_dict()
        for key in ("url", "parameter", "evidence", "description",
                    "title", "remediation", "module"):
            data[key] = redact(data[key], secrets)
        cleaned.append(Finding(**data))
    return cleaned


def summary(findings):
    # type: (List[Finding]) -> Dict[str, int]
    counts = {"total": 0}
    for severity in SEVERITIES:
        counts[severity] = 0
    for finding in findings or []:
        counts["total"] += 1
        if finding.severity in counts:
            counts[finding.severity] += 1
    return counts


def _coverage_of(findings, coverage):
    """Explicit coverage wins; else the record run_scan attached."""
    if coverage is not None:
        return coverage_dict(coverage)
    return coverage_dict(getattr(findings, "coverage", None))


def _coverage_line(data):
    if not data:
        return ""
    return ("Coverage: {attempted} request(s) attempted, "
            "{completed} completed, {blocked} blocked, {failed} "
            "failed; baseline HTTP {baseline}; {pages} page(s) "
            "collected; coverage {state}.").format(
                attempted=data.get("attempted", 0),
                completed=data.get("completed", 0),
                blocked=data.get("blocked", 0),
                failed=data.get("failed", 0),
                baseline=data.get("baseline_status") or "none",
                pages=data.get("pages_collected", 0),
                state="complete" if data.get("complete")
                else "INCOMPLETE - results inconclusive")


def _no_findings_message(data):
    if coverage_complete(data):
        return ("No findings. The scanned surface matched the "
                "expected secure behaviour.")
    if data:
        reasons = "; ".join(data.get("reasons") or [])
        return ("No findings, but scan coverage was incomplete, so "
                "the result is inconclusive and is not a clean "
                "result." + (" Reasons: {0}.".format(reasons)
                              if reasons else ""))
    return ("No findings. Scan coverage was not recorded for this "
            "result, so it is inconclusive and is not a clean "
            "result.")


def _sorted(findings):
    return sorted(
        findings or [],
        key=lambda f: (SEVERITY_ORDER.get(f.severity, 4), f.module, f.title, f.url),
    )


_ANSI_RE = re.compile(
    r"\x1b\[[0-9;?]*[ -/]*[@-~]"      # CSI sequences
    r"|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)"  # OSC sequences
    r"|\x1b[@-Z\\-_]"                # other escape sequences
    r"|[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"  # control characters
)


def _clean_console(text):
    """Strip ANSI escapes/control chars from server-supplied strings."""
    return _ANSI_RE.sub("", str(text or "")).replace("\r", " ")


def render_console(findings, color=True, secrets=None, coverage=None):
    coverage_data = _coverage_of(findings, coverage)
    findings = redact_findings(_sorted(findings), secrets)
    counts = summary(findings)
    lines = []
    header = "ISF ADVANCED WEB SECURITY v{0} - Scan Results".format(VERSION)
    lines.append(("{0}{1}{2}".format(_BOLD, header, _RESET)) if color else header)
    lines.append("=" * len(header))
    lines.append(
        "Findings: {total}  (critical: {critical}, high: {high}, "
        "medium: {medium}, low: {low}, info: {info})".format(**counts)
    )
    coverage_line = _coverage_line(coverage_data)
    if coverage_line:
        lines.append(coverage_line)
    lines.append("")
    if not findings:
        message = _no_findings_message(coverage_data)
        if coverage_complete(coverage_data):
            lines.append(("{0}{1}{2}".format(_GREEN, message, _RESET))
                         if color else message)
        else:
            lines.append(message)
        return "\n".join(lines)
    for index, finding in enumerate(findings, 1):
        label = "[{0}]".format(finding.severity.upper())
        if color:
            label = "{0}{1}{2}".format(_COLORS.get(finding.severity, ""), label, _RESET)
        lines.append("{0}. {1} {2} ({3})".format(index, label, _clean_console(finding.title), _clean_console(finding.module)))
        lines.append("   Confidence : {0} ({1}/100, {2})".format(
            _clean_console(finding.confidence),
            finding.confidence_score,
            _clean_console(finding.status)))
        if _clean_console(finding.url):
            lines.append("   URL        : {0}".format(_clean_console(finding.url)))
        if _clean_console(finding.parameter):
            lines.append("   Parameter  : {0}".format(_clean_console(finding.parameter)))
        if _clean_console(finding.evidence):
            lines.append("   Evidence   : {0}".format(_clean_console(finding.evidence)))
        if _clean_console(finding.description):
            lines.append("   Description: {0}".format(_clean_console(finding.description)))
        if _clean_console(finding.remediation):
            lines.append("   Remediation: {0}".format(_clean_console(finding.remediation)))
        lines.append("")
    return "\n".join(lines).rstrip()


def _ensure_parent(path):
    directory = os.path.dirname(os.path.abspath(path))
    if directory and not os.path.isdir(directory):
        os.makedirs(directory)


def _open_report(path):
    """Open a report file 0600 without following symlinks."""
    _ensure_parent(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(path, flags, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except (AttributeError, OSError):
        pass
    return os.fdopen(fd, "w", encoding="utf-8")


def write_json(findings, path, secrets=None, coverage=None):
    coverage_data = _coverage_of(findings, coverage)
    findings = redact_findings(_sorted(findings), secrets)
    payload = {
        "tool": "ISF Advanced Web Security",
        "version": VERSION,
        "author": "DARK IBRAHIM",
        "github": "darkibrahim193-tech",
        "telegram": "@Hunter_1B4H14",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary(findings),
        "coverage": coverage_data,
        "verdict": ("no_findings_full_coverage"
                    if not findings and coverage_complete(coverage_data)
                    else "inconclusive_incomplete_coverage"
                    if not findings
                    else "findings_reported_incomplete_coverage"
                    if coverage_data
                    and not coverage_complete(coverage_data)
                    else "findings_reported_coverage_unknown"
                    if not coverage_data
                    else "findings_reported"),
        "findings": [finding.to_dict() for finding in findings],
    }
    with _open_report(path) as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def write_html(findings, path, secrets=None, coverage=None):
    coverage_data = _coverage_of(findings, coverage)
    findings = redact_findings(_sorted(findings), secrets)
    counts = summary(findings)
    esc = html.escape
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    summary_rows = "".join(
        '<tr><td><span class="badge {0}">{1}</span></td><td>{2}</td></tr>'.format(
            esc(severity), esc(severity.upper()), counts[severity]
        )
        for severity in SEVERITIES
    )
    if findings:
        cards = []
        for index, finding in enumerate(findings, 1):
            rows = [
                ("Module", _clean_console(finding.module)),
                ("Confidence", "{0} ({1}/100, {2})".format(
                    _clean_console(finding.confidence),
                    finding.confidence_score,
                    _clean_console(finding.status))),
                ("URL", _clean_console(finding.url)),
                ("Parameter", _clean_console(finding.parameter)),
                ("Evidence", _clean_console(finding.evidence)),
                ("Description", _clean_console(finding.description)),
                ("Remediation", _clean_console(finding.remediation)),
            ]
            body_rows = "".join(
                "<tr><th>{0}</th><td>{1}</td></tr>".format(esc(name), esc(value))
                for name, value in rows if value
            )
            cards.append(
                '<section class="finding {0}">'
                "<h2>{1}. {2} "
                '<span class="badge {0}">{3}</span></h2>'
                "<table>{4}</table></section>".format(
                    esc(finding.severity), index, esc(_clean_console(finding.title)),
                    esc(finding.severity.upper()), body_rows,
                )
            )
        findings_html = "\n".join(cards)
    else:
        findings_html = (
            '<section class="finding"><h2>No findings</h2>'
            "<p>{0}</p>"
            "</section>"
        ).format(esc(_no_findings_message(coverage_data)))

    coverage_html = ""
    if coverage_data:
        module_rows = "".join(
            "<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td>"
            "<td>{4}</td><td>{5}</td></tr>".format(
                esc(str(entry.get("module", ""))),
                entry.get("attempted", 0), entry.get("completed", 0),
                entry.get("blocked", 0), entry.get("failed", 0),
                esc(str(entry.get("status", ""))))
            for entry in coverage_data.get("modules") or [])
        coverage_html = (
            "<h2>Coverage</h2><p>{0}</p>"
            "<table><tr><th>Module</th><th>Attempted</th>"
            "<th>Completed</th><th>Blocked</th><th>Failed</th>"
            "<th>Status</th></tr>{1}</table>"
        ).format(esc(_coverage_line(coverage_data)), module_rows)

    document = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ISF Advanced Web Security v{version} - Report</title>
<style>
body {{ background:#0a0e12; color:#e6edf3; font-family:Arial,Helvetica,sans-serif;
  margin:0; padding:24px; line-height:1.5; }}
h1 {{ color:#00ff88; margin-bottom:4px; }}
.sub {{ color:#8b949e; margin-top:0; }}
table {{ border-collapse:collapse; width:100%; margin:12px 0; }}
th, td {{ border:1px solid #30363d; padding:8px 10px; text-align:left;
  vertical-align:top; word-break:break-word; }}
th {{ width:150px; color:#00d4ff; background:#11161c; }}
.finding {{ background:#11161c; border:1px solid #30363d; border-left:6px solid #8b949e;
  border-radius:8px; padding:16px 20px; margin:16px 0; }}
.finding.critical {{ border-left-color:#ff2244; }}
.finding.high {{ border-left-color:#ff5533; }}
.finding.medium {{ border-left-color:#ffcc00; }}
.finding.low {{ border-left-color:#00d4ff; }}
.finding.info {{ border-left-color:#4488ff; }}
.badge {{ display:inline-block; padding:2px 10px; border-radius:12px;
  font-size:12px; font-weight:bold; color:#0a0e12; background:#8b949e; }}
.badge.critical {{ background:#ff2244; color:#ffffff; }}
.badge.high {{ background:#ff5533; color:#ffffff; }}
.badge.medium {{ background:#ffcc00; }}
.badge.low {{ background:#00d4ff; }}
.badge.info {{ background:#4488ff; color:#ffffff; }}
footer {{ color:#8b949e; margin-top:32px; font-size:14px; }}
</style>
</head>
<body>
<h1>ISF ADVANCED WEB SECURITY v{version}</h1>
<p class="sub">DARK IBRAHIM &middot; GitHub: darkibrahim193-tech &middot;
Telegram: @Hunter_1B4H14 &middot; Generated: {generated}</p>
<h2>Summary</h2>
<p>Total findings: {total}</p>
<table>{summary_rows}</table>
{coverage_html}
<h2>Findings</h2>
{findings_html}
<footer>Generated by ISF Advanced Web Security v{version} - DARK IBRAHIM.
For authorized security testing only.</footer>
</body>
</html>
""".format(
        version=esc(VERSION), generated=esc(generated), total=counts["total"],
        summary_rows=summary_rows, coverage_html=coverage_html,
        findings_html=findings_html,
    )
    with _open_report(path) as handle:
        handle.write(document)
    return path
