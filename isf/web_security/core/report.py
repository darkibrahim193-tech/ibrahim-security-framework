"""Console, JSON and HTML reporting with secret redaction."""

import html
import json
import os
import re
from datetime import datetime, timezone

from .. import VERSION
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


def render_console(findings, color=True, secrets=None):
    # type: (List[Finding], bool, Optional[List[str]]) -> str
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
    lines.append("")
    if not findings:
        message = "No findings. The scanned surface matched the expected secure behaviour."
        lines.append(("{0}{1}{2}".format(_GREEN, message, _RESET)) if color else message)
        return "\n".join(lines)
    for index, finding in enumerate(findings, 1):
        label = "[{0}]".format(finding.severity.upper())
        if color:
            label = "{0}{1}{2}".format(_COLORS.get(finding.severity, ""), label, _RESET)
        lines.append("{0}. {1} {2} ({3})".format(index, label, _clean_console(finding.title), _clean_console(finding.module)))
        lines.append("   Confidence : {0}".format(_clean_console(finding.confidence)))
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


def write_json(findings, path, secrets=None):
    # type: (List[Finding], str, Optional[List[str]]) -> str
    findings = redact_findings(_sorted(findings), secrets)
    payload = {
        "tool": "ISF Advanced Web Security",
        "version": VERSION,
        "author": "DARK IBRAHIM",
        "github": "darkibrahim193-tech",
        "telegram": "@Hunter_1B4H14",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "summary": summary(findings),
        "findings": [finding.to_dict() for finding in findings],
    }
    with _open_report(path) as handle:
        json.dump(payload, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return path


def write_html(findings, path, secrets=None):
    # type: (List[Finding], str, Optional[List[str]]) -> str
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
                ("Confidence", _clean_console(finding.confidence)),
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
            "<p>The scanned surface matched the expected secure behaviour.</p>"
            "</section>"
        )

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
<h2>Findings</h2>
{findings_html}
<footer>Generated by ISF Advanced Web Security v{version} - DARK IBRAHIM.
For authorized security testing only.</footer>
</body>
</html>
""".format(
        version=esc(VERSION), generated=esc(generated), total=counts["total"],
        summary_rows=summary_rows, findings_html=findings_html,
    )
    with _open_report(path) as handle:
        handle.write(document)
    return path
