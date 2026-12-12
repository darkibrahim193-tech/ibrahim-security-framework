"""ISF report export.

Every tool returns a :class:`ToolResult`; this module turns it into a
JSON, HTML or TXT file under ``~/.isf/reports/`` (or the configured
report folder) with a timestamped filename such as::

    2026-12-01_193000_port-scan.json

The HTML report is styled with a dark theme and a DARK IBRAHIM header.
All functions here are pure / file-only, so they are unit-testable
without any network access.
"""

from __future__ import annotations

import html
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from isf import __version__
from isf.core.evidence import (build_evidence_bundle, redact_text,
                               redact_value, render_evidence_bundle)
from isf.core.finding_catalog import enrich_finding
from isf.core.pdf_report import render_pdf as _render_pdf_bytes
from isf.core.sarif import render_sarif as _render_sarif_text

REPORT_FORMATS = ("json", "html", "txt", "pdf", "sarif", "evidence")

#: Unified finding schema (Phase 1 core hardening). Every security
#: finding ISF reports — header configuration, CORS, open redirect,
#: SQLi/XSS candidates, CVE candidates — carries these fields so the
#: JSON/HTML/TXT exports and later reporting phases (CVSS/CWE/SARIF)
#: all read one format. ``confidence`` is a 0-100 score: a weak
#: signal alone (a missing header, a keyword-matched CVE) is a
#: low-confidence configuration/candidate finding, never a confirmed
#: vulnerability.
FINDING_SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_STATUSES = ("confirmed", "potential_candidate", "configuration", "informational")


def make_finding(title, severity="info", confidence=50, evidence="",
                 remediation="", cwe=None, status="informational",
                 **extra) -> dict[str, Any]:
    """Build one finding in the unified schema.

    Severity/status are normalised to the known vocabularies (an
    unknown value falls back to ``info``/``informational`` rather
    than leaking a made-up label), confidence is clamped to 0-100,
    and ``cwe`` is the CWE-ready field (e.g. ``"CWE-79"`` or None
    when no CWE applies yet). Extra keys are kept after the schema
    fields so tool-specific detail is never lost.
    """
    severity_text = str(severity or "info").strip().lower()
    if severity_text not in FINDING_SEVERITIES:
        severity_text = "info"
    status_text = str(status or "informational").strip().lower()
    if status_text not in FINDING_STATUSES:
        status_text = "informational"
    try:
        confidence_value = int(round(float(confidence)))
    except (TypeError, ValueError, OverflowError):
        confidence_value = 50
    finding: dict[str, Any] = {
        "title": str(title),
        "severity": severity_text,
        "confidence": max(0, min(100, confidence_value)),
        "evidence": str(evidence or ""),
        "remediation": str(remediation or ""),
        "cwe": str(cwe) if cwe else None,
        "status": status_text,
    }
    finding.update(extra)
    # Phase 4: curated CWE/CVSS enrichment for every finding.
    return enrich_finding(finding)


def normalize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Coerce an existing finding dict into the unified schema.

    Legacy keys are preserved; missing schema fields are filled from
    the closest legacy equivalent (``detail`` -> evidence, ``fix`` ->
    remediation) so older producers keep working unchanged.
    """
    if not isinstance(finding, dict):
        return make_finding(str(finding))
    known = {"title", "severity", "confidence", "evidence",
             "remediation", "cwe", "status", "finding_type",
             "cwe_name", "cwe_url", "cvss", "cvss_rationale",
             "cvss_note", "evidence_sha256"}
    extra = {k: v for k, v in finding.items() if k not in known}
    return make_finding(
        finding.get("title") or finding.get("header") or "Finding",
        severity=finding.get("severity", "info"),
        confidence=finding.get("confidence", 50),
        evidence=finding.get("evidence") or finding.get("detail") or "",
        remediation=finding.get("remediation") or finding.get("fix") or "",
        cwe=finding.get("cwe"),
        status=finding.get("finding_status") or finding.get("status", "informational"),
        finding_type=finding.get("finding_type"),
        **extra,
    )


def _utc_now() -> datetime:
    """Current time in UTC (reports use UTC so they are comparable
    across timezones)."""
    return datetime.now(timezone.utc)


def _utc_stamp(when: Optional[datetime] = None) -> str:
    """Format a datetime as ``YYYY-MM-DD HH:MM:SS UTC``."""
    moment = when or _utc_now()
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass
class ToolResult:
    """The structured result of one tool run.

    ``rows`` is a list of dicts. Two shapes are supported:

    * label/value rows: ``{"label": "...", "value": "..."}``
    * table rows: any dicts sharing the same keys, e.g. port-scan rows
      ``{"port": 80, "service": "HTTP", "state": "open", "banner": ""}``
    """

    tool: str
    title: str
    target: str = ""
    rows: list[dict[str, Any]] = field(default_factory=list)
    summary: str = ""
    extra: dict[str, Any] = field(default_factory=dict)
    findings: list[dict[str, Any]] = field(default_factory=list)
    _prepared: Optional[list[dict[str, Any]]] = field(
        default=None, repr=False, compare=False)
    _evidence_bundle: Optional[dict[str, Any]] = field(
        default=None, repr=False, compare=False)

    def prepared_findings(self) -> list[dict[str, Any]]:
        """Enriched, redacted findings shared by every exporter.

        One scan produces JSON/HTML/TXT/PDF/SARIF/evidence from this
        single list, so counts and severities are identical across
        formats. Evidence is redacted and SHA-256 hashed here.
        """
        if self._prepared is None:
            # Redact every finding field (title, evidence,
            # remediation and tool-specific extras such as endpoint
            # URLs) once, here, so all six exporters inherit it.
            prepared = [redact_value(normalize_finding(f))
                        for f in self.findings]
            self._evidence_bundle = build_evidence_bundle(
                prepared, self.tool, self.target)
            self._prepared = prepared
        return self._prepared

    def evidence_bundle(self) -> dict[str, Any]:
        """The per-scan evidence bundle (built with the findings)."""
        self.prepared_findings()
        return self._evidence_bundle or {}

    def to_dict(self) -> dict[str, Any]:
        """Serialise the result for the JSON report."""
        return {
            "tool": redact_text(self.tool),
            "title": redact_text(self.title),
            "version": __version__,
            "timestamp": _utc_stamp(),
            "target": redact_text(self.target),
            "summary": redact_text(self.summary),
            "results": redact_value(self.rows),
            "findings": self.prepared_findings(),
            "extra": redact_value(self.extra),
        }


def report_filename(tool: str, fmt: str, when: Optional[datetime] = None) -> str:
    """Build a timestamped report filename for a tool and format.

    Microsecond resolution is included so two reports for the same
    tool in the same second never overwrite each other.
    """
    stamp = (when or _utc_now()).strftime("%Y-%m-%d_%H%M%S_%f")
    safe_tool = "".join(ch if ch.isalnum() or ch in "-_" else "-" for ch in tool)
    return "{}_{}.{}".format(stamp, safe_tool or "isf", fmt)


def render_json(result: ToolResult) -> str:
    """Render a result as pretty-printed JSON text."""
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False,
                      default=str, allow_nan=False) + "\n"


def render_txt(result: ToolResult) -> str:
    """Render a result as plain, readable text."""
    rows = redact_value(result.rows)
    extra = redact_value(result.extra)
    lines = [
        "DARK IBRAHIM - IBRAHIM SECURITY FRAMEWORK (ISF) v{}".format(__version__),
        "=" * 60,
        "Tool    : {}".format(redact_text(result.title)),
        "Target  : {}".format(redact_text(result.target) or "-"),
        "Date    : {}".format(_utc_stamp()),
        "-" * 60,
    ]
    if rows:
        if all(set(row.keys()) == {"label", "value"} for row in rows):
            width = max(len(str(row["label"])) for row in rows)
            for row in rows:
                lines.append(
                    "{:<{w}} : {}".format(row["label"], row["value"], w=width)
                )
        else:
            # B8: use the UNION of all row keys (in first-seen order),
            # not only the first row's keys — otherwise finding rows
            # (parameter/test/method/confidence/...) render as empty
            # cells when they follow label/value rows.
            keys: list[str] = []
            for row in rows:
                for key in row.keys():
                    if key not in keys:
                        keys.append(str(key))
            lines.append(" | ".join(keys))
            lines.append("-" * 60)
            for row in rows:
                lines.append(" | ".join(str(row.get(k, "")) for k in keys))
    if result.findings:
        lines.append("-" * 60)
        lines.append("Findings:")
        for finding in result.prepared_findings():
            cvss = finding.get("cvss")
            lines.append(
                "  [{}] {} (confidence {}/100, status: {}{}{})".format(
                    finding["severity"].upper(), finding["title"],
                    finding["confidence"], finding["status"],
                    ", " + finding["cwe"] if finding["cwe"] else "",
                    ", CVSS {:.1f}".format(float(cvss["base_score"]))
                    if cvss else ""))
            if finding["evidence"]:
                lines.append("      Evidence: {}".format(finding["evidence"]))
            if finding["remediation"]:
                lines.append("      Fix: {}".format(finding["remediation"]))
    if result.summary:
        lines.append("-" * 60)
        lines.append(redact_text(result.summary))
    if extra:
        # Extra details (e.g. a tool's full SAN list) are part of the
        # report: JSON already carries ``extra`` verbatim, and the TXT
        # export must not silently drop it. The terminal view may show
        # a truncated version; the exports never do.
        lines.append("-" * 60)
        lines.append("Extra details:")
        for key, value in extra.items():
            if isinstance(value, (dict, list)):
                rendered = json.dumps(value, ensure_ascii=False, default=str)
            else:
                rendered = str(value)
            lines.append("  {}: {}".format(key, rendered))
    lines.append("=" * 60)
    lines.append("For educational purposes and authorized security testing only.")
    return "\n".join(lines) + "\n"


def render_html(result: ToolResult) -> str:
    """Render a result as a styled dark-theme HTML page."""
    esc = html.escape
    rows = redact_value(result.rows)
    extra = redact_value(result.extra)
    if rows:
        if all(set(row.keys()) == {"label", "value"} for row in rows):
            body_rows = "".join(
                "<tr><td>{}</td><td>{}</td></tr>".format(
                    esc(str(row["label"])), esc(str(row["value"]))
                )
                for row in rows
            )
            table = (
                "<table><tr><th>Field</th><th>Value</th></tr>"
                + body_rows
                + "</table>"
            )
        else:
            # B8: union of all row keys (see render_txt) — finding
            # rows must not render as empty cells.
            keys = []
            for row in rows:
                for key in row.keys():
                    if key not in keys:
                        keys.append(str(key))
            header = "".join("<th>{}</th>".format(esc(str(k))) for k in keys)
            body_rows = "".join(
                "<tr>{}</tr>".format(
                    "".join(
                        "<td>{}</td>".format(esc(str(row.get(k, ""))))
                        for k in keys
                    )
                )
                for row in rows
            )
            table = "<table><tr>{}</tr>{}</table>".format(header, body_rows)
    else:
        table = "<p>No results.</p>"
    findings_section = ""
    if result.findings:
        finding_rows = "".join(
            "<tr><td>{}</td><td>{}</td><td>{}/100</td><td>{}</td>"
            "<td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
                esc(f["severity"].upper()), esc(f["title"]),
                f["confidence"], esc(f["status"]),
                esc("{:.1f}".format(float(f["cvss"]["base_score"]))
                    if f.get("cvss") else "-"),
                esc(f.get("cwe") or "-"),
                esc(f["evidence"]), esc(f["remediation"]))
            for f in result.prepared_findings()
        )
        findings_section = (
            "<h2>Findings</h2><table><tr><th>Severity</th><th>Title</th>"
            "<th>Confidence</th><th>Status</th><th>CVSS</th><th>CWE</th>"
            "<th>Evidence</th>"
            "<th>Remediation</th></tr>" + finding_rows + "</table>"
        )
    summary = (
        "<p class='summary'>{}</p>".format(esc(redact_text(result.summary)))
        if result.summary
        else ""
    )
    extra_section = ""
    if extra:
        # Extra details (e.g. a tool's full assessment dict) are part
        # of the report: JSON already carries ``extra`` verbatim and
        # TXT renders it, so HTML must not silently drop it either.
        extra_section = (
            "<h2>Extra details</h2><pre>{}</pre>".format(
                esc(json.dumps(extra, indent=2, ensure_ascii=False, default=str))
            )
        )
    return """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ISF Report - {title}</title>
<style>
body {{ background: #0a0a0f; color: #e8e8e8; font-family: Arial, Helvetica, sans-serif; margin: 0; padding: 0; }}
header {{ background: #1a0000; border-bottom: 3px solid #e10600; padding: 24px; text-align: center; }}
header h1 {{ color: #e10600; margin: 0; letter-spacing: 2px; }}
header p {{ color: #b0b0b0; margin: 6px 0 0; }}
main {{ max-width: 900px; margin: 0 auto; padding: 20px; }}
h2 {{ color: #ff3b30; }}
.meta {{ color: #9a9a9a; }}
table {{ width: 100%; border-collapse: collapse; margin-top: 12px; }}
th, td {{ border: 1px solid #333; padding: 8px 10px; text-align: left; word-break: break-word; }}
th {{ background: #1f1f26; color: #ff6b61; }}
tr:nth-child(even) td {{ background: #14141a; }}
.summary {{ background: #14141a; border-left: 4px solid #e10600; padding: 12px; }}
pre {{ background: #14141a; border: 1px solid #333; padding: 12px; white-space: pre-wrap; word-break: break-word; font-size: 12px; }}
footer {{ text-align: center; color: #777; font-size: 12px; padding: 20px; }}
</style>
</head>
<body>
<header><h1>DARK IBRAHIM</h1><p>IBRAHIM SECURITY FRAMEWORK (ISF) v{version} - Security Report</p></header>
<main>
<h2>{title}</h2>
<p class="meta">Target: {target}<br>Date: {date}</p>
{table}
{findings_section}
{summary}
{extra_section}
</main>
<footer>For educational purposes and authorized security testing only.<br>
DARK IBRAHIM - https://github.com/darkibrahim193-tech</footer>
</body>
</html>
""".format(
        title=esc(redact_text(result.title)),
        version=esc(__version__),
        target=esc(redact_text(result.target) or "-"),
        date=esc(_utc_stamp()),
        table=table,
        findings_section=findings_section,
        summary=summary,
        extra_section=extra_section,
    )


def render_sarif(result: ToolResult) -> str:
    """Render SARIF 2.1.0 from the prepared findings."""
    return _render_sarif_text(result, result.prepared_findings())


def render_pdf(result: ToolResult) -> bytes:
    """Render the professional PDF report (bytes)."""
    return _render_pdf_bytes(result, result.prepared_findings())


def render_evidence(result: ToolResult) -> str:
    """Render the evidence bundle JSON."""
    return render_evidence_bundle(result.evidence_bundle())


_RENDERERS = {"json": render_json, "html": render_html, "txt": render_txt,
              "sarif": render_sarif, "evidence": render_evidence}


def save_report(
    result: ToolResult,
    fmt: str,
    report_dir: Path | str | None = None,
) -> Path:
    """Save ``result`` in the given format and return the file path.

    ``report_dir`` defaults to ``~/.isf/reports``. Raises ValueError
    for an unknown format; I/O errors propagate to the caller, which
    must handle them gracefully (the menu never crashes on a failed
    report save).
    """
    fmt = fmt.lower()
    if fmt not in REPORT_FORMATS:
        raise ValueError(
            "Unknown report format '{}'. Use json, html, txt, pdf, "
            "sarif or evidence.".format(fmt))
    from isf.core.secure_io import ensure_private_dir, write_private_file

    directory = Path(report_dir) if report_dir else Path.home() / ".isf" / "reports"
    ensure_private_dir(directory)
    when = _utc_now()
    extension = "evidence.json" if fmt == "evidence" else fmt
    path = directory / report_filename(result.tool, extension, when)
    # Owner-only (0600) and symlink-safe: a pre-planted symlink at
    # the report path is refused, never followed.
    if fmt == "pdf":
        write_private_file(path, render_pdf(result))
    else:
        write_private_file(path, _RENDERERS[fmt](result))
    if result.findings and fmt != "evidence":
        # Evidence bundle saved alongside every report.
        bundle_path = directory / report_filename(
            result.tool, "evidence.json", when)
        write_private_file(bundle_path, render_evidence(result))
    return path
