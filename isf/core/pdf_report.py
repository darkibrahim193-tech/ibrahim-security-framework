"""Professional PDF report generation (Phase 4).

Stdlib-only PDF writer (no new dependency, so it runs on
NetHunter/phone as-is): A4 pages, Helvetica core fonts, cover
header, executive summary with severity counts, a findings table,
per-finding detail (severity, CVSS, CWE, confidence, evidence,
remediation) and page-number footers. Text is escaped for PDF
strings and unencodable characters are replaced cleanly; long
evidence is wrapped and truncated safely with a pointer to the
evidence bundle. English only.
"""

from __future__ import annotations

import textwrap
import zlib
from datetime import datetime, timezone
from typing import Any, Optional

from isf import __version__
from isf.core.evidence import redact_text, redact_value

PAGE_W, PAGE_H = 595.28, 841.89  # A4 points
MARGIN = 48.0
CONTENT_W = PAGE_W - 2 * MARGIN
TOP = PAGE_H - MARGIN
BOTTOM = MARGIN + 18

_SEVERITY_COLORS = {
    "critical": (0.75, 0.0, 0.0),
    "high": (0.88, 0.15, 0.05),
    "medium": (0.85, 0.5, 0.0),
    "low": (0.1, 0.45, 0.75),
    "info": (0.4, 0.4, 0.4),
}
_DARK = (0.08, 0.08, 0.1)
_GREY = (0.35, 0.35, 0.35)
_BAND = (0.1, 0.0, 0.0)
_ACCENT = (0.88, 0.02, 0.0)
_WHITE = (1.0, 1.0, 1.0)


def _clean(text: Any) -> str:
    """Make text safe for a WinAnsi PDF string."""
    raw = str(text or "")
    return raw.encode("latin-1", "replace").decode("latin-1")


def _escape(text: str) -> str:
    return (text.replace("\\", "\\\\").replace("(", "\\(")
            .replace(")", "\\)").replace("\r", " ").replace("\n", " "))


def _wrap(text: Any, size: float, width: float = CONTENT_W,
          bold: bool = False) -> list[str]:
    factor = 0.56 if bold else 0.52
    chars = max(12, int(width / (size * factor)))
    lines: list[str] = []
    for paragraph in _clean(text).split("\n"):
        lines.extend(textwrap.wrap(
            paragraph, width=chars, break_long_words=True,
            break_on_hyphens=False) or [""])
    return lines


class _Pdf:
    """Minimal flow-layout PDF builder."""

    def __init__(self) -> None:
        self.pages: list[list[str]] = [[]]
        self.y = TOP

    def _ops(self) -> list[str]:
        return self.pages[-1]

    def new_page(self) -> None:
        self.pages.append([])
        self.y = TOP

    def ensure(self, height: float) -> None:
        if self.y - height < BOTTOM:
            self.new_page()

    def rect(self, x, y, w, h, color) -> None:
        self._ops().append(
            "{:.3f} {:.3f} {:.3f} rg {:.2f} {:.2f} {:.2f} {:.2f} re f"
            .format(color[0], color[1], color[2], x, y, w, h))

    def line(self, x1, y, x2, color=_GREY, width=0.6) -> None:
        self._ops().append(
            "{:.3f} {:.3f} {:.3f} RG {:.2f} w {:.2f} {:.2f} m "
            "{:.2f} {:.2f} l S".format(
                color[0], color[1], color[2], width, x1, y, x2, y))

    def text(self, x, y, value, size=10, bold=False, color=_DARK) -> None:
        font = "F2" if bold else "F1"
        self._ops().append(
            "BT /{} {:.1f} Tf {:.3f} {:.3f} {:.3f} rg "
            "{:.2f} {:.2f} Td ({}) Tj ET".format(
                font, size, color[0], color[1], color[2], x, y,
                _escape(_clean(value))))

    def paragraph(self, value, size=10, bold=False, color=_DARK,
                  indent=0.0, leading=None, space_after=4.0) -> None:
        leading = leading or size * 1.35
        for line in _wrap(value, size, CONTENT_W - indent, bold):
            self.ensure(leading)
            self.y -= leading
            self.text(MARGIN + indent, self.y, line, size, bold, color)
        self.y -= space_after

    def heading(self, value, size=14) -> None:
        self.ensure(size * 2.2)
        self.y -= size * 1.5
        self.text(MARGIN, self.y, value, size, bold=True, color=_ACCENT)
        self.y -= 6
        self.line(MARGIN, self.y, MARGIN + CONTENT_W, _ACCENT, 1.0)
        self.y -= 8

    def render(self, title: str) -> bytes:
        total = len(self.pages)
        for index, ops in enumerate(self.pages, start=1):
            footer = ("DARK IBRAHIM - IBRAHIM SECURITY FRAMEWORK (ISF) "
                      "v{} | Page {} of {}".format(__version__, index, total))
            ops.append(
                "BT /F1 8 Tf 0.45 0.45 0.45 rg {:.2f} {:.2f} Td "
                "({}) Tj ET".format(MARGIN, MARGIN - 14, _escape(footer)))
            ops.append(
                "BT /F1 7.5 Tf 0.45 0.45 0.45 rg {:.2f} {:.2f} Td "
                "({}) Tj ET".format(
                    MARGIN, MARGIN - 26,
                    "For educational purposes and authorized security "
                    "testing only."))
        objects: list[bytes] = []

        def add(body: bytes) -> int:
            objects.append(body)
            return len(objects)  # 1-based object number

        font_regular = add(b"<< /Type /Font /Subtype /Type1 "
                           b"/BaseFont /Helvetica "
                           b"/Encoding /WinAnsiEncoding >>")
        font_bold = add(b"<< /Type /Font /Subtype /Type1 "
                        b"/BaseFont /Helvetica-Bold "
                        b"/Encoding /WinAnsiEncoding >>")
        page_ids = []
        content_ids = []
        for ops in self.pages:
            stream = zlib.compress("\n".join(ops).encode("latin-1"))
            content_ids.append(add(
                b"<< /Length " + str(len(stream)).encode()
                + b" /Filter /FlateDecode >>\nstream\n" + stream
                + b"\nendstream"))
            page_ids.append(None)  # filled after Pages object exists
        pages_id = len(objects) + len(page_ids) + 1
        for i, content_id in enumerate(content_ids):
            page_ids[i] = add(
                "<< /Type /Page /Parent {} 0 R "
                "/MediaBox [0 0 {:.2f} {:.2f}] "
                "/Resources << /Font << /F1 {} 0 R /F2 {} 0 R >> >> "
                "/Contents {} 0 R >>".format(
                    pages_id, PAGE_W, PAGE_H, font_regular, font_bold,
                    content_id).encode("latin-1"))
        kids = " ".join("{} 0 R".format(pid) for pid in page_ids)
        actual_pages_id = add(
            "<< /Type /Pages /Kids [{}] /Count {} >>".format(
                kids, len(page_ids)).encode("latin-1"))
        assert actual_pages_id == pages_id
        catalog_id = add(
            "<< /Type /Catalog /Pages {} 0 R >>".format(pages_id)
            .encode("latin-1"))
        info_id = add(
            "<< /Title ({}) /Author (DARK IBRAHIM) "
            "/Creator (IBRAHIM SECURITY FRAMEWORK) >>".format(
                _escape(_clean(title))).encode("latin-1"))

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = []
        for number, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out += "{} 0 obj\n".format(number).encode()
            out += body + b"\nendobj\n"
        xref_at = len(out)
        out += "xref\n0 {}\n".format(len(objects) + 1).encode()
        out += b"0000000000 65535 f \n"
        for offset in offsets:
            out += "{:010d} 00000 n \n".format(offset).encode()
        out += ("trailer\n<< /Size {} /Root {} 0 R /Info {} 0 R >>\n"
                "startxref\n{}\n%%EOF\n".format(
                    len(objects) + 1, catalog_id, info_id, xref_at)
                ).encode()
        return bytes(out)


def _cvss_text(finding: dict[str, Any]) -> str:
    cvss = finding.get("cvss")
    if not cvss:
        return "CVSS: not scored"
    text = "CVSS v{}: {:.1f} ({})".format(
        cvss.get("version", "3.1"), float(cvss["base_score"]),
        cvss.get("severity_band", ""))
    if cvss.get("vector"):
        text += " {}".format(cvss["vector"])
    elif cvss.get("source"):
        text += " ({} published score)".format(cvss["source"])
    return text


def _cwe_text(finding: dict[str, Any]) -> str:
    if not finding.get("cwe"):
        return "CWE: not mapped"
    text = "CWE: {}".format(finding["cwe"])
    if finding.get("cwe_name"):
        text += " - {}".format(finding["cwe_name"])
    return text


def render_pdf(result: Any, findings: list[dict[str, Any]],
               when: Optional[datetime] = None) -> bytes:
    """Render the professional PDF report for one scan."""
    moment = when or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    date_text = moment.strftime("%Y-%m-%d %H:%M:%S UTC")
    # Defence in depth: redact here too, so a direct caller that
    # bypasses ToolResult.prepared_findings() still cannot leak a
    # secret through the title, remediation or any finding field.
    findings = [redact_value(f) for f in findings]
    title_text = redact_text(result.title)
    pdf = _Pdf()

    # Cover header band.
    pdf.rect(0, PAGE_H - 118, PAGE_W, 118, _BAND)
    pdf.rect(0, PAGE_H - 124, PAGE_W, 6, _ACCENT)
    pdf.text(MARGIN, PAGE_H - 58, "DARK IBRAHIM", 26, bold=True,
             color=_WHITE)
    pdf.text(MARGIN, PAGE_H - 82,
             "IBRAHIM SECURITY FRAMEWORK (ISF) v{}".format(__version__),
             12, bold=True, color=_WHITE)
    pdf.text(MARGIN, PAGE_H - 102, "Professional Security Report",
             11, color=(0.85, 0.85, 0.85))
    pdf.y = PAGE_H - 152

    pdf.paragraph(title_text, size=16, bold=True, space_after=8)
    for label, value in (
            ("Target", redact_text(result.target) or "-"),
            ("Tool", redact_text(result.tool)),
            ("Date", date_text),
            ("Author", "DARK IBRAHIM"),
            ("Findings", str(len(findings)))):
        pdf.ensure(16)
        pdf.y -= 15
        pdf.text(MARGIN, pdf.y, "{}:".format(label), 10, bold=True)
        pdf.text(MARGIN + 82, pdf.y,
                 _wrap(value, 10, CONTENT_W - 82)[0], 10)

    # Executive summary.
    pdf.heading("Executive Summary")
    counts = {sev: 0 for sev in
              ("critical", "high", "medium", "low", "info")}
    candidates = 0
    for finding in findings:
        sev = str(finding.get("severity") or "info")
        counts[sev] = counts.get(sev, 0) + 1
        if finding.get("status") == "potential_candidate":
            candidates += 1
    for sev in ("critical", "high", "medium", "low", "info"):
        pdf.ensure(16)
        pdf.y -= 15
        pdf.rect(MARGIN, pdf.y - 2, 10, 10, _SEVERITY_COLORS[sev])
        pdf.text(MARGIN + 18, pdf.y,
                 "{}: {}".format(sev.capitalize(), counts[sev]), 10,
                 bold=True)
    pdf.paragraph(
        "Potential candidates requiring manual confirmation: {} "
        "of {} finding(s). Candidate findings are labelled as "
        "candidates throughout this report.".format(
            candidates, len(findings)), size=10, space_after=2)
    if result.summary:
        pdf.paragraph(redact_text(result.summary), size=10)

    # Findings table.
    pdf.heading("Findings")
    if not findings:
        pdf.paragraph("No findings were reported by this scan.")
    else:
        col_x = [MARGIN, MARGIN + 72, MARGIN + 330, MARGIN + 410]
        pdf.ensure(18)
        pdf.y -= 14
        for x, label in zip(col_x,
                            ("Severity", "Title", "CVSS", "CWE")):
            pdf.text(x, pdf.y, label, 9.5, bold=True, color=_ACCENT)
        pdf.y -= 5
        pdf.line(MARGIN, pdf.y, MARGIN + CONTENT_W, _ACCENT)
        for finding in findings:
            title_lines = _wrap(finding.get("title"), 9.5, 248)
            row_h = max(14, len(title_lines) * 12)
            pdf.ensure(row_h + 4)
            pdf.y -= 12
            sev = str(finding.get("severity") or "info")
            label = sev.upper()
            if finding.get("status") == "potential_candidate":
                label += " *"
            pdf.text(col_x[0], pdf.y, label, 9, bold=True,
                     color=_SEVERITY_COLORS.get(sev, _DARK))
            for i, line in enumerate(title_lines):
                pdf.text(col_x[1], pdf.y - i * 12, line, 9.5)
            cvss = finding.get("cvss")
            pdf.text(col_x[2], pdf.y,
                     "{:.1f}".format(float(cvss["base_score"]))
                     if cvss else "-", 9.5)
            pdf.text(col_x[3], pdf.y, finding.get("cwe") or "-", 9.5)
            pdf.y -= row_h - 8
            pdf.line(MARGIN, pdf.y, MARGIN + CONTENT_W,
                     (0.85, 0.85, 0.85), 0.4)
        pdf.paragraph("* Potential candidate - manual confirmation "
                      "required.", size=8.5, color=_GREY)

    # Per-finding detail.
    if findings:
        pdf.heading("Finding Details")
        for index, finding in enumerate(findings, start=1):
            sev = str(finding.get("severity") or "info")
            status = str(finding.get("status") or "informational")
            title = "{}. [{}] {}".format(
                index, sev.upper(), finding.get("title"))
            if status == "potential_candidate":
                title += " (POTENTIAL CANDIDATE)"
            pdf.ensure(60)
            pdf.paragraph(title, size=11.5, bold=True,
                          color=_SEVERITY_COLORS.get(sev, _DARK),
                          space_after=2)
            pdf.paragraph(
                "Status: {} | Confidence: {}/100".format(
                    status, finding.get("confidence")), size=9.5,
                color=_GREY, space_after=1)
            if finding.get("primary_classification"):
                pdf.paragraph(
                    "Classification: {} | {} | HTTP {}".format(
                        finding.get("primary_classification"),
                        finding.get("professional_classification") or "-",
                        finding.get("status_code") or "-",
                    ),
                    size=9.5, color=_GREY, space_after=1)
            pdf.paragraph(_cvss_text(finding), size=9.5, space_after=1)
            if finding.get("cvss_rationale"):
                pdf.paragraph("CVSS rationale: {}".format(
                    finding["cvss_rationale"]), size=9, color=_GREY,
                    indent=12, space_after=1)
            elif finding.get("cvss_note"):
                pdf.paragraph(finding["cvss_note"], size=9,
                              color=_GREY, indent=12, space_after=1)
            pdf.paragraph(_cwe_text(finding), size=9.5, space_after=1)
            if finding.get("cwe_url"):
                pdf.paragraph(finding["cwe_url"], size=8.5,
                              color=_GREY, indent=12, space_after=1)
            evidence = redact_text(finding.get("evidence") or "")
            if evidence:
                if len(evidence) > 1200:
                    evidence = (evidence[:1200] +
                                "... [truncated in PDF; full "
                                "evidence in the evidence bundle]")
                pdf.paragraph("Evidence: {}".format(evidence),
                              size=9.5, indent=12, space_after=1)
            if finding.get("evidence_sha256"):
                pdf.paragraph("Evidence SHA-256: {}".format(
                    finding["evidence_sha256"]), size=8,
                    color=_GREY, indent=12, space_after=1)
            if finding.get("remediation"):
                pdf.paragraph("Remediation: {}".format(
                    finding["remediation"]), size=9.5, indent=12,
                    space_after=8)
            else:
                pdf.y -= 6

    return pdf.render("ISF Report - {}".format(title_text))
