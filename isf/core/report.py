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

REPORT_FORMATS = ("json", "html", "txt")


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

    def to_dict(self) -> dict[str, Any]:
        """Serialise the result for the JSON report."""
        return {
            "tool": self.tool,
            "title": self.title,
            "version": __version__,
            "timestamp": _utc_stamp(),
            "target": self.target,
            "summary": self.summary,
            "results": self.rows,
            "extra": self.extra,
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
    return json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n"


def render_txt(result: ToolResult) -> str:
    """Render a result as plain, readable text."""
    lines = [
        "DARK IBRAHIM - IBRAHIM SECURITY FRAMEWORK (ISF) v{}".format(__version__),
        "=" * 60,
        "Tool    : {}".format(result.title),
        "Target  : {}".format(result.target or "-"),
        "Date    : {}".format(_utc_stamp()),
        "-" * 60,
    ]
    if result.rows:
        if all(set(row.keys()) == {"label", "value"} for row in result.rows):
            width = max(len(str(row["label"])) for row in result.rows)
            for row in result.rows:
                lines.append(
                    "{:<{w}} : {}".format(row["label"], row["value"], w=width)
                )
        else:
            # B8: use the UNION of all row keys (in first-seen order),
            # not only the first row's keys — otherwise finding rows
            # (parameter/test/method/confidence/...) render as empty
            # cells when they follow label/value rows.
            keys: list[str] = []
            for row in result.rows:
                for key in row.keys():
                    if key not in keys:
                        keys.append(str(key))
            lines.append(" | ".join(keys))
            lines.append("-" * 60)
            for row in result.rows:
                lines.append(" | ".join(str(row.get(k, "")) for k in keys))
    if result.summary:
        lines.append("-" * 60)
        lines.append(result.summary)
    if result.extra:
        # Extra details (e.g. a tool's full SAN list) are part of the
        # report: JSON already carries ``extra`` verbatim, and the TXT
        # export must not silently drop it. The terminal view may show
        # a truncated version; the exports never do.
        lines.append("-" * 60)
        lines.append("Extra details:")
        for key, value in result.extra.items():
            if isinstance(value, (dict, list)):
                rendered = json.dumps(value, ensure_ascii=False)
            else:
                rendered = str(value)
            lines.append("  {}: {}".format(key, rendered))
    lines.append("=" * 60)
    lines.append("For educational purposes and authorized security testing only.")
    return "\n".join(lines) + "\n"


def render_html(result: ToolResult) -> str:
    """Render a result as a styled dark-theme HTML page."""
    esc = html.escape
    if result.rows:
        if all(set(row.keys()) == {"label", "value"} for row in result.rows):
            body_rows = "".join(
                "<tr><td>{}</td><td>{}</td></tr>".format(
                    esc(str(row["label"])), esc(str(row["value"]))
                )
                for row in result.rows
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
            for row in result.rows:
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
                for row in result.rows
            )
            table = "<table><tr>{}</tr>{}</table>".format(header, body_rows)
    else:
        table = "<p>No results.</p>"
    summary = (
        "<p class='summary'>{}</p>".format(esc(result.summary))
        if result.summary
        else ""
    )
    extra_section = ""
    if result.extra:
        # Extra details (e.g. a tool's full assessment dict) are part
        # of the report: JSON already carries ``extra`` verbatim and
        # TXT renders it, so HTML must not silently drop it either.
        extra_section = (
            "<h2>Extra details</h2><pre>{}</pre>".format(
                esc(json.dumps(result.extra, indent=2, ensure_ascii=False))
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
{summary}
{extra_section}
</main>
<footer>For educational purposes and authorized security testing only.<br>
DARK IBRAHIM - https://github.com/darkibrahim193-tech</footer>
</body>
</html>
""".format(
        title=esc(result.title),
        version=esc(__version__),
        target=esc(result.target or "-"),
        date=esc(_utc_stamp()),
        table=table,
        summary=summary,
        extra_section=extra_section,
    )


_RENDERERS = {"json": render_json, "html": render_html, "txt": render_txt}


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
        raise ValueError("Unknown report format '{}'. Use json, html or txt.".format(fmt))
    directory = Path(report_dir) if report_dir else Path.home() / ".isf" / "reports"
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / report_filename(result.tool, fmt)
    path.write_text(_RENDERERS[fmt](result), encoding="utf-8")
    return path
