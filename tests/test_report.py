"""Tests for the report writer (isf.core.report).

File output only — no network calls.
"""

import json

import pytest

from isf import __version__
from isf.core.report import ToolResult, report_filename, save_report


def _sample_result() -> ToolResult:
    return ToolResult(
        "port-scan",
        "Port Scanner",
        "example.com",
        [
            {"port": 80, "service": "HTTP", "state": "open", "banner": ""},
            {"port": 443, "service": "HTTPS", "state": "open", "banner": ""},
        ],
        "Scan complete: 2 open port(s) on example.com.",
    )


def test_save_json_report(tmp_path):
    path = save_report(_sample_result(), "json", report_dir=tmp_path)
    assert path.exists()
    assert path.suffix == ".json"
    assert path.name.endswith("_port-scan.json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["tool"] == "port-scan"
    assert data["target"] == "example.com"
    assert data["version"] == __version__
    assert len(data["results"]) == 2
    assert data["results"][0]["port"] == 80


def test_save_html_report(tmp_path):
    path = save_report(_sample_result(), "html", report_dir=tmp_path)
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    assert "DARK IBRAHIM" in text
    assert "Port Scanner" in text
    assert "example.com" in text
    assert "<table>" in text
    assert "dark" in text.lower() or "#0a0a0f" in text


def test_save_txt_report(tmp_path):
    path = save_report(_sample_result(), "txt", report_dir=tmp_path)
    assert path.exists()
    text = path.read_text(encoding="utf-8")
    assert "DARK IBRAHIM" in text
    assert "Port Scanner" in text
    assert "example.com" in text
    assert "80" in text


def test_label_value_rows_render_in_txt(tmp_path):
    result = ToolResult("md5", "MD5 Hash Generator", "",
                        [{"label": "MD5", "value": "abc123"}],
                        "MD5: abc123")
    path = save_report(result, "txt", report_dir=tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "MD5" in text and "abc123" in text


def test_txt_report_includes_extra_details(tmp_path):
    # Extra data (e.g. an SSL tool's full SAN list) must reach the TXT
    # export, not only the JSON one; a result without extra is unchanged.
    result = ToolResult("ssl-info", "SSL Certificate Info", "example.com",
                        [{"label": "Subject", "value": "example.com"}],
                        "SSL certificate for example.com: VALID.",
                        {"subject_alt_names": ["example.com", "www.example.com"],
                         "overall": "VALID"})
    path = save_report(result, "txt", report_dir=tmp_path)
    text = path.read_text(encoding="utf-8")
    assert "www.example.com" in text
    assert "Extra details:" in text
    plain = ToolResult("md5", "MD5 Hash Generator", "",
                       [{"label": "MD5", "value": "abc123"}], "MD5: abc123")
    plain_text = save_report(plain, "txt", report_dir=tmp_path).read_text(
        encoding="utf-8")
    assert "Extra details:" not in plain_text


def test_unknown_format_raises():
    with pytest.raises(ValueError):
        save_report(_sample_result(), "docx", report_dir="/tmp")


def test_report_filename_is_timestamped():
    name = report_filename("port-scan", "json")
    assert name.endswith("_port-scan.json")
    assert len(name.split("_")[0]) == 10  # YYYY-MM-DD
    assert name[4] == "-" and name[7] == "-"


def test_report_filename_sanitises_tool_name():
    name = report_filename("my tool!", "json")
    assert " " not in name
    assert "!" not in name
