"""Extra core tests for the v5.0.2 reliability fixes.

Covers: atomic config writes (no temp files left behind, no
truncation on failure), microsecond report filenames (two reports
in the same second never collide), UTC report timestamps, and the
logger writing a readable history entry. HOME is isolated.
"""

import time

from isf.core import config as config_mod
from isf.core import logger as logger_mod
from isf.core import report as report_mod
from isf.core.report import ToolResult, report_filename


def test_save_config_atomic_leaves_no_temp_files(tmp_path):
    path = tmp_path / "config.yaml"
    cfg = {"theme": "hacker", "timeout": 10, "threads": 4}
    assert config_mod.save_config(cfg, path) is True
    assert path.exists()
    assert "hacker" in path.read_text()
    # No temp file may be left behind in the directory.
    assert list(tmp_path.iterdir()) == [path]
    # Saving again overwrites cleanly.
    cfg["theme"] = "dark"
    assert config_mod.save_config(cfg, path) is True
    assert list(tmp_path.iterdir()) == [path]
    loaded = config_mod.load_config(path)
    assert loaded["theme"] == "dark"


def test_save_config_unwritable_directory_returns_false(tmp_path):
    missing = tmp_path / "no-such-dir" / "config.yaml"
    # Make the parent a file so mkdir fails.
    blocker = tmp_path / "blocker"
    blocker.write_text("x")
    assert config_mod.save_config({}, blocker / "config.yaml") is False


def test_get_env_flag_is_gone():
    """Dead code removed in v5.0.2 — the helper no longer exists."""
    assert not hasattr(config_mod, "get_env_flag")


def test_themes_only_carry_accent():
    for name, theme in config_mod.THEMES.items():
        assert set(theme.keys()) == {"accent"}, name


def test_report_filenames_are_unique_within_one_second():
    first = report_filename("md5", "json")
    second = report_filename("md5", "json")
    assert first != second
    assert first.split("_")[0].count("-") == 2  # YYYY-MM-DD prefix kept
    assert first.endswith("_md5.json")
    assert second.endswith("_md5.json")


def test_report_timestamp_is_utc():
    result = ToolResult("md5", "MD5", "", [], "ok")
    data = result.to_dict()
    assert data["timestamp"].endswith(" UTC")
    # The filename stamp is UTC-based too (no local-time dependence).
    assert report_filename("md5", "json").startswith(
        time.strftime("%Y-%m-%d", time.gmtime())
    )


def test_report_save_and_load_roundtrip(tmp_path):
    result = ToolResult(
        "md5", "MD5 Hash Generator", "",
        [{"label": "Text", "value": "hello"}, {"label": "MD5", "value": "abc"}],
        "MD5: abc",
    )
    for fmt in ("json", "html", "txt"):
        path = report_mod.save_report(result, fmt, report_dir=str(tmp_path))
        assert path.exists()
        text = path.read_text(encoding="utf-8")
        assert "hello" in text
        assert "abc" in text
        assert "8.0.0" in text


def test_save_report_rejects_bad_format(tmp_path):
    result = ToolResult("md5", "MD5", "", [], "ok")
    try:
        report_mod.save_report(result, "docx", report_dir=str(tmp_path))
    except ValueError as exc:
        assert "docx" in str(exc)
    else:
        raise AssertionError("expected ValueError for unknown format")


def test_logger_writes_history_entry(home_dir, monkeypatch):
    import pathlib

    monkeypatch.setattr("pathlib.Path.home", classmethod(lambda cls: home_dir))
    log = logger_mod.setup_logger()
    assert log is not None
    logger_mod.log_run("md5", "hello")
    history = home_dir / ".isf" / "history.log"
    assert history.exists()
    assert "md5" in history.read_text()
    assert "hello" in history.read_text()
