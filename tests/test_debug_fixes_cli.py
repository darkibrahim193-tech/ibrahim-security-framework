"""Regression tests for the CLI/config/display robustness fixes.

Covers: non-UTF-8 console encoding, --api-port validation, config
home-directory fallback and string-boolean parsing, empty-string
name flags, report-save failure exit code, Android prompt EOF,
subprocess output decoding, and ANSI/ESC stripping in console and
TXT report output. HOME is isolated so no test writes to ~/.isf.
"""

import argparse
import io
import os
import subprocess
import sys
from pathlib import Path

import pytest
from rich.console import Console

import isf.core.config as config_mod
from isf.core.report import ToolResult, save_report
from isf.main import (
    _result_for_report,
    build_parser,
    display_result,
    main,
    run_api_command,
    strip_terminal_sequences,
)
from isf.plugins import ToolContext

PROJECT_ROOT = Path(__file__).resolve().parent.parent
ESC = "\x1b"


# ---------------------------------------------------------------------------
# 1. Non-UTF-8 stdout must not crash --list or the menu
# ---------------------------------------------------------------------------

def _run_isf_ascii(tmp_path, argv, stdin=""):
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PYTHONIOENCODING"] = "ascii"
    return subprocess.run(
        [sys.executable, "main.py"] + argv,
        cwd=str(PROJECT_ROOT), env=env, input=stdin,
        capture_output=True, text=True, encoding="utf-8",
        errors="replace", timeout=60,
    )


def test_ascii_encoding_list_does_not_crash(tmp_path):
    proc = _run_isf_ascii(tmp_path, ["--list"])
    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr
    assert "adv-api" in proc.stdout


def test_ascii_encoding_menu_does_not_crash(tmp_path):
    proc = _run_isf_ascii(tmp_path, ["--no-update-check"], stdin="y\nq\n")
    assert proc.returncode == 0, proc.stderr
    assert "Traceback" not in proc.stderr
    assert "Exit Toolkit" in proc.stdout


# ---------------------------------------------------------------------------
# 2. --api-port validation
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("port", ["0", "65536", "99999", "-1", "abc", "8.5"])
def test_api_port_out_of_range_is_clean_argparse_error(port):
    with pytest.raises(SystemExit) as excinfo:
        main(["--api", "--api-port", port])
    assert excinfo.value.code == 2


@pytest.mark.parametrize("port", ["1", "8765", "65535"])
def test_api_port_in_range_parses(port):
    args = build_parser().parse_args(["--api", "--api-port", port])
    assert args.api_port == int(port)


def test_run_api_command_rejects_bad_port_without_traceback(capsys):
    args = argparse.Namespace(api_host="127.0.0.1", api_port=99999,
                              api_allow_remote=False)
    assert run_api_command(args) == 2
    assert "between 1 and 65535" in capsys.readouterr().out


# ---------------------------------------------------------------------------
# 3. Config: home fallback + string booleans
# ---------------------------------------------------------------------------

def _break_home(monkeypatch):
    def boom(cls):
        raise RuntimeError("no home directory")
    monkeypatch.setattr("pathlib.Path.home", classmethod(boom))


def test_config_dir_falls_back_when_home_unavailable(monkeypatch, tmp_path):
    _break_home(monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert config_mod.get_config_dir() == tmp_path / ".isf"
    assert config_mod.get_default_report_dir() == (
        tmp_path / ".isf" / "reports")
    # Load/save still work against the fallback location.
    assert config_mod.load_config()["theme"] == "dark"
    assert config_mod.save_config({"theme": "hacker"}) is True
    assert (tmp_path / ".isf" / "config.yaml").is_file()
    assert config_mod.load_config()["theme"] == "hacker"


def test_android_quarantine_dir_falls_back(monkeypatch, tmp_path):
    from isf.plugins.android import _default_quarantine_dir

    _break_home(monkeypatch)
    monkeypatch.chdir(tmp_path)
    assert _default_quarantine_dir() == str(tmp_path / ".isf" / "quarantine")


@pytest.mark.parametrize("word", ["false", "no", "0", "off", "FALSE", " No "])
def test_config_string_false_words_parse_as_false(tmp_path, word):
    path = tmp_path / "config.yaml"
    path.write_text(
        'consent_accepted: "{}"\nupdate_check: "{}"\n'.format(word, word),
        encoding="utf-8")
    cfg = config_mod.load_config(path)
    assert cfg["consent_accepted"] is False
    assert cfg["update_check"] is False


@pytest.mark.parametrize("word", ["true", "yes", "1", "on"])
def test_config_string_true_words_parse_as_true(tmp_path, word):
    path = tmp_path / "config.yaml"
    path.write_text(
        'consent_accepted: "{}"\nupdate_check: "{}"\n'.format(word, word),
        encoding="utf-8")
    cfg = config_mod.load_config(path)
    assert cfg["consent_accepted"] is True
    assert cfg["update_check"] is True


def test_config_unquoted_no_and_off_parse_as_false(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("consent_accepted: no\nupdate_check: off\n",
                    encoding="utf-8")
    cfg = config_mod.load_config(path)
    assert cfg["consent_accepted"] is False
    assert cfg["update_check"] is False


# ---------------------------------------------------------------------------
# 4. Empty-string name flags are a clean error, not the menu
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("flag", ["--tool", "--plugin-run", "--plugin-info",
                                  "--plugin-enable", "--plugin-disable"])
@pytest.mark.parametrize("value", ["", "   "])
def test_empty_name_flag_exits_2(flag, value, capsys):
    assert main([flag, value]) == 2
    out = capsys.readouterr().out
    assert "non-empty" in out
    assert "PLEASE READ" not in out  # no consent screen / menu


# ---------------------------------------------------------------------------
# 5. Report save failure exits non-zero
# ---------------------------------------------------------------------------

@pytest.fixture
def _consented(monkeypatch, tmp_path):
    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", True)
    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir",
                        str(tmp_path / "reports"))
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


def test_report_save_failure_exits_1(monkeypatch, capsys, _consented):
    def failing_save(result, fmt, report_dir=None):
        raise OSError("disk full")

    monkeypatch.setattr("isf.main.save_report", failing_save)
    assert main(["--tool", "md5", "--text", "hello", "--json"]) == 1
    assert "Could not save report" in capsys.readouterr().out


def test_one_failed_format_still_saves_the_rest(monkeypatch, capsys,
                                                _consented):
    saved = []

    def flaky_save(result, fmt, report_dir=None):
        if fmt == "json":
            raise OSError("disk full")
        saved.append(fmt)
        return Path(report_dir or ".") / ("report." + fmt)

    monkeypatch.setattr("isf.main.save_report", flaky_save)
    rc = main(["--tool", "md5", "--text", "hello", "--json", "--txt"])
    assert rc == 1
    assert saved == ["txt"]
    out = capsys.readouterr().out
    assert "Could not save report" in out
    assert "Report saved" in out


# ---------------------------------------------------------------------------
# 6. Android prompts on EOF / Ctrl-C; subprocess decoding
# ---------------------------------------------------------------------------

def _interactive_ctx(target=None, options=None):
    return ToolContext(
        console=Console(file=io.StringIO(), force_terminal=False, width=100),
        config={"timeout": 5, "threads": 4},
        interactive=True, target=target, options=dict(options or {}),
    )


@pytest.mark.parametrize("exc", [EOFError, KeyboardInterrupt])
def test_device_audit_mode_prompt_eof_cancels(monkeypatch, exc):
    from isf.plugins.android import run_device_audit

    def raising_input(prompt=""):
        raise exc

    monkeypatch.setattr("builtins.input", raising_input)
    assert run_device_audit(_interactive_ctx()) is None


def test_adb_ownership_prompt_eof_cancels(monkeypatch):
    from isf.plugins.android import _run_adb_audit

    def raising_input(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", raising_input)
    assert _run_adb_audit(_interactive_ctx()) is None


def test_quarantine_prompt_eof_quarantines_nothing(monkeypatch, tmp_path):
    from isf.plugins.android import run_quarantine

    sample = tmp_path / "sample.apk"
    sample.write_bytes(b"sample")
    qdir = tmp_path / "quarantine"

    def raising_input(prompt=""):
        raise EOFError

    monkeypatch.setattr("builtins.input", raising_input)
    ctx = _interactive_ctx(options={"file": str(sample),
                                    "quarantine_dir": str(qdir)})
    assert run_quarantine(ctx) is None
    assert sample.is_file()  # original untouched
    assert not qdir.exists() or not list(qdir.iterdir())


def test_adb_runner_decodes_invalid_utf8_with_replacement():
    from isf.android.adb_audit import _default_runner

    code, output = _default_runner(
        [sys.executable, "-c",
         "import sys; sys.stdout.buffer.write(b'ok\\xff\\xfe')"], 10)
    assert code == 0
    assert output.startswith("ok")
    assert "\ufffd" in output


def test_ping_subprocess_uses_replace_decoding(monkeypatch):
    import isf.plugins.network as network

    seen = {}

    def fake_run(argv, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(argv, 0, stdout="reply\n",
                                           stderr="")

    monkeypatch.setattr(network.subprocess, "run", fake_run)
    ctx = ToolContext(
        console=Console(file=io.StringIO(), force_terminal=False, width=100),
        config={"timeout": 5, "threads": 4},
        interactive=False, target="example.com", options={},
    )
    result = network.run_ip_ping(ctx)
    assert result is not None
    assert seen.get("errors") == "replace"
    assert seen.get("text") is True


# ---------------------------------------------------------------------------
# 7. ANSI/ESC stripping in console + TXT output
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("raw,expected", [
    (ESC + "[31mRED" + ESC + "[0m", "RED"),
    (ESC + "[1;32mOK" + ESC + "[0m done", "OK done"),
    (ESC + "]8;;https://example.com\x07link" + ESC + "]8;;\x07", "link"),
    (ESC + "]0;window title\x07text", "text"),
    ("a\rb\x07c", "abc"),
    ("plain text", "plain text"),
    ("line one\nline two", "line one\nline two"),
])
def test_strip_terminal_sequences(raw, expected):
    assert strip_terminal_sequences(raw) == expected


def test_display_result_strips_ansi(capsys):
    result = ToolResult(
        "test", "Test Tool", "example.com",
        [{"label": ESC + "[31mBanner" + ESC + "[0m",
          "value": ESC + "]0;title\x07SSH-2.0" + ESC + "[2J"}],
        ESC + "[32mdone" + ESC + "[0m",
    )
    display_result(result)
    out = capsys.readouterr().out
    assert ESC not in out
    assert "Banner" in out
    assert "SSH-2.0" in out
    assert "done" in out


def test_txt_report_copy_is_sanitized_original_untouched(tmp_path):
    result = ToolResult(
        "test", "Test" + ESC + "[31m Tool", "example.com",
        [{"label": "Banner", "value": ESC + "[31mSSH" + ESC + "[0m"}],
        ESC + "[32mdone" + ESC + "[0m",
        {"note": ESC + "[33mcareful" + ESC + "[0m"},
        findings=[{"title": ESC + "[31mFinding" + ESC + "[0m",
                   "severity": "low", "evidence": ESC + "[31mx" + ESC + "[0m"}],
    )
    clean = _result_for_report(result, "txt")
    assert clean is not result
    assert ESC not in clean.title
    assert ESC not in clean.rows[0]["value"]
    assert ESC not in clean.summary
    # Original keeps the exact values for JSON/HTML/etc.
    assert ESC in result.rows[0]["value"]
    assert _result_for_report(result, "json") is result

    path = save_report(clean, "txt", report_dir=str(tmp_path))
    text = path.read_text(encoding="utf-8")
    assert ESC not in text
    assert "SSH" in text
