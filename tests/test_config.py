"""Tests for the config loader (isf.core.config).

Covers defaults, the PyYAML path when available, the built-in fallback
parser, corrupt files and invalid values. No network calls.
"""

from isf.core.config import (
    DEFAULTS,
    _dump_simple_yaml,
    _parse_simple_yaml,
    get_theme,
    load_config,
    save_config,
)


def test_defaults_when_file_is_missing(tmp_path):
    cfg = load_config(tmp_path / "does-not-exist.yaml")
    assert cfg == DEFAULTS
    assert cfg["theme"] == "dark"
    assert cfg["timeout"] == 10
    assert cfg["threads"] == 20
    assert cfg["consent_accepted"] is False
    assert cfg["update_check"] is True


def test_corrupt_file_falls_back_to_defaults(tmp_path):
    bad = tmp_path / "config.yaml"
    bad.write_text(":\n: bad: [\n{{{not yaml", encoding="utf-8")
    assert load_config(bad) == DEFAULTS


def test_non_dict_yaml_falls_back_to_defaults(tmp_path):
    bad = tmp_path / "config.yaml"
    bad.write_text("- just\n- a\n- list\n", encoding="utf-8")
    assert load_config(bad) == DEFAULTS


def test_save_and_load_round_trip(tmp_path):
    path = tmp_path / "config.yaml"
    cfg = dict(DEFAULTS)
    cfg["theme"] = "hacker"
    cfg["timeout"] = 5
    cfg["consent_accepted"] = True
    assert save_config(cfg, path) is True
    loaded = load_config(path)
    assert loaded["theme"] == "hacker"
    assert loaded["timeout"] == 5
    assert loaded["consent_accepted"] is True
    assert loaded["threads"] == 20  # untouched default survives


def test_invalid_theme_is_corrected(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("theme: rainbow\n", encoding="utf-8")
    assert load_config(path)["theme"] == "dark"


def test_timeout_and_threads_are_clamped(tmp_path):
    path = tmp_path / "config.yaml"
    path.write_text("timeout: 9999\nthreads: 0\n", encoding="utf-8")
    cfg = load_config(path)
    assert cfg["timeout"] == 120
    assert cfg["threads"] == 1


def test_simple_yaml_parser():
    parsed = _parse_simple_yaml(
        "# comment\n"
        "theme: hacker\n"
        "timeout: 7\n"
        "consent_accepted: true\n"
        'report_dir: "/tmp/reports"\n'
        "\n"
    )
    assert parsed["theme"] == "hacker"
    assert parsed["timeout"] == 7
    assert parsed["consent_accepted"] is True
    assert parsed["report_dir"] == "/tmp/reports"


def test_simple_yaml_dump_and_parse_round_trip():
    dumped = _dump_simple_yaml({"theme": "minimal", "timeout": 12, "update_check": False})
    parsed = _parse_simple_yaml(dumped)
    assert parsed["theme"] == "minimal"
    assert parsed["timeout"] == 12
    assert parsed["update_check"] is False


def test_get_theme_maps():
    assert get_theme({"theme": "dark"})["accent"] == "red"
    assert get_theme({"theme": "hacker"})["accent"] == "green"
    assert get_theme({"theme": "minimal"})["accent"] == "white"
    assert get_theme({"theme": "unknown"})["accent"] == "red"  # falls back to dark
