"""Tests for the CLI entry point and interactive menu (isf/main.py).

Covers the v5.0.2 changes: ``--allow-private`` is plumbed through
to the tools, untrusted tool output is rendered as plain text (no
Rich markup injection), the help panel derives the tool count, a
bare ``search`` prints usage instead of an "invalid choice" error,
the menu no longer sleeps 0.6s per selection, and plugin CLI flags
are validated against the argument parser. HOME is isolated so no
test writes to the real ~/.isf.
"""

import pytest

from isf import __version__
from isf.core.report import ToolResult
from isf.main import (
    build_parser,
    display_result,
    interactive_menu,
    main,
    show_help,
    show_menu,
    validate_plugin_cli_flags,
)
from isf.plugins import get_plugins


@pytest.fixture
def _no_update_check(monkeypatch):
    """Never hit the network from menu tests."""
    monkeypatch.setattr("isf.main.check_for_updates", lambda: None)


@pytest.fixture
def _isolated_config(monkeypatch, home_dir):
    """Point the config/report dirs at a throwaway HOME."""
    import isf.core.config as config_mod

    reports = home_dir / "reports"
    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir", str(reports))
    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", True)
    return home_dir


def _scripted_input(monkeypatch, answers):
    """Feed ``answers`` to every input() call, then raise EOFError."""
    iterator = iter(answers)

    def fake_input(prompt=""):
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError

    monkeypatch.setattr("builtins.input", fake_input)


def test_version_flag(capsys):
    # argparse handles --version by raising SystemExit(0).
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    assert "ISF {}".format(__version__) in capsys.readouterr().out
    assert __version__ == "8.0.0"


@pytest.mark.parametrize("latest,current,expected", [
    ("7.8.1", "7.8.0", True),    # genuinely newer
    ("7.9.0", "7.8.0", True),
    ("8.0.0", "7.8.0", True),
    ("v7.8.1", "7.8.0", True),   # tag with a "v" prefix
    ("7.8.0", "7.8.0", False),   # same version
    ("7.0.0", "7.8.0", False),   # OLDER release must not be called "newer"
    ("4.0.4", "7.8.0", False),
    ("not-a-version", "7.8.0", False),  # unparseable tag
    ("", "7.8.0", False),
    ("7.8.0", "not-a-version", False),
])
def test_is_newer_version(latest, current, expected):
    from isf.main import _is_newer_version

    assert _is_newer_version(latest, current) is expected


def test_check_for_updates_ignores_older_release(monkeypatch, capsys):
    """The live GitHub release is still v7.0.0 — running v8.0.0 must
    NOT print a bogus 'newer version available' notice."""
    from tests.conftest import FakeResponse

    def fake_fetch(session, url, **kwargs):
        assert "github.com" in url
        return FakeResponse(text='{"tag_name": "v7.0.0"}', url=url)

    monkeypatch.setattr("isf.main.safe_fetch", fake_fetch)
    from isf.main import check_for_updates

    check_for_updates()
    assert "newer ISF version" not in capsys.readouterr().out


def test_check_for_updates_announces_newer_release(monkeypatch, capsys):
    from tests.conftest import FakeResponse

    def fake_fetch(session, url, **kwargs):
        return FakeResponse(text='{"tag_name": "v8.0.1"}', url=url)

    monkeypatch.setattr("isf.main.safe_fetch", fake_fetch)
    from isf.main import check_for_updates

    check_for_updates()
    out = capsys.readouterr().out
    assert "newer ISF version" in out
    assert "v8.0.1" in out


def test_list_flag_lists_41_tools(capsys):
    assert main(["--list"]) == 0
    out = capsys.readouterr().out
    assert "ISF v8.0.0" in out
    for plugin in get_plugins():
        assert plugin.slug in out


def test_unknown_tool_returns_2(capsys, _isolated_config):
    assert main(["--tool", "no-such-tool"]) == 2
    assert "Unknown tool" in capsys.readouterr().out


def test_cli_md5_tool(capsys, _isolated_config):
    assert main(["--tool", "md5", "--text", "hello"]) == 0
    out = capsys.readouterr().out
    assert "5d41402abc4b2a76b9719d911017c592" in out


def test_cli_md5_json_report_saved(capsys, _isolated_config):
    assert main(["--tool", "md5", "--text", "hello", "--json"]) == 0
    reports = _isolated_config / "reports"
    files = list(reports.glob("*.json"))
    assert len(files) == 1
    assert "md5" in files[0].name
    assert "5d41402abc4b2a76b9719d911017c592" in files[0].read_text()


def test_cli_html_and_txt_reports(capsys, _isolated_config):
    assert main(["--tool", "sha256", "--text", "hello", "--html", "--txt"]) == 0
    reports = _isolated_config / "reports"
    assert len(list(reports.glob("*.html"))) == 1
    assert len(list(reports.glob("*.txt"))) == 1


def test_cli_allow_private_flag_exists():
    parser = build_parser()
    args = parser.parse_args(["--tool", "url-scan", "-t", "http://127.0.0.1/", "--allow-private"])
    assert args.allow_private is True
    args = parser.parse_args(["--tool", "url-scan", "-t", "https://example.com"])
    assert args.allow_private is False


def test_validate_plugin_cli_flags_all_declared():
    parser = build_parser()
    assert validate_plugin_cli_flags(parser) == []


def test_validate_plugin_cli_flags_catches_unknown_flag(monkeypatch):
    from isf.plugins import Plugin, REGISTRY

    parser = build_parser()
    fake = Plugin("fake-tool", "Fake", "Test", "Fake.", lambda ctx: None,
                  ["--does-not-exist"])
    monkeypatch.setitem(REGISTRY, "fake-tool", fake)
    try:
        warnings = validate_plugin_cli_flags(parser)
        assert len(warnings) == 1
        assert "fake-tool" in warnings[0]
        assert "--does-not-exist" in warnings[0]
    finally:
        REGISTRY.pop("fake-tool", None)


def test_display_result_escapes_markup(capsys):
    """A server-controlled value containing Rich markup must be shown
    literally, not interpreted as formatting."""
    result = ToolResult(
        "test", "Test Tool", "example.com",
        [{"label": "Banner", "value": "[bold red]FAKE[/bold red]"}],
        "done",
    )
    display_result(result)
    out = capsys.readouterr().out
    assert "[bold red]FAKE[/bold red]" in out
    # And it must not be rendered as red bold text (no ANSI colour code
    # from the markup — the literal brackets are printed instead).


def test_display_result_mixed_shape_rows_show_union_of_keys(capsys):
    result = ToolResult(
        "test", "Test Tool", "",
        [{"port": 80, "state": "open"}, {"port": 443, "state": "open", "banner": "SSH"}],
        "2 open",
    )
    display_result(result)
    out = capsys.readouterr().out
    assert "Banner" in out
    assert "SSH" in out


def test_show_help_shows_dynamic_tool_count(capsys):
    show_help({"accent": "red"})
    out = capsys.readouterr().out
    assert "01-{:02d}".format(len(get_plugins())) in out


def test_menu_quit_with_q(monkeypatch, _isolated_config, _no_update_check):
    _scripted_input(monkeypatch, ["q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0


def test_menu_bare_search_prints_usage(monkeypatch, capsys, _isolated_config, _no_update_check):
    _scripted_input(monkeypatch, ["search", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    out = capsys.readouterr().out
    assert "Usage: /text or 'search text'" in out
    assert "Invalid choice" not in out


def test_menu_search_filters_tools(monkeypatch, capsys, _isolated_config, _no_update_check):
    _scripted_input(monkeypatch, ["/jwt", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    out = capsys.readouterr().out
    assert "JWT Decoder" in out


def test_menu_unknown_choice_then_quit(monkeypatch, capsys, _isolated_config, _no_update_check):
    _scripted_input(monkeypatch, ["xyzzy", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    assert "Invalid choice" in capsys.readouterr().out


def test_menu_eof_exits_cleanly(monkeypatch, _isolated_config, _no_update_check):
    _scripted_input(monkeypatch, [])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0


def test_menu_runs_a_tool_and_quits(monkeypatch, capsys, _isolated_config, _no_update_check):
    """Pick tool 25 (MD5) from the menu, answer its prompt, then quit."""
    _scripted_input(monkeypatch, ["25", "hello", "n", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    out = capsys.readouterr().out
    assert "5d41402abc4b2a76b9719d911017c592" in out


def test_menu_redtiger_style_category_boxes(capsys):
    """60 tools are shown as one HEAVY-bordered box per category.

    RedTiger-style: Network Scanner, OSINT, Web Utilities, Security
    Utilities, System Info and Android Security (shortened on screen
    from the full category name) each get their own box, laid out in
    columns on a wide terminal. The tools are numbered 01-60 in
    display order, sequentially by category, and Exit is 61 in the
    last box.
    """
    plugins = get_plugins()
    assert len(plugins) == 60
    number_map = show_menu(plugins, {"accent": "red"})
    assert len(number_map) == 60
    assert number_map["01"].name == "IP Pinger"
    assert number_map["05"].name == "DNS Resolution Time"
    assert number_map["06"].name == "IPv4 / IPv6 Detection"
    assert number_map["07"].name == "Network Quality Classification"
    assert number_map["08"].name == "IP Tracker"
    assert number_map["13"].name == "Google Dorking Query Builder"
    assert number_map["14"].name == "Image EXIF Analyzer"
    assert number_map["15"].name == "Instagram & Username OSINT"
    assert number_map["16"].name == "URL Scanner"
    assert number_map["22"].name == "Open Redirect Checker"
    assert number_map["23"].name == "Website Vulnerability Scanner"
    assert number_map["24"].name == "SQLi / XSS Checker"
    assert number_map["25"].name == "MD5 Hash Generator"
    assert number_map["32"].name == "Password Strength & Hash Audit"
    assert number_map["33"].name == "System Info"
    assert number_map["35"].name == "Android RAT Detection"
    assert number_map["41"].name == "Malware Sample Quarantine"
    out = capsys.readouterr().out
    for category in ("Network Scanner", "OSINT", "Web Utilities",
                     "Security Utilities", "System Info", "Android Security",
                         "Advanced Web Security",
                         "Advanced Information Gathering"):
        assert category in out
    assert "Android Security & Malware Intelligence" not in out
    assert out.index("Network Scanner") < out.index("OSINT") < out.index("Web Utilities")
    assert out.index("Web Utilities") < out.index("Security Utilities") < out.index("Android Security")
    assert out.index("Malware Sample Quarantine") < out.index("Advanced Web Security")
    assert out.index("API Security") < out.index("Advanced Information Gathering")
    assert out.index("JSON / HTML Export") < out.index("Exit Toolkit")
    # Medium-thick HEAVY border, one box per category: 8 boxes.
    assert out.count("┏") == 8
    assert out.count("┗") == 8


def test_menu_filtered_view_shows_only_matching_boxes(capsys):
    """A search-filtered view shows only the matching category boxes."""
    plugins = [p for p in get_plugins() if "hash" in p.name.lower()]
    assert 0 < len(plugins) <= 16
    number_map = show_menu(plugins, {"accent": "red"})
    assert len(number_map) == 60  # full map, so numbers still work in a filtered view
    out = capsys.readouterr().out
    assert "Security Utilities" in out
    assert "Network Scanner" not in out
    assert out.count("┏") == 1


def test_consent_decline_exits_1(monkeypatch, capsys, home_dir):
    import isf.core.config as config_mod

    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", False)
    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir", str(home_dir / "reports"))
    _scripted_input(monkeypatch, ["n"])
    assert main(["--list"]) == 0  # --list does not need consent
    assert main(["--tool", "md5", "--text", "hello"]) == 1
    assert "Consent declined" in capsys.readouterr().out


def test_consent_accept_saves_config(monkeypatch, home_dir):
    import isf.core.config as config_mod

    monkeypatch.setitem(config_mod.DEFAULTS, "consent_accepted", False)
    monkeypatch.setitem(config_mod.DEFAULTS, "report_dir", str(home_dir / "reports"))
    _scripted_input(monkeypatch, ["y"])
    assert main(["--tool", "md5", "--text", "hello"]) == 0
    saved = config_mod.load_config()
    assert saved.get("consent_accepted") is True


@pytest.mark.parametrize("width", [50, 60, 76, 80, 87, 88, 100, 120])
def test_menu_names_never_cut_at_any_width(monkeypatch, width):
    """Regression: 2-column menu squeezed boxes at 76-87 cols and cut
    long tool names. Below 88 cols boxes must stack; at/above, the
    2-column boxes are wide enough for the longest name."""
    import io

    from rich.console import Console

    import isf.main as main_mod

    buf = io.StringIO()
    monkeypatch.setattr(main_mod, "console",
                        Console(file=buf, width=width, force_terminal=False))
    number_map = show_menu(get_plugins(), {"accent": "red"})
    out = buf.getvalue()
    assert number_map["51"].slug == "adv-api"
    assert number_map["60"].slug == "osint-export"
    for name in ("Website Vulnerability Scanner",
                 "Password Strength & Hash Audit",
                 "Advanced Web Security", "Exit Toolkit"):
        assert name in out, (width, name)
