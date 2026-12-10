"""Tests for the authorization gate (v7.9.0, MD's request).

Every tool that contacts an external target carries
``requires_authorization=True``: the interactive menu asks
"[?] Do you have authorization to test <target>? (y/n): " before the
tool runs, and CLI mode refuses to run it without ``--authorize``.
Purely local tools need neither a prompt nor the flag.
"""

import io

import pytest
from rich.console import Console

from isf.main import interactive_menu, main
from isf.plugins import ToolContext, get_plugin, get_plugins
from tests.conftest import FakeResponse, make_ctx


# ---------------------------------------------------------------------------
# Fixtures (same isolation as tests/test_main.py)
# ---------------------------------------------------------------------------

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
    """Feed ``answers`` to every input() call, then raise EOFError.

    Returns the list of prompts that were shown, so tests can assert
    on the exact authorization question (a fake input() does not echo
    its prompt to stdout the way the real one does).
    """
    iterator = iter(answers)
    prompts = []

    def fake_input(prompt=""):
        prompts.append(prompt)
        try:
            return next(iterator)
        except StopIteration:
            raise EOFError

    monkeypatch.setattr("builtins.input", fake_input)
    return prompts


def _interactive_ctx(monkeypatch, answers):
    """A ToolContext in menu mode whose input() returns ``answers``.

    Returns (ctx, prompts): the prompts list records every question
    shown, including the authorization question.
    """
    prompts = _scripted_input(monkeypatch, answers)
    ctx = ToolContext(console=Console(file=io.StringIO(), force_terminal=False, width=100),
                      config={"timeout": 5, "threads": 4}, interactive=True)
    return ctx, prompts


# ---------------------------------------------------------------------------
# Registry: which tools require authorization
# ---------------------------------------------------------------------------

AUTHORIZED_SLUGS = {
    # Network Scanner (all 7)
    "ip-ping", "port-scan", "dns-lookup", "header-analyzer",
    "dns-timing", "ip-version", "net-quality",
    # OSINT (all except the local dorking builder and the EXIF reader)
    "ip-tracker", "my-ip", "phone-info", "username-search", "whois",
    "username-osint",
    # Web Utilities (all)
    "url-scan", "admin-finder", "subdomain-finder", "ssl-info",
    "tech-detect", "cors-check", "open-redirect", "vuln-scan", "sqli-xss",
    # Security Utilities: only MAC lookup (it calls api.macvendors.com)
    "mac-lookup",
    # System Info: only the VPN check (it calls ip-api.com)
    "vpn-check",
    # Advanced Web Security 42-51 (all contact the target)
    "adv-sqli", "adv-xss", "adv-csrf", "adv-idor", "adv-ssrf",
    "adv-ssti", "adv-traversal", "adv-smuggling", "adv-misconfig",
    "adv-api",
    # Advanced Information Gathering 53-59 (network tools; SpiderFoot
    # run mode is gated inside the tool, import is a local file read)
    "subdomain-discovery", "dns-enum", "whois-intel", "ip-intel",
    "email-intel", "ssl-discovery", "osint-report",
}

LOCAL_SLUGS = {
    "md5", "sha256", "password-gen", "base64", "hash-id", "jwt-decode",
    "sysinfo", "pass-audit", "dorking", "exif-analyze",
    "rat-detect", "apk-analyze", "net-monitor", "c2-ioc",
    "device-audit", "forensic-log", "quarantine",
    # Local file tools (SpiderFoot import / export; run mode gated
    # inside the SpiderFoot tool itself)
    "spiderfoot", "osint-export",
}


def test_every_tool_has_an_authorization_decision():
    slugs = {p.slug for p in get_plugins()}
    assert slugs == AUTHORIZED_SLUGS | LOCAL_SLUGS, (
        "a tool is missing from both sets: {}".format(slugs ^ (AUTHORIZED_SLUGS | LOCAL_SLUGS))
    )
    assert not (AUTHORIZED_SLUGS & LOCAL_SLUGS)


def test_authorized_tools_flagged_true():
    for slug in sorted(AUTHORIZED_SLUGS):
        plugin = get_plugin(slug)
        assert plugin is not None, slug
        assert plugin.requires_authorization is True, slug


def test_local_tools_flagged_false():
    for slug in sorted(LOCAL_SLUGS):
        plugin = get_plugin(slug)
        assert plugin is not None, slug
        assert plugin.requires_authorization is False, slug


# ---------------------------------------------------------------------------
# confirm_authorization() itself
# ---------------------------------------------------------------------------

def test_confirm_authorization_accepts_y_and_yes(monkeypatch):
    ctx, _ = _interactive_ctx(monkeypatch, ["y"])
    assert ctx.confirm_authorization("example.com") is True
    ctx, _ = _interactive_ctx(monkeypatch, ["YES"])
    assert ctx.confirm_authorization("example.com") is True


def test_confirm_authorization_rejects_n_and_empty(monkeypatch, capsys):
    ctx, _ = _interactive_ctx(monkeypatch, ["n"])
    assert ctx.confirm_authorization("example.com") is False
    ctx, _ = _interactive_ctx(monkeypatch, [""])
    assert ctx.confirm_authorization("example.com") is False


def test_confirm_authorization_shows_the_target(monkeypatch):
    ctx, prompts = _interactive_ctx(monkeypatch, ["n"])
    assert ctx.confirm_authorization("8.8.8.8") is False
    assert prompts == ["[?] Do you have authorization to test 8.8.8.8? (y/n): "]
    assert "Aborted" in ctx.console.file.getvalue()


def test_confirm_authorization_non_interactive_never_prompts(monkeypatch):
    # Direct (non-interactive) calls return True without touching input().
    monkeypatch.setattr("builtins.input", lambda prompt="": (_ for _ in ()).throw(AssertionError("must not prompt")))
    ctx = make_ctx(target="example.com")
    assert ctx.confirm_authorization("example.com") is True


# ---------------------------------------------------------------------------
# (a) Menu: answering n aborts the tool, (y runs it)
# ---------------------------------------------------------------------------

def test_menu_answer_n_aborts_authorized_tool(monkeypatch, capsys, _isolated_config, _no_update_check):
    """Pick 08 (IP Tracker), enter an IP, answer n: no lookup happens."""
    prompts = _scripted_input(monkeypatch, ["08", "8.8.8.8", "n", "", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    out = capsys.readouterr().out
    assert "[?] Do you have authorization to test 8.8.8.8? (y/n): " in prompts
    assert "Aborted" in out
    assert "Geolocation for" not in out


def test_menu_answer_y_runs_authorized_tool(monkeypatch, capsys, _isolated_config, _no_update_check):
    """Pick 08, enter an IP, answer y: the lookup runs (mocked)."""
    monkeypatch.setattr(
        "isf.plugins.osint._ip_api_lookup",
        lambda ctx, ip: {"query": ip, "country": "United States", "countryCode": "US",
                         "regionName": "California", "city": "Mountain View", "zip": "94043",
                         "timezone": "America/Los_Angeles", "isp": "Google LLC",
                         "org": "Google LLC", "as": "AS15169 Google LLC",
                         "lat": 37.42, "lon": -122.08},
    )
    prompts = _scripted_input(monkeypatch, ["08", "8.8.8.8", "y", "", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    out = capsys.readouterr().out
    assert "[?] Do you have authorization to test 8.8.8.8? (y/n): " in prompts
    assert "Mountain View" in out


# ---------------------------------------------------------------------------
# (b) CLI without --authorize refuses; (c) with it, it runs
# ---------------------------------------------------------------------------

def test_cli_authorized_tool_without_flag_refuses(capsys, _isolated_config):
    assert main(["--tool", "url-scan", "-t", "https://example.com"]) == 1
    out = capsys.readouterr().out
    assert "--authorize" in out
    assert "contacts an external target" in out


def test_cli_authorized_tool_with_flag_runs(monkeypatch, capsys, _isolated_config):
    monkeypatch.setattr(
        "isf.plugins.web.safe_fetch",
        lambda session, url, **kwargs: FakeResponse(200, {}, "OK", url=url),
    )
    assert main(["--tool", "url-scan", "-t", "https://example.com", "--authorize"]) == 0
    out = capsys.readouterr().out
    assert "example.com" in out


def test_cli_each_authorized_category_refuses_without_flag(capsys, _isolated_config):
    # One representative per authorized group: network, OSINT, web,
    # MAC lookup, VPN check, and a v7.9.0 tool.
    for argv in (
        ["--tool", "dns-lookup", "-t", "example.com"],
        ["--tool", "whois", "-t", "example.com"],
        ["--tool", "ssl-info", "-t", "example.com"],
        ["--tool", "mac-lookup", "-t", "00:1A:2B:3C:4D:5E"],
        ["--tool", "vpn-check"],
        ["--tool", "sqli-xss", "-t", "https://example.com/?q=1"],
        ["--tool", "username-osint", "-t", "octocat"],
    ):
        assert main(argv) == 1, argv


def test_cli_authorize_flag_parses():
    from isf.main import build_parser

    args = build_parser().parse_args(["--tool", "url-scan", "-t", "https://example.com"])
    assert args.authorize is False
    args = build_parser().parse_args(["--tool", "url-scan", "-t", "https://example.com", "--authorize"])
    assert args.authorize is True


# ---------------------------------------------------------------------------
# (d) Local tools need no prompt and no flag
# ---------------------------------------------------------------------------

def test_cli_local_tools_need_no_flag(_isolated_config):
    assert main(["--tool", "md5", "--text", "hello"]) == 0
    assert main(["--tool", "pass-audit", "--text", "Tr0ub4dor&3xK9!mQz"]) == 0
    assert main(["--tool", "dorking", "-t", "example.com"]) == 0
    assert main(["--tool", "sysinfo"]) == 0


def test_menu_local_tool_needs_no_prompt(monkeypatch, capsys, _isolated_config, _no_update_check):
    """Pick 25 (MD5) and answer its prompt: no authorization question
    appears, and the hash is produced. (Same flow as the existing
    test_menu_runs_a_tool_and_quits; here the point is the absence
    of the authorization prompt.)"""
    _scripted_input(monkeypatch, ["25", "hello", "n", "q"])
    cfg = {"theme": "dark", "update_check": False}
    assert interactive_menu(cfg) == 0
    out = capsys.readouterr().out
    assert "Do you have authorization" not in out
    assert "5d41402abc4b2a76b9719d911017c592" in out
