"""Batch 3 stabilization regressions.

H-4: the SQLi/XSS engine no longer auto-submits every discovered
POST form. Probing is GET / query-parameter only by default; POST
forms (and JSON inputs) need the explicit ``probe_post_forms``
opt-in (``--probe-post-forms`` / menu prompt), and even then
state-changing forms (login, password, transfer/payment,
delete/remove, logout, register, checkout) and hidden-field-heavy
forms are skipped and reported with reasons, never submitted.

M-20: XSS reflection requires the unescaped marker in an
executable script context (an escaped payload next to the page's
own <script> tag is not a finding); coverage is keyed by
endpoint + parameter, not the bare parameter name; and
KeyboardInterrupt / SystemExit propagate instead of counting as
probe failures.

All offline: mocked transports only.
"""

import io
from urllib.parse import parse_qsl, urlparse

import pytest
from rich.console import Console

from isf.core.api_mode import _ALLOWED_JOB_OPTIONS
from isf.main import build_parser, validate_plugin_cli_flags
from isf.plugins import ToolContext, get_plugin
from isf.plugins.ethical_tools import run_sqli_xss
from isf.plugins.sqli_engine import (
    XSS_PAYLOAD,
    XSS_TOKEN,
    assess_url,
    discover_forms,
    form_skip_reason,
    reflection_found,
)
from tests.conftest import FakeResponse, make_ctx

PAGE = "https://example.com/page"

FORMS_HTML = (
    "<html><body>"
    '<form action="/find" method="get"><input name="query" value="x"></form>'
    '<form action="/search" method="post">'
    '<input name="q" value="x">'
    '<input type="hidden" name="csrf" value="tok123">'
    '<input type="submit" name="go" value="Search"></form>'
    '<form action="/login" method="post">'
    '<input name="username" value="bob">'
    '<input name="password" type="password" value="secret"></form>'
    '<form action="/account/delete" method="post">'
    '<input name="item" value="7"></form>'
    '<form action="/transfer" method="post">'
    '<input name="amount" value="10"><input name="to_account" value="9"></form>'
    '<form action="/settings" method="post">'
    '<input name="display_name" value="bob"><input name="city" value="x">'
    '<input type="hidden" name="h1" value="1">'
    '<input type="hidden" name="h2" value="2">'
    '<input type="hidden" name="h3" value="3"></form>'
    "</body></html>"
)


def _page_get(html=FORMS_HTML):
    def get(session, url, timeout=None, allow_private=False):
        if url == PAGE:
            return FakeResponse(status_code=200, text=html, url=url)
        return FakeResponse(status_code=200, text="clean results page", url=url)
    return get


def _recording_post(calls):
    def post(session, url, data, json_body, timeout, allow_private):
        calls.append((url, dict(data or {}), json_body))
        values = [str(v) for v in (data or {}).values()]
        if json_body:
            values += [str(v) for v in json_body.values()]
        for value in values:
            if XSS_TOKEN in value:
                return FakeResponse(
                    status_code=200,
                    text="reflected {}".format(XSS_PAYLOAD), url=url)
            if "'" in value:
                return FakeResponse(
                    status_code=200,
                    text="You have an error in your SQL syntax", url=url)
        return FakeResponse(status_code=200, text="clean results page", url=url)
    return post


def _skipped_reason(result, name):
    for item in result["skipped_inputs"]:
        if item["name"] == name:
            return item["reason"]
    return ""


# ---------------------------------------------------------------------------
# H-4: default run submits zero POSTs
# ---------------------------------------------------------------------------

def test_default_run_sends_zero_posts_to_discovered_forms():
    posts = []
    result = assess_url(PAGE, mode="both", max_params=20,
                        get_fn=_page_get(), post_fn=_recording_post(posts))
    assert posts == []
    assert result["probe_post_forms"] is False
    # Only the GET form input was probed.
    assert result["params"] == ["query"]
    assert result["assessed_inputs"] == ["query"]
    # Every POST form input is reported skipped, with its reason.
    assert "opt-in" in _skipped_reason(result, "q")
    assert "password" in _skipped_reason(result, "username")
    assert "delete" in _skipped_reason(result, "item")
    assert "transfer" in _skipped_reason(result, "amount")
    assert "hidden-field-heavy" in _skipped_reason(result, "display_name")
    assert "hidden field" in _skipped_reason(result, "csrf")
    skipped_endpoints = {f["endpoint"] for f in result["skipped_forms"]}
    assert skipped_endpoints == {
        "https://example.com/search", "https://example.com/login",
        "https://example.com/account/delete",
        "https://example.com/transfer", "https://example.com/settings"}
    assert result["coverage"]["coverage_complete"] is False
    assert any("--probe-post-forms" in note
               for note in result["coverage_notes"])


def test_default_all_post_page_is_scan_incomplete_not_clean():
    html = ('<form action="/search" method="post">'
            '<input name="q" value="x"></form>')
    posts = []
    result = assess_url(PAGE, mode="both", get_fn=_page_get(html),
                        post_fn=_recording_post(posts))
    assert posts == []
    assert result["probes_attempted"] == 0
    assert result["findings"] == []
    assert result["verdict"] == "scan_incomplete"
    assert result["complete"] is False
    assert result["coverage"]["assessed"] == 0
    assert result["coverage"]["coverage_percent"] == 0.0


# ---------------------------------------------------------------------------
# H-4: opt-in probes the safe search form, still skips the rest
# ---------------------------------------------------------------------------

def test_opt_in_probes_search_form_but_skips_state_changing_forms():
    posts = []
    result = assess_url(PAGE, mode="both", max_params=20,
                        probe_post_forms=True,
                        get_fn=_page_get(), post_fn=_recording_post(posts))
    assert result["probe_post_forms"] is True
    # Every POST (baseline + probes) went to the search form only.
    assert posts
    assert {url for url, _data, _json in posts} == {
        "https://example.com/search"}
    # The baseline POST carried the whole form, hidden field included.
    assert posts[0][1].get("csrf") == "tok123"
    assert posts[0][1].get("q") == "x"
    # The search input was assessed and produced candidates only.
    assert "q" in result["assessed_inputs"]
    post_findings = [f for f in result["findings"]
                     if f["input_source"] == "form-post"]
    assert post_findings
    assert all(f["result"] == "POTENTIAL CANDIDATE" for f in post_findings)
    assert all(f["endpoint"] == "https://example.com/search"
               for f in post_findings)
    # Login / delete / transfer / hidden-heavy forms still skipped
    # and reported, even with the opt-in.
    assert "password" in _skipped_reason(result, "username")
    assert "delete" in _skipped_reason(result, "item")
    assert "transfer" in _skipped_reason(result, "amount")
    assert "hidden-field-heavy" in _skipped_reason(result, "display_name")
    skipped_endpoints = {f["endpoint"] for f in result["skipped_forms"]}
    assert "https://example.com/search" not in skipped_endpoints
    assert {"https://example.com/login",
            "https://example.com/account/delete",
            "https://example.com/transfer",
            "https://example.com/settings"} <= skipped_endpoints
    assert result["coverage"]["coverage_complete"] is False


def test_json_inputs_need_the_same_opt_in():
    def json_get(session, url, timeout=None, allow_private=False):
        return FakeResponse(
            status_code=200, text='{"id": "1", "name": "test"}', url=url,
            headers={"Content-Type": "application/json"})

    posts = []
    result = assess_url(PAGE, mode="sqli", get_fn=json_get,
                        post_fn=_recording_post(posts))
    assert posts == []
    assert result["verdict"] == "scan_incomplete"
    assert "opt-in" in _skipped_reason(result, "id")

    posts = []
    result = assess_url(PAGE, mode="sqli", probe_post_forms=True,
                        get_fn=json_get, post_fn=_recording_post(posts))
    assert posts
    assert any(f["input_source"] == "json" for f in result["findings"])


def test_state_changing_get_form_is_never_auto_submitted():
    html = ('<form action="/find" method="get">'
            '<input name="query" value="x"></form>'
            '<form action="/delete" method="get">'
            '<input name="id" value="7"></form>')
    gets = []

    def get(session, url, timeout=None, allow_private=False):
        gets.append(url)
        if url == PAGE:
            return FakeResponse(status_code=200, text=html, url=url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    result = assess_url(PAGE, mode="both", max_params=20, get_fn=get,
                        post_fn=_recording_post([]))
    assert not any("/delete" in url for url in gets)
    assert "delete" in _skipped_reason(result, "id")
    assert result["params"] == ["query"]


@pytest.mark.parametrize("action,fields,needle", [
    ("/login", [{"name": "u", "type": "text"}], "login"),
    ("/auth", [{"name": "pw", "type": "password"}], "password"),
    ("/transfer", [{"name": "amount", "type": "text"}], "transfer"),
    ("/pay", [{"name": "card_payment", "type": "text"}], "payment"),
    ("/item/delete", [{"name": "id", "type": "text"}], "delete"),
    ("/item/remove", [{"name": "id", "type": "text"}], "remove"),
    ("/logout", [{"name": "confirm", "type": "text"}], "logout"),
    ("/register", [{"name": "email", "type": "text"}], "register"),
    ("/checkout", [{"name": "coupon", "type": "text"}], "checkout"),
    ("/search", [{"name": "password_hint", "type": "text"}], "password"),
])
def test_form_skip_reason_state_changing(action, fields, needle):
    reason = form_skip_reason("https://example.com" + action, fields)
    assert reason is not None and needle in reason


@pytest.mark.parametrize("action,fields", [
    ("/search", [{"name": "q", "type": "text"}]),
    ("/search", [{"name": "q", "type": "text"},
                 {"name": "sort_order", "type": "text"},
                 {"name": "csrf", "type": "hidden"}]),
    ("/comment", [{"name": "comment", "type": "textarea"}]),
    ("/filter", [{"name": "category", "type": "text"}]),
])
def test_form_skip_reason_safe_forms(action, fields):
    assert form_skip_reason("https://example.com" + action, fields) is None


def test_form_skip_reason_hidden_field_heavy():
    fields = [{"name": "a", "type": "text"}] + [
        {"name": "h{}".format(i), "type": "hidden"} for i in range(3)]
    reason = form_skip_reason("https://example.com/settings", fields)
    assert reason is not None and "hidden-field-heavy" in reason
    # One CSRF-style hidden field on a search form is fine.
    fields = [{"name": "q", "type": "text"},
              {"name": "csrf", "type": "hidden"}]
    assert form_skip_reason("https://example.com/search", fields) is None


def test_hidden_fields_are_discovered_but_never_probed():
    html = ('<form action="/search" method="post">'
            '<input name="q" value="x">'
            '<input type="hidden" name="csrf" value="tok"></form>')
    inputs, skipped, _notes = discover_forms(html, PAGE)
    assert [i["name"] for i in inputs] == ["q"]
    assert any(s["name"] == "csrf" and "hidden" in s["reason"]
               for s in skipped)
    # The hidden field still rides along in the form definition.
    assert {f["name"] for f in inputs[0]["fields"]} == {"q", "csrf"}


# ---------------------------------------------------------------------------
# H-4 wiring: CLI flag, plugin declaration, menu prompt, API option
# ---------------------------------------------------------------------------

def test_cli_flag_and_plugin_declaration():
    parser = build_parser()
    args = parser.parse_args(["--tool", "sqli-xss", "--probe-post-forms"])
    assert args.probe_post_forms is True
    args = parser.parse_args(["--tool", "sqli-xss"])
    assert args.probe_post_forms is False
    plugin = get_plugin("sqli-xss")
    assert "--probe-post-forms" in plugin.cli_flags
    assert validate_plugin_cli_flags(parser) == []
    assert "probe_post_forms" in _ALLOWED_JOB_OPTIONS


def test_run_sqli_xss_option_controls_post_submission(monkeypatch):
    posts = []

    def fake_fetch(session, url, timeout=None, allow_private=False):
        if url == PAGE:
            return FakeResponse(status_code=200, text=FORMS_HTML, url=url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    def fake_post(session, url, data=None, json_body=None, timeout=None,
                  allow_private=False):
        posts.append(url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", fake_fetch)
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_post", fake_post)
    result = run_sqli_xss(make_ctx(
        target=PAGE, options={"mode": "both", "max_params": 20}))
    assert posts == []
    rows = {row["label"]: row["value"] for row in result.rows}
    assert rows["POST form probing"].startswith("Off (default)")
    assert "/login" in rows["Skipped forms"]

    result = run_sqli_xss(make_ctx(
        target=PAGE,
        options={"mode": "both", "max_params": 20,
                 "probe_post_forms": True}))
    assert posts and set(posts) == {"https://example.com/search"}
    rows = {row["label"]: row["value"] for row in result.rows}
    assert rows["POST form probing"].startswith("Enabled")


def test_menu_prompt_opts_in_to_post_forms(monkeypatch):
    posts = []

    def fake_fetch(session, url, timeout=None, allow_private=False):
        if url == PAGE:
            return FakeResponse(status_code=200, text=FORMS_HTML, url=url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    def fake_post(session, url, data=None, json_body=None, timeout=None,
                  allow_private=False):
        posts.append(url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", fake_fetch)
    monkeypatch.setattr("isf.plugins.ethical_tools.safe_post", fake_post)
    # authorization y, mode 3, POST forms y, advanced n
    answers = iter(["y", "3", "y", "n"])
    monkeypatch.setattr("builtins.input", lambda prompt="": next(answers))
    ctx = ToolContext(
        console=Console(file=io.StringIO(), force_terminal=False, width=100),
        config={"timeout": 5, "threads": 4}, interactive=True,
        target=PAGE, options={"max_params": 20})
    result = run_sqli_xss(ctx)
    assert result is not None
    assert posts and set(posts) == {"https://example.com/search"}


# ---------------------------------------------------------------------------
# M-20: XSS reflection discipline
# ---------------------------------------------------------------------------

def test_escaped_reflection_next_to_script_tag_is_not_a_finding():
    body = ("results for {}&lt;script&gt;alert(1)&lt;/script&gt;"
            '<script src="/app.js"></script>').format(XSS_TOKEN)
    assert reflection_found(body) is False

    def get(session, url, timeout=None, allow_private=False):
        if XSS_TOKEN in url:
            return FakeResponse(status_code=200, text=body, url=url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    result = assess_url("https://example.com/search?q=1", mode="xss",
                        get_fn=get)
    assert result["findings"] == []
    assert result["verdict"] == "no_candidates"


def test_genuine_unescaped_reflection_is_still_a_candidate():
    assert reflection_found("echo {}".format(XSS_PAYLOAD)) is True
    assert reflection_found(
        "echo {} <script>alert(1)</script>".format(XSS_TOKEN)) is True

    def get(session, url, timeout=None, allow_private=False):
        if XSS_TOKEN in url:
            return FakeResponse(
                status_code=200, text="echo {}".format(XSS_PAYLOAD), url=url)
        return FakeResponse(status_code=200, text="clean results", url=url)

    result = assess_url("https://example.com/search?q=1", mode="xss",
                        get_fn=get)
    assert len(result["findings"]) == 1
    finding = result["findings"][0]
    assert finding["result"] == "POTENTIAL CANDIDATE"
    assert finding["endpoint"] == "https://example.com/search"


def test_payload_already_on_baseline_is_not_attributed():
    def get(session, url, timeout=None, allow_private=False):
        return FakeResponse(
            status_code=200, text="echo {}".format(XSS_PAYLOAD), url=url)

    result = assess_url("https://example.com/search?q=1", mode="xss",
                        get_fn=get)
    assert result["findings"] == []
    assert any("already present in the baseline" in reason
               for reason in result["inconclusive_reasons"])


# ---------------------------------------------------------------------------
# M-20: coverage keyed by endpoint + parameter
# ---------------------------------------------------------------------------

def _two_endpoint_get(fail_path=None):
    html = ('<form action="/a" method="get"><input name="q" value="x"></form>'
            '<form action="/b" method="get"><input name="q" value="x"></form>')

    def get(session, url, timeout=None, allow_private=False):
        if url == PAGE:
            return FakeResponse(status_code=200, text=html, url=url)
        path = urlparse(url).path
        if fail_path and path == fail_path:
            return FakeResponse(status_code=403, text="Forbidden", url=url)
        return FakeResponse(status_code=200, text="clean results", url=url)
    return get


def test_coverage_separates_same_param_name_on_different_endpoints():
    result = assess_url(PAGE, mode="xss", max_params=20,
                        get_fn=_two_endpoint_get())
    assert result["assessed_inputs"] == ["q", "q"]
    assert result["coverage"]["assessed"] == 2
    assert result["coverage"]["verified"] == 2
    assert result["coverage"]["coverage_percent"] == 100.0
    points = {(p["endpoint"], p["parameter"]) for p in result["injection_points"]}
    assert points == {("https://example.com/a", "q"),
                      ("https://example.com/b", "q")}


def test_failure_on_one_endpoint_does_not_poison_the_other():
    result = assess_url(PAGE, mode="xss", max_params=20,
                        get_fn=_two_endpoint_get(fail_path="/b"))
    # /a q verified, /b q failed: 1 of 2, not 0 of 1.
    assert result["coverage"]["assessed"] == 2
    assert result["coverage"]["verified"] == 1
    assert result["coverage"]["coverage_percent"] == 50.0
    assert result["verdict"] == "scan_incomplete"
    assert result["failed_probes"][0]["endpoint"] == "https://example.com/b"


# ---------------------------------------------------------------------------
# M-20: KeyboardInterrupt / SystemExit propagate
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
def test_interrupt_during_probe_propagates(exc):
    def get(session, url, timeout=None, allow_private=False):
        if dict(parse_qsl(urlparse(url).query)).get("q") == "1":
            return FakeResponse(status_code=200, text="clean results", url=url)
        raise exc()

    with pytest.raises(exc):
        assess_url("https://example.com/search?q=1", mode="both", get_fn=get)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
def test_interrupt_during_post_probe_propagates(exc):
    html = ('<form action="/search" method="post">'
            '<input name="q" value="x"></form>')

    def post(session, url, data, json_body, timeout, allow_private):
        raise exc()

    with pytest.raises(exc):
        assess_url(PAGE, mode="both", probe_post_forms=True,
                   get_fn=_page_get(html), post_fn=post)
