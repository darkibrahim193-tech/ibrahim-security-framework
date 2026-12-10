"""Regression tests for the core debug fixes (tools 42-51 guard).

Covers: adv-* scope/SSRF enforcement in web_security_tools (the
pack previously ignored the active scope and ran against
127.0.0.1 without --allow-private), API jobs never inheriting the
ISF_COOKIE environment fallback or private-target access,
evidence redaction of cookie pairs / quoted JSON secrets / secret
query parameters, and history-log redaction + CR/LF stripping.
All offline: run_scan and the pack transport are faked, and
targets are IP literals so no DNS is needed.
"""

import pytest

from isf.core.api_mode import validate_job_payload
from isf.core.engine import EngineError, Scope
from isf.core.evidence import redact_text, redact_value
from isf.core.logger import log_run
from isf.core.utils import active_scope
from isf.plugins import web_security_tools as wst
from isf.web_security import VERSION
from isf.web_security.core.http_client import HttpClient, Response
from tests.conftest import make_ctx

PUBLIC = "https://93.184.216.34"
PRIVATE = "http://127.0.0.1:8765"


def _capture_run_scan(monkeypatch, findings=None):
    seen = {}

    def fake_run_scan(config):
        seen["config"] = config
        return list(findings or [])

    monkeypatch.setattr(wst, "run_scan", fake_run_scan)
    return seen


def _run_adv(target, options=None):
    plugin = [p for p in wst.PLUGINS if p.slug == "adv-misconfig"][0]
    return plugin.run(make_ctx(target=target, options=options or {}))


# ---------------------------------------------------------------------------
# 1. adv tools: SSRF / allow_private
# ---------------------------------------------------------------------------

def test_adv_private_target_blocked_without_allow_private(monkeypatch):
    seen = _capture_run_scan(monkeypatch)
    assert _run_adv(PRIVATE + "/") is None
    assert "config" not in seen  # pack never ran


def test_adv_private_target_allowed_with_allow_private(monkeypatch):
    seen = _capture_run_scan(monkeypatch)
    result = _run_adv(PRIVATE + "/", {"allow_private": True})
    assert result is not None
    assert seen["config"].target == PRIVATE + "/"


def test_adv_localhost_blocked_even_with_allow_private(monkeypatch):
    # Mirrors core safe_fetch: localhost/metadata hosts are always
    # refused; --allow-private is for private IP targets.
    seen = _capture_run_scan(monkeypatch)
    assert _run_adv("http://localhost:8765/",
                    {"allow_private": True}) is None
    assert "config" not in seen


def test_adv_from_api_never_allows_private(monkeypatch):
    seen = _capture_run_scan(monkeypatch)
    assert _run_adv(PRIVATE + "/",
                    {"allow_private": True, "from_api": True}) is None
    assert "config" not in seen


def test_adv_pack_version_matches_pack(monkeypatch):
    _capture_run_scan(monkeypatch)
    result = _run_adv(PUBLIC + "/")
    assert result is not None
    assert result.extra["pack_version"] == VERSION


# ---------------------------------------------------------------------------
# 1b. adv tools: active scope (hosts/paths/budget/rate) per request
# ---------------------------------------------------------------------------

def test_adv_out_of_scope_target_blocked(monkeypatch):
    seen = _capture_run_scan(monkeypatch)
    scope = Scope(allowed_hosts=("example.com",))
    with active_scope(scope):
        assert _run_adv(PUBLIC + "/") is None
    assert "config" not in seen
    assert scope.requests_made == 0


def test_adv_scope_rate_and_budget_reach_config(monkeypatch):
    seen = _capture_run_scan(monkeypatch)
    scope = Scope(allowed_hosts=("93.184.216.34",), max_requests=3,
                  rate_limit_per_sec=2.0)
    with active_scope(scope):
        result = _run_adv(PUBLIC + "/", {"max_pages": 20})
    assert result is not None
    assert seen["config"].delay >= 0.5       # 1 / rate
    assert seen["config"].max_pages == 3     # budget ceiling


def _fake_transport(monkeypatch, sent):
    def fake_request(client, method, url, *args, **kwargs):
        sent.append(url)
        return Response(url=url, status=200, body="ok")

    monkeypatch.setattr(HttpClient, "request", fake_request)


def test_adv_scope_enforced_per_request(monkeypatch):
    """Budget + allowed paths apply to every pack request, and a
    refused request is never sent to the transport."""
    sent = []
    _fake_transport(monkeypatch, sent)
    responses = []

    def fake_run_scan(config):
        client = HttpClient(config)
        for path in ("/app/a", "/app/b", "/admin", "/app/c",
                     "/app/d"):
            responses.append(client.get(PUBLIC + path))
        return []

    monkeypatch.setattr(wst, "run_scan", fake_run_scan)
    scope = Scope(allowed_hosts=("93.184.216.34",),
                  allowed_paths=("/app",), max_requests=3)
    with active_scope(scope):
        result = _run_adv(PUBLIC + "/app")
    assert result is not None
    # /admin refused by path, 4th in-scope request refused by budget.
    assert sent == [PUBLIC + "/app/a", PUBLIC + "/app/b",
                    PUBLIC + "/app/c"]
    assert [r.status for r in responses] == [200, 200, 0, 200, 0]
    assert "Scope blocked" in responses[2].error
    assert "budget" in responses[4].error
    assert scope.requests_made == 3


def test_adv_local_max_requests_cap_enforced(monkeypatch):
    sent = []
    _fake_transport(monkeypatch, sent)

    def fake_run_scan(config):
        client = HttpClient(config)
        for i in range(5):
            client.get("{}/p{}".format(PUBLIC, i))
        return []

    monkeypatch.setattr(wst, "run_scan", fake_run_scan)
    result = _run_adv(PUBLIC + "/", {"max_requests": 2})
    assert result is not None
    assert len(sent) == 2


def test_adv_per_request_ssrf_block(monkeypatch):
    """A pack request to a private URL is refused even when the
    starting target was public."""
    sent = []
    _fake_transport(monkeypatch, sent)
    responses = []

    def fake_run_scan(config):
        client = HttpClient(config)
        responses.append(client.get(PRIVATE + "/admin"))
        responses.append(client.get(PUBLIC + "/ok"))
        return []

    monkeypatch.setattr(wst, "run_scan", fake_run_scan)
    assert _run_adv(PUBLIC + "/") is not None
    assert sent == [PUBLIC + "/ok"]
    assert responses[0].status == 0
    assert "SSRF" in responses[0].error


# ---------------------------------------------------------------------------
# 1c. Env cookie fallback: CLI only, never API jobs
# ---------------------------------------------------------------------------

def test_env_cookie_used_on_cli_not_from_api(monkeypatch):
    monkeypatch.setenv("ISF_COOKIE", "session=envsecret")
    monkeypatch.setenv("ISF_SECOND_COOKIE", "session=envsecond")
    seen = _capture_run_scan(monkeypatch)
    assert _run_adv(PUBLIC + "/") is not None
    assert seen["config"].cookie == "session=envsecret"
    assert seen["config"].second_cookie == "session=envsecond"

    seen = _capture_run_scan(monkeypatch)
    assert _run_adv(PUBLIC + "/", {"from_api": True}) is not None
    assert seen["config"].cookie == ""
    assert seen["config"].second_cookie == ""


def test_api_validate_refuses_adv_private_target():
    for target in (PRIVATE + "/", "http://localhost:8765/",
                   "https://10.0.0.5/", "http://[::1]/"):
        with pytest.raises(EngineError):
            validate_job_payload({
                "tool": "adv-misconfig", "target": target,
                "authorize": True})
    payload = validate_job_payload({
        "tool": "adv-misconfig", "target": PUBLIC + "/",
        "authorize": True})
    assert payload["tool"] == "adv-misconfig"
    # allow_private / cookie options are not accepted over HTTP.
    for options in ({"allow_private": True}, {"cookie": "a=b"},
                    {"from_api": False}):
        with pytest.raises(EngineError):
            validate_job_payload({
                "tool": "adv-misconfig", "target": PUBLIC + "/",
                "authorize": True, "options": options})


def test_api_runner_forces_from_api_and_no_private(monkeypatch):
    from isf.core import api_mode

    captured = {}

    class FakePlugin:
        slug = "adv-misconfig"

        def run(self, ctx):
            captured["options"] = dict(ctx.options)
            return None  # runner then raises; options already seen

    monkeypatch.setattr("isf.plugins.get_plugin",
                        lambda slug: FakePlugin())
    with pytest.raises(EngineError):
        api_mode.default_job_runner({
            "tool": "adv-misconfig", "target": PUBLIC + "/",
            "options": {"allow_private": True, "from_api": False,
                        "cookie": "session=crafted"}})
    assert captured["options"]["from_api"] is True
    assert captured["options"]["allow_private"] is False
    assert "cookie" not in captured["options"]


# ---------------------------------------------------------------------------
# 2. Evidence redaction
# ---------------------------------------------------------------------------

def test_redact_all_cookie_pairs_inline():
    out = redact_text(
        "sent Cookie: session=AAA111; theme=dark; auth=BBB222 "
        "to server")
    for secret in ("AAA111", "dark", "BBB222"):
        assert secret not in out
    assert "to server" in out


def test_redact_json_and_dict_secrets():
    out = redact_text(
        '{"token": "abc123", "password": "hunter2", "user": "bob"}')
    assert "abc123" not in out and "hunter2" not in out
    assert "bob" in out
    out = redact_text("{'token': 'abc123', 'password': 'hunter2'}")
    assert "abc123" not in out and "hunter2" not in out
    out = redact_text(
        "headers {'x-api-key': 'K1', 'auth-token': 'T1', "
        "'csrf': 'C1'}")
    for secret in ("K1", "T1", "C1"):
        assert secret not in out


def test_redact_secret_query_params():
    out = redact_text(
        "https://x.test/p?auth_token=AAA&session_id=BBB"
        "&csrf_token=CCC&key=DDD&accessToken=EEE&ok=1"
        "&monkey=banana")
    for secret in ("AAA", "BBB", "CCC", "DDD", "EEE"):
        assert secret not in out
    assert "ok=1" in out
    assert "monkey=banana" in out  # 'key' must not match inside


def test_redact_value_secret_keys():
    data = redact_value({
        "x-api-key": "K", "auth-token": "T", "csrf": "C",
        "session_id": "S", "csrf_token": "CT", "auth_token": "AT",
        "accessToken": "AC", "key": "KK",
        "nested": {"x_api_key": "K2"},
        "author": "bob", "count": 3})
    for name in ("x-api-key", "auth-token", "csrf", "session_id",
                 "csrf_token", "auth_token", "accessToken", "key"):
        assert data[name] == "[REDACTED]", name
    assert data["nested"]["x_api_key"] == "[REDACTED]"
    assert data["author"] == "bob"
    assert data["count"] == 3


# ---------------------------------------------------------------------------
# 3. History log: redaction + CR/LF stripping
# ---------------------------------------------------------------------------

def test_log_run_redacts_target_and_strips_crlf(tmp_path):
    path = tmp_path / "history.log"
    log_run("adv-misconfig",
            "https://x.test/p?auth_token=AAA&ok=1\r\n"
            "2099-01-01 00:00:00 | forged | line",
            log_path=path)
    lines = path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1
    assert "AAA" not in lines[0]
    assert "ok=1" in lines[0]
    assert "forged" in lines[0]  # same line, cannot forge a new one
