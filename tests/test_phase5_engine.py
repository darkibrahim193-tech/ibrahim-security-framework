"""Phase 5 Framework Engine tests: profiles, scope, API, plugins.

All offline: DNS is mocked, the API runs on a loopback ephemeral
port with a mocked job runner, plugins are written to tmp dirs.
"""

import json
import os
import stat
import threading
import time
import urllib.error
import urllib.request

import pytest

from conftest import FakeResponse, make_ctx
from isf.core import api_mode, external_plugins as ext
from isf.core.engine import (BUILTIN_PROFILES, EngineError, Scope,
                             effective_scope, profile_from_dict,
                             resolve_profile, resolve_scope,
                             scope_from_dict)
from isf.core.report import ToolResult
from isf.core.utils import ScopeBlockedError, active_scope, safe_fetch

PUBLIC = "93.184.216.34"


class _Session:
    """Transport double: records every request, never networks."""

    def __init__(self, responses=None):
        self.calls = []
        self.responses = list(responses or [])

    def request(self, method, url, **kwargs):
        self.calls.append(url)
        if self.responses:
            return self.responses.pop(0)
        return FakeResponse(200, text="ok", url=url)

    def get(self, url, **kwargs):
        return self.request("GET", url, **kwargs)


@pytest.fixture
def consented_home(home_dir):
    """home_dir with first-run consent already accepted."""
    cfg_dir = home_dir / ".isf"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    (cfg_dir / "config.yaml").write_text("consent_accepted: true\n")
    return home_dir


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: ([PUBLIC], ""))


# ---------------------------------------------------------------------------
# Profiles
# ---------------------------------------------------------------------------

def test_builtin_profiles():
    assert set(BUILTIN_PROFILES) == {"quick", "standard", "deep"}
    assert BUILTIN_PROFILES["quick"].advanced_web is False
    assert BUILTIN_PROFILES["standard"].has("api")
    assert BUILTIN_PROFILES["standard"].has("csrf")
    assert not BUILTIN_PROFILES["standard"].has("ssti")
    assert BUILTIN_PROFILES["deep"].has("ssti")
    assert resolve_profile() is None
    assert resolve_profile("deep").name == "deep"


def test_unknown_profile_is_clean_error():
    with pytest.raises(EngineError):
        resolve_profile("turbo")


def test_custom_profile_file(tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(json.dumps({
        "name": "lab", "checks": ["headers", "csrf"],
        "max_requests": 10, "timeout": 3}))
    profile = resolve_profile(profile_file=str(path))
    assert profile.name == "lab"
    assert profile.has("csrf") and not profile.has("api")


def test_custom_profile_collection(tmp_path):
    path = tmp_path / "profiles.json"
    path.write_text(json.dumps({"profiles": {
        "a": {"checks": ["headers"]},
        "b": {"checks": ["headers", "api"]}}}))
    assert resolve_profile("b", str(path)).has("api")
    with pytest.raises(EngineError):
        resolve_profile(profile_file=str(path))
    with pytest.raises(EngineError):
        resolve_profile("zzz", str(path))


@pytest.mark.parametrize("data", [
    {"checks": ["headers"], "bogus": 1},
    {"checks": ["teleport"]},
    {"checks": []},
    {"checks": ["headers"], "max_requests": 0},
    {"checks": ["headers"], "timeout": "fast"},
    {"name": "Bad Name!", "checks": ["headers"]},
    {"checks": ["headers"], "rate_limit_per_sec": 0},
])
def test_invalid_profiles_refused(data):
    with pytest.raises(EngineError):
        profile_from_dict(data)


def test_invalid_profile_cli_no_scan(monkeypatch, consented_home):
    from isf import main as main_mod
    called = []
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.scan_vuln",
        lambda *a, **k: called.append(1))
    code = main_mod.main([
        "--tool", "vuln-scan", "-t", "https://example.com",
        "--profile", "turbo", "--authorize"])
    assert code == 2
    assert called == []


# ---------------------------------------------------------------------------
# Scope matching
# ---------------------------------------------------------------------------

def test_scope_host_exact_and_wildcard():
    scope = scope_from_dict({"allowed_hosts": ["example.com",
                                               "*.example.org"]})
    assert scope.check_url("https://example.com/x") is None
    assert scope.check_url("https://www.example.com/x") is not None
    assert scope.check_url("https://a.b.example.org/x") is None
    # Wildcard does not cover the apex.
    assert scope.check_url("https://example.org/x") is not None
    assert scope.check_url("https://evil-example.org/x") is not None


def test_scope_paths_and_exclusions():
    scope = scope_from_dict({
        "allowed_paths": ["/app"], "excluded_paths": ["/app/admin"]})
    assert scope.check_url("https://h.test/app") is None
    assert scope.check_url("https://h.test/app/page") is None
    assert scope.check_url("https://h.test/application") is not None
    assert scope.check_url("https://h.test/app/admin") is not None
    assert scope.check_url("https://h.test/other") is not None
    # Encoded traversal is judged after decoding + normalising.
    assert scope.check_url(
        "https://h.test/app/%2e%2e/admin") is not None


@pytest.mark.parametrize("data", [
    {"allowed_hosts": ["*"]},
    {"allowed_hosts": ["https://example.com"]},
    {"allowed_hosts": ["example.com:443"]},
    {"allowed_paths": ["app"]},
    {"allowed_paths": ["/app/../etc"]},
    {"max_requests": 0},
    {"bogus": []},
])
def test_invalid_scope_refused(data):
    with pytest.raises(EngineError):
        scope_from_dict(data)


def test_scope_file_and_cli_merge(tmp_path):
    path = tmp_path / "scope.json"
    path.write_text(json.dumps({"allowed_hosts": ["example.com"],
                                "max_requests": 5}))
    scope = resolve_scope(scope_file=str(path), paths=["/app"])
    assert scope.allowed_hosts == ("example.com",)
    assert scope.allowed_paths == ("/app",)
    assert scope.max_requests == 5
    assert resolve_scope() is None


def test_effective_scope_stricter_wins():
    profile = BUILTIN_PROFILES["quick"]  # cap 20, rate 2
    scope = scope_from_dict({"allowed_hosts": ["example.com"],
                             "max_requests": 3,
                             "rate_limit_per_sec": 10})
    eff = effective_scope(profile, scope)
    assert eff.max_requests == 3
    assert eff.rate_limit_per_sec == 2.0
    assert effective_scope(None, None) is None
    budget_only = effective_scope(profile, None)
    assert budget_only.max_requests == 20
    assert budget_only.allowed_hosts == ()


# ---------------------------------------------------------------------------
# Scope enforcement at the fetch layer (zero network when blocked)
# ---------------------------------------------------------------------------

def test_out_of_scope_fetch_never_touches_network(public_dns):
    session = _Session()
    scope = scope_from_dict({"allowed_hosts": ["example.com"]})
    with pytest.raises(ScopeBlockedError) as excinfo:
        safe_fetch(session, "https://other.test/", scope=scope)
    assert excinfo.value.code == "SCOPE_BLOCKED"
    assert session.calls == []


def test_in_scope_fetch_works(public_dns):
    session = _Session()
    scope = scope_from_dict({"allowed_hosts": ["example.com"]})
    response = safe_fetch(session, "https://example.com/", scope=scope)
    assert response.status_code == 200
    assert session.calls == ["https://example.com/"]
    assert scope.requests_made == 1


def test_redirect_leaving_scope_is_blocked(public_dns):
    session = _Session(responses=[FakeResponse(
        302, headers={"Location": "https://other.test/"},
        url="https://example.com/")])
    scope = scope_from_dict({"allowed_hosts": ["example.com"]})
    with pytest.raises(ScopeBlockedError):
        safe_fetch(session, "https://example.com/", scope=scope)
    # Only the first (in-scope) request was sent.
    assert session.calls == ["https://example.com/"]


def test_excluded_path_blocked_before_network(public_dns):
    session = _Session()
    scope = scope_from_dict({"excluded_paths": ["/admin"]})
    with pytest.raises(ScopeBlockedError):
        safe_fetch(session, "https://example.com/admin", scope=scope)
    assert session.calls == []


def test_scope_budget_exceeded(public_dns):
    session = _Session()
    scope = scope_from_dict({"max_requests": 1})
    safe_fetch(session, "https://example.com/", scope=scope)
    with pytest.raises(ScopeBlockedError) as excinfo:
        safe_fetch(session, "https://example.com/2", scope=scope)
    assert excinfo.value.code == "SCOPE_BUDGET_EXCEEDED"
    assert len(session.calls) == 1


def test_scope_rate_limit_spaces_requests(public_dns):
    session = _Session()
    scope = scope_from_dict({"rate_limit_per_sec": 20})
    started = time.monotonic()
    for index in range(3):
        safe_fetch(session, "https://example.com/{}".format(index),
                   scope=scope)
    assert time.monotonic() - started >= 0.09  # 2 gaps of 50ms


def test_active_scope_applies_and_restores(public_dns):
    session = _Session()
    scope = scope_from_dict({"allowed_hosts": ["example.com"]})
    with active_scope(scope):
        with pytest.raises(ScopeBlockedError):
            safe_fetch(session, "https://other.test/")
    # Restored: no scope now.
    assert safe_fetch(session, "https://other.test/").status_code == 200


def test_scope_cli_target_precheck_no_scan(monkeypatch, consented_home):
    from isf import main as main_mod
    called = []
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.scan_vuln",
        lambda *a, **k: called.append(1))
    code = main_mod.main([
        "--tool", "vuln-scan", "-t", "https://other.test",
        "--scope-host", "example.com", "--authorize"])
    assert code == 1
    assert called == []


def test_scope_never_replaces_authorization(consented_home):
    from isf import main as main_mod
    code = main_mod.main([
        "--tool", "vuln-scan", "-t", "https://example.com",
        "--scope-host", "example.com"])  # no --authorize
    assert code == 1


def test_profile_families_granular():
    from isf.plugins.ethical_tools import _profile_families
    ctx = make_ctx(options={
        "profile_checks": ["headers", "csrf"],
        "advanced_explicit": False})
    assert _profile_families(ctx, ("api", "csrf")) == {"csrf"}
    ctx2 = make_ctx(options={
        "profile_checks": ["headers", "csrf"],
        "advanced_explicit": True})
    assert _profile_families(ctx2, ("api", "csrf")) == {"api", "csrf"}
    ctx3 = make_ctx(options={})
    assert _profile_families(ctx3, ("api", "csrf")) == {"api", "csrf"}


# ---------------------------------------------------------------------------
# Plugins
# ---------------------------------------------------------------------------

def _write_plugin(root, name="demo", entry="demo:register",
                  isf_version=">=7.0,<9.0", body=None, manifest=None):
    folder = root / name
    folder.mkdir(parents=True)
    data = manifest or {
        "name": name, "version": "1.0.0", "author": "Tester",
        "description": "Demo plugin.", "entry_point": entry,
        "isf_version": isf_version, "requires_authorization": False}
    (folder / "plugin.json").write_text(json.dumps(data))
    module = entry.split(":")[0]
    (folder / (module + ".py")).write_text(body or (
        "def register():\n"
        "    return [{'slug': 'demo-tool', 'name': 'Demo',\n"
        "             'description': 'demo',\n"
        "             'run': lambda ctx: {'rows': [],"
        " 'summary': 'ok'}}]\n"))
    return folder


def test_plugin_discovery_disabled_by_default(tmp_path):
    _write_plugin(tmp_path)
    infos = ext.discover_plugins(tmp_path, tmp_path / "state.json")
    assert len(infos) == 1
    assert infos[0].enabled is False
    assert infos[0].compatible is True
    assert len(infos[0].sha256) == 64
    assert {f["path"] for f in infos[0].files} == {
        "plugin.json", "demo.py"}


def test_disabled_plugin_never_imported(tmp_path):
    marker = tmp_path / "imported.txt"
    _write_plugin(tmp_path, body=(
        "open({!r}, 'w').write('x')\n"
        "def register():\n    return []\n").format(str(marker)))
    tools, errors = ext.load_enabled_plugin_tools(
        tmp_path, tmp_path / "state.json")
    assert tools == {} and errors == []
    assert not marker.exists()


def test_enable_persists_and_loads(tmp_path):
    _write_plugin(tmp_path)
    state = tmp_path / "state.json"
    ext.set_plugin_enabled("demo", True, tmp_path, state)
    assert stat.S_IMODE(state.stat().st_mode) == 0o600
    tools, errors = ext.load_enabled_plugin_tools(tmp_path, state)
    assert errors == []
    assert tools["demo-tool"]["plugin"] == "demo"
    ext.set_plugin_enabled("demo", False, tmp_path, state)
    tools, _ = ext.load_enabled_plugin_tools(tmp_path, state)
    assert tools == {}


def test_incompatible_plugin_refused(tmp_path):
    _write_plugin(tmp_path, isf_version=">=99.0")
    infos = ext.discover_plugins(tmp_path, tmp_path / "state.json")
    assert infos[0].compatible is False
    assert "99" in infos[0].error
    with pytest.raises(EngineError):
        ext.set_plugin_enabled("demo", True, tmp_path,
                               tmp_path / "state.json")


def test_broken_plugin_isolated(tmp_path):
    _write_plugin(tmp_path, name="broken",
                  body="raise RuntimeError('boom')\n")
    _write_plugin(tmp_path, name="good")
    state = tmp_path / "state.json"
    ext.set_plugin_enabled("broken", True, tmp_path, state)
    ext.set_plugin_enabled("good", True, tmp_path, state)
    tools, errors = ext.load_enabled_plugin_tools(tmp_path, state)
    assert "demo-tool" in tools
    assert any("broken" in e for e in errors)


def test_plugin_slug_collision_refused(tmp_path):
    _write_plugin(tmp_path, body=(
        "def register():\n"
        "    return [{'slug': 'vuln-scan', 'name': 'X',"
        " 'description': '', 'run': lambda ctx: {}}]\n"))
    state = tmp_path / "state.json"
    ext.set_plugin_enabled("demo", True, tmp_path, state)
    tools, errors = ext.load_enabled_plugin_tools(
        tmp_path, state, core_slugs={"vuln-scan"})
    assert tools == {}
    assert any("collides" in e for e in errors)


def test_bad_manifest_reported_not_crashing(tmp_path):
    folder = tmp_path / "bad"
    folder.mkdir()
    (folder / "plugin.json").write_text("{not json")
    infos = ext.discover_plugins(tmp_path, tmp_path / "state.json")
    assert infos[0].error
    assert infos[0].enabled is False


def test_example_plugin_shipped_disabled(tmp_path):
    infos = ext.discover_plugins(state_path=tmp_path / "state.json")
    example = [i for i in infos if i.name == "example-text-hash"]
    assert example and example[0].enabled is False
    assert example[0].compatible is True


def test_version_compatible_specs():
    assert ext.version_compatible(">=7.0,<9.0", "7.9.0")
    assert not ext.version_compatible(">=9.0", "7.9.0")
    assert ext.version_compatible("7.9.*", "7.9.0")
    assert not ext.version_compatible("7.8.*", "7.9.0")
    assert ext.version_compatible("*", "7.9.0")


def test_plugin_cli_run_requires_enable(tmp_path, home_dir):
    from isf import main as main_mod
    _write_plugin(tmp_path)
    state = tmp_path / "state.json"
    base = ["--plugins-dir", str(tmp_path),
            "--plugin-state", str(state)]
    assert main_mod.main(base + ["--plugin-run", "demo-tool"]) == 1
    assert main_mod.main(base + ["--plugin-enable", "demo"]) == 0
    assert main_mod.main(base + ["--plugin-run", "demo-tool"]) == 0
    assert main_mod.main(base + ["--plugin-disable", "demo"]) == 0
    assert main_mod.main(base + ["--plugin-run", "demo-tool"]) == 1


# ---------------------------------------------------------------------------
# API mode
# ---------------------------------------------------------------------------

def _api_server(runner=None, token="test-token-0123456789", **kw):
    config = api_mode.ApiConfig(host="127.0.0.1", port=0,
                                token=token, **kw)
    server = api_mode.make_server(config, runner=runner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, "http://127.0.0.1:{}".format(
        server.server_address[1])


def _request(url, token=None, data=None, raw=None,
             content_type="application/json"):
    headers = {}
    if token:
        headers["Authorization"] = "Bearer " + token
    body = raw
    if data is not None:
        body = json.dumps(data).encode()
    if body is not None:
        headers["Content-Type"] = content_type
    request = urllib.request.Request(url, data=body, headers=headers,
                                     method="POST" if body else "GET")
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read())


@pytest.fixture
def api():
    def runner(payload):
        result = ToolResult(payload["tool"], "Demo",
                            payload.get("target") or "",
                            [{"label": "x", "value": "y"}], "done")
        return {"report": result.to_dict(),
                "sarif": json.loads(api_mode._render_sarif(result))}

    server, base = _api_server(runner=runner)
    yield base, "test-token-0123456789"
    server.shutdown()
    server.server_close()


def test_api_requires_token(api):
    base, token = api
    assert _request(base + "/health")[0] == 401
    assert _request(base + "/health", token="wrong-token-0123456")[0] == 401
    status, body = _request(base + "/health", token=token)
    assert status == 200 and body["version"] == "8.0.0"


def test_api_tools_and_profiles(api):
    base, token = api
    status, body = _request(base + "/tools", token=token)
    assert status == 200 and len(body["tools"]) == 60
    status, body = _request(base + "/profiles", token=token)
    assert {p["name"] for p in body["profiles"]} == {
        "quick", "standard", "deep"}


def test_api_job_lifecycle(api):
    base, token = api
    status, body = _request(base + "/jobs", token=token, data={
        "tool": "vuln-scan", "target": "https://example.com",
        "authorize": True, "profile": "quick",
        "scope": {"allowed_hosts": ["example.com"]}})
    assert status == 202
    job_id = body["id"]
    deadline = time.time() + 5
    while time.time() < deadline:
        status, job = _request(base + "/jobs/" + job_id, token=token)
        if job["status"] == "done":
            break
        time.sleep(0.05)
    assert job["status"] == "done"
    assert job["report"]["tool"] == "vuln-scan"
    status, sarif = _request(
        base + "/jobs/{}/report?format=sarif".format(job_id),
        token=token)
    assert status == 200 and sarif["version"] == "2.1.0"


def test_api_job_requires_authorization(api):
    base, token = api
    status, body = _request(base + "/jobs", token=token, data={
        "tool": "vuln-scan", "target": "https://example.com"})
    assert status == 403
    assert body["code"] == "AUTHORIZATION_REQUIRED"


def test_api_scope_blocked_job_not_queued(api):
    base, token = api
    status, body = _request(base + "/jobs", token=token, data={
        "tool": "vuln-scan", "target": "https://other.test",
        "authorize": True,
        "scope": {"allowed_hosts": ["example.com"]}})
    assert status == 403
    assert body["code"] == "SCOPE_BLOCKED"


def test_api_rejects_bad_bodies(api):
    base, token = api
    assert _request(base + "/jobs", token=token,
                    raw=b"{bad json")[0] == 400
    assert _request(base + "/jobs", token=token, data={
        "tool": "vuln-scan", "authorize": True,
        "options": {"allow_private": True}})[0] == 400
    assert _request(base + "/jobs", token=token,
                    data={"tool": "nope"})[0] == 400
    assert _request(base + "/jobs", token=token,
                    raw=b"x" * (api_mode.MAX_BODY_BYTES + 1))[0] == 413


def test_api_remote_bind_refused(monkeypatch):
    monkeypatch.delenv(api_mode.TOKEN_ENV, raising=False)
    with pytest.raises(EngineError):
        api_mode.ApiConfig(host="0.0.0.0", port=0).resolve_token()
    with pytest.raises(EngineError):
        api_mode.ApiConfig(host="0.0.0.0", port=0,
                           allow_remote=True).resolve_token()
    config = api_mode.ApiConfig(host="0.0.0.0", port=0,
                                allow_remote=True,
                                token="remote-token-0123456789")
    assert config.resolve_token() == "remote-token-0123456789"


def test_api_generated_token_loopback_only(monkeypatch):
    monkeypatch.delenv(api_mode.TOKEN_ENV, raising=False)
    config = api_mode.ApiConfig(host="127.0.0.1", port=0)
    token = config.resolve_token()
    assert len(token) >= 32 and config.generated_token is True


def test_api_rate_limit():
    server, base = _api_server(
        runner=lambda payload: {}, rate_limit_per_minute=2)
    try:
        token = "test-token-0123456789"
        assert _request(base + "/health", token=token)[0] == 200
        assert _request(base + "/health", token=token)[0] == 200
        assert _request(base + "/health", token=token)[0] == 429
    finally:
        server.shutdown()
        server.server_close()


def test_menu_and_version_unchanged():
    from isf.plugins import get_plugins
    plugins = get_plugins()
    assert len(plugins) == 60
    from isf import __version__
    assert __version__ == "8.0.0"
