"""Phase 6 Quality Assurance tests.

Audit regression tests (DNS-layer scope, XML entity refusal,
password input masking, bounded API/local-file handling), the
offline --self-check, Python-compatibility static checks, CI
workflow structure, and controlled end-to-end integration chains:
profile+scope scan -> every report format, API job -> report,
plugin enable -> run -> disable, synthetic APK -> report.

Everything is offline: DNS/transports are mocked, the API binds a
loopback ephemeral port, plugins/APKs live in tmp dirs.
"""

import ast
import json
import pathlib
import threading
import time
import urllib.error
import urllib.request
import zipfile

import pytest

from conftest import FakeResponse, make_ctx
from isf.core import api_mode, external_plugins as ext
from isf.core.engine import EngineError, Scope, resolve_profile
from isf.core.report import (ToolResult, make_finding, render_evidence,
                             render_html, render_json, render_pdf,
                             render_sarif, render_txt)
from isf.core.utils import (ScopeBlockedError, active_scope,
                            enforce_scope_host)

ROOT = pathlib.Path(__file__).resolve().parent.parent
PUBLIC = "93.184.216.34"


@pytest.fixture
def public_dns(monkeypatch):
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: ([PUBLIC], ""))


# ---------------------------------------------------------------------------
# Audit fix: DNS-layer scope enforcement
# ---------------------------------------------------------------------------

def test_enforce_scope_host_blocks_out_of_scope_name():
    scope = Scope(allowed_hosts=("example.com",))
    with active_scope(scope):
        enforce_scope_host("example.com")
        with pytest.raises(ScopeBlockedError):
            enforce_scope_host("www.example.com")
    # Wildcard scope covers subdomains, not the apex.
    scope = Scope(allowed_hosts=("*.example.com",))
    with active_scope(scope):
        enforce_scope_host("www.example.com")
        with pytest.raises(ScopeBlockedError):
            enforce_scope_host("example.com")


def test_enforce_scope_host_counts_budget():
    scope = Scope(allowed_hosts=("*.example.com",), max_requests=2)
    with active_scope(scope):
        enforce_scope_host("a.example.com")
        enforce_scope_host("b.example.com")
        with pytest.raises(ScopeBlockedError):
            enforce_scope_host("c.example.com")
    assert scope.requests_made == 2


def test_subdomain_dns_validation_scope_blocked_before_resolver(monkeypatch):
    from isf.plugins import web

    resolved = []
    monkeypatch.setattr(
        web, "_query_dns",
        lambda host, rtype, timeout=5.0: resolved.append(host))
    scope = Scope(allowed_hosts=("example.com",))
    with active_scope(scope):
        with pytest.raises(ScopeBlockedError):
            web._resolve_records("www.example.com")
        with pytest.raises(ScopeBlockedError):
            web._cname_lookup("www.example.com")
    assert resolved == []  # resolver never touched


def test_subdomain_finder_counts_scope_blocked(monkeypatch):
    from isf.plugins import web

    monkeypatch.setattr(
        web, "_query_crtsh",
        lambda session, domain, timeout, allow_private=False:
        (["www.example.com"], "ok", "1 names"))
    resolved = []
    monkeypatch.setattr(
        web, "_query_dns",
        lambda host, rtype, timeout=5.0: resolved.append(host))
    scope = Scope(allowed_hosts=("example.com",))
    with active_scope(scope):
        result = web.run_subdomain_finder(
            make_ctx(target="example.com", threads=2))
    assert result is not None
    assert result.extra["scope_blocked"] >= 1
    assert "outside the declared scope" in result.summary
    assert resolved == []
    assert result.rows == []


def test_dns_lookup_scope_blocked_before_query(monkeypatch):
    from isf.plugins import network

    queries = []

    class _Resolver:
        nameservers = ["8.8.8.8"]

        def resolve(self, domain, rtype):
            queries.append((domain, rtype))
            raise network.dns.resolver.NoAnswer()

    monkeypatch.setattr(network, "make_resolver",
                        lambda timeout=10: (_Resolver(), False))
    scope = Scope(allowed_hosts=("other.example",))
    with active_scope(scope):
        result = network.run_dns_lookup(make_ctx(target="example.com"))
    assert result is None
    assert queries == []


def test_dns_lookup_dmarc_name_needs_own_scope(monkeypatch):
    from isf.plugins import network

    queries = []

    class _Resolver:
        nameservers = ["8.8.8.8"]

        def resolve(self, domain, rtype):
            queries.append(domain)
            raise network.dns.resolver.NoAnswer()

    monkeypatch.setattr(network, "make_resolver",
                        lambda timeout=10: (_Resolver(), False))
    scope = Scope(allowed_hosts=("example.com",))
    with active_scope(scope):
        result = network.run_dns_lookup(make_ctx(target="example.com"))
    assert result is not None
    assert "_dmarc.example.com" not in queries
    dmarc_row = [r for r in result.rows if r["label"] == "DMARC"][0]
    assert "outside the declared scope" in dmarc_row["value"]


def test_ip_version_scope_blocked_before_resolver(monkeypatch):
    from isf.plugins import network

    resolved = []
    monkeypatch.setattr(
        network, "query_dns",
        lambda host, rtype, timeout=5.0: resolved.append(host))
    scope = Scope(allowed_hosts=("other.example",))
    with active_scope(scope):
        result = network.run_ip_version(make_ctx(target="example.com"))
    assert result is None
    assert resolved == []


# ---------------------------------------------------------------------------
# Audit fixes: XML entities, password masking, bounded inputs
# ---------------------------------------------------------------------------

def test_manifest_doctype_entity_refused():
    from isf.android.apk_analyze import parse_manifest_xml_text

    evil = ('<?xml version="1.0"?>\n'
            '<!DOCTYPE manifest [<!ENTITY x "boom">]>\n'
            '<manifest package="com.example">&x;</manifest>')
    with pytest.raises(ValueError):
        parse_manifest_xml_text(evil)
    good = '<manifest package="com.example"></manifest>'
    assert parse_manifest_xml_text(good)["package"] == "com.example"


def test_pass_audit_mask_shows_no_characters():
    from isf.plugins.ethical_tools import _masked, run_pass_audit

    assert _masked("Secret1!") == "********"
    result = run_pass_audit(make_ctx(options={"text": "Secret1!xY9"}))
    blob = render_json(result)
    assert "Secret1" not in blob
    assert "S" + "*" not in blob.split("Password")[1][:40]


def test_engine_json_file_size_cap(tmp_path):
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(
        {"name": "lab", "checks": ["headers"],
         "description": "x" * (2 * 1024 * 1024)}))
    with pytest.raises(EngineError):
        resolve_profile(profile_file=str(path))


def test_plugin_manifest_size_cap(tmp_path):
    folder = tmp_path / "big"
    folder.mkdir()
    (folder / "plugin.json").write_text(json.dumps(
        {"name": "big", "description": "x" * (128 * 1024)}))
    infos = ext.discover_plugins(tmp_path, tmp_path / "state.json")
    assert infos and "64 KB" in infos[0].error
    assert infos[0].enabled is False


def test_plugin_hash_skips_symlinks(tmp_path):
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / "plugin.json").write_text(json.dumps({
        "name": "demo", "version": "1.0.0", "author": "T",
        "description": "d", "entry_point": "demo:register",
        "isf_version": ">=7.0,<9.0", "requires_authorization": False}))
    (folder / "demo.py").write_text("def register():\n    return []\n")
    secret = tmp_path / "secret.txt"
    secret.write_text("not plugin content")
    try:
        (folder / "link.txt").symlink_to(secret)
    except OSError:
        pytest.skip("symlinks unavailable")
    infos = ext.discover_plugins(tmp_path, tmp_path / "state.json")
    entries = {entry["path"]: entry for entry in infos[0].files}
    # The symlink target content is never read or hashed; the
    # link itself is recorded by target text so adding or
    # retargeting it changes the approved hash (Batch 6).
    assert entries["link.txt"]["size"] == 0
    assert entries["link.txt"]["symlink"] == str(secret)
    assert set(entries) == {"plugin.json", "demo.py", "link.txt"}


def test_api_job_store_bounded():
    # Deterministic: the runner blocks, so the first job stays
    # "running" and the queue can be filled exactly to its bound
    # without racing the worker thread.
    started = threading.Event()
    release = threading.Event()

    def blocking_runner(payload):
        started.set()
        release.wait(timeout=10)
        return {"ok": True}

    store = api_mode.JobStore(blocking_runner)
    try:
        store.submit({"tool": "hash-id"})  # picked up by the worker
        assert started.wait(timeout=10)
        for _ in range(api_mode.MAX_QUEUED_JOBS):
            store.submit({"tool": "hash-id"})
        with pytest.raises(EngineError):
            store.submit({"tool": "hash-id"})
    finally:
        release.set()


def test_api_handler_timeout_and_close():
    config = api_mode.ApiConfig(host="127.0.0.1", port=0,
                                token="test-token-0123456789")
    server = api_mode.make_server(config, runner=lambda payload: {})
    try:
        handler = server.RequestHandlerClass
        assert handler.timeout == 30
    finally:
        server.server_close()


def test_apk_signature_size_cap(tmp_path, monkeypatch):
    from isf.android import apk_signature

    path = tmp_path / "big.apk"
    with open(path, "wb") as handle:
        handle.truncate(500 * 1024 * 1024 + 1)  # sparse, instant
    with pytest.raises(ValueError):
        apk_signature.verify_apk_signature(path)


# ---------------------------------------------------------------------------
# Self-check
# ---------------------------------------------------------------------------

def test_self_check_offline(home_dir):
    from isf.core.selfcheck import run_self_check

    outcome = run_self_check()
    assert outcome["failed"] == 0
    names = {row["name"] for row in outcome["checks"]}
    assert {"Python", "Platform", "Tool registry",
            "Report rendering", "SSRF + scope guards"} <= names


def test_self_check_cli(home_dir, capsys):
    from isf.main import main

    assert main(["--self-check"]) == 0
    out = capsys.readouterr().out
    assert "SELF-CHECK" in out and "[FAIL]" not in out


# ---------------------------------------------------------------------------
# Python compatibility (static) + claims consistency
# ---------------------------------------------------------------------------

def test_all_sources_parse_as_python39():
    bad = []
    for path in list(ROOT.rglob("*.py")):
        if "__pycache__" in path.parts or ".git" in path.parts:
            continue
        try:
            ast.parse(path.read_text(encoding="utf-8"),
                      feature_version=(3, 9))
        except SyntaxError as exc:
            bad.append("{}:{} {}".format(path.name, exc.lineno, exc.msg))
    assert bad == []


def test_declared_python_range_consistent():
    pyproject = (ROOT / "pyproject.toml").read_text()
    readme = (ROOT / "README.md").read_text()
    assert 'requires-python = ">=3.9"' in pyproject
    assert "python-3.9%2B" in readme
    assert "Python 3.9 or newer is required" in readme
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    # The v8.0.0 workflow adds the 3.13 job; it reaches the repo via
    # a browser upload (the GitHub App cannot write workflow files),
    # so until it lands the live workflow covers 3.9-3.12. Either
    # way every declared version present must be quoted in the
    # matrix, and the new workflow must cover the full range.
    versions = ("3.9", "3.10", "3.11", "3.12")
    if "lint:" in ci:
        versions = versions + ("3.13",)
    for version in versions:
        assert '"{}"'.format(version) in ci


def test_ci_workflow_structure():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text()
    # Safety invariants hold for every workflow version: CI never
    # publishes a release, never writes contents, never reads
    # secrets, and the coverage floor stays enforced.
    assert "action-gh-release" not in ci
    assert "contents: write" not in ci
    assert "secrets." not in ci
    assert "--fail-under=70" in ci
    if "lint:" in ci:
        # v8.0.0 workflow (browser-uploaded; see note above): least
        # privilege, lint, offline self-check, tag ZIP artifact.
        assert "permissions:\n  contents: read" in ci
        assert "ruff check" in ci
        assert "--self-check" in ci
        assert "upload-artifact" in ci


def test_no_shell_true_or_unsafe_deserialization():
    import re

    pattern = re.compile(
        r"shell\s*=\s*True|os\.system|pickle\.load|yaml\.load\(|"
        r"marshal\.load")
    offenders = []
    for path in (ROOT / "isf").rglob("*.py"):
        for number, line in enumerate(
                path.read_text(encoding="utf-8").splitlines(), 1):
            if pattern.search(line) and "never" not in line:
                offenders.append("{}:{}".format(path.name, number))
    assert offenders == []


# ---------------------------------------------------------------------------
# Integration: profile + scope scan -> all report formats
# ---------------------------------------------------------------------------

def _lab_fetch(session, url, timeout=None, allow_private=False,
               headers=None, **kwargs):
    from urllib.parse import urlparse

    path = urlparse(url).path or "/"
    if path == "/":
        return FakeResponse(200, {
            "Content-Type": "text/html",
            "Set-Cookie": "sessionid=abc; HttpOnly",
        }, '<form method="POST" action="/login">'
           '<input name="user"></form>', url=url)
    return FakeResponse(404, {}, "not found", url=url)


def test_integration_profile_scope_scan_all_formats(monkeypatch, public_dns):
    from isf.core.engine import effective_scope, resolve_scope
    from isf.plugins.ethical_tools import run_vuln_scan

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", _lab_fetch)
    profile = resolve_profile("standard")
    scope = resolve_scope(hosts=["example.com"])
    ctx = make_ctx(target="https://example.com", options={
        "profile": profile.to_dict(),
        "profile_checks": list(profile.checks),
        "advanced_web": profile.advanced_web,
        "advanced_explicit": False,
        "max_requests": profile.max_requests,
        "min_delay": 0,
    })
    with active_scope(effective_scope(profile, scope)):
        result = run_vuln_scan(ctx)
    assert result is not None and result.findings

    prepared = result.prepared_findings()
    count = len(prepared)
    severities = sorted(f["severity"] for f in prepared)

    payload = json.loads(render_json(result))
    json_findings = payload.get("findings") or []
    assert len(json_findings) == count
    assert sorted(f["severity"] for f in json_findings) == severities

    sarif = json.loads(render_sarif(result))
    results = sarif["runs"][0]["results"]
    assert len(results) == count

    evidence = json.loads(render_evidence(result))
    assert evidence["finding_count"] == count

    assert render_pdf(result).startswith(b"%PDF")
    assert "example.com" in render_html(result)
    assert "example.com" in render_txt(result)


def test_integration_scope_blocks_scan_target(monkeypatch, public_dns):
    from isf.plugins.ethical_tools import run_vuln_scan

    # Real safe_fetch, recording transport: the scope refusal must
    # happen before the transport is ever touched.
    calls = []

    class _Session:
        def request(self, method, url, **kwargs):
            calls.append(url)
            return FakeResponse(200, {}, "ok", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.get_session",
                        lambda **kwargs: _Session())
    scope = Scope(allowed_hosts=("other.example",))
    with active_scope(scope):
        result = run_vuln_scan(make_ctx(target="https://example.com"))
    assert calls == []
    assert result is not None
    assert "Scan failed" in result.summary
    assert "scope" in result.summary.lower()


# ---------------------------------------------------------------------------
# Integration: API job -> report; plugin lifecycle; APK -> report
# ---------------------------------------------------------------------------

def test_integration_api_job_to_report():
    def runner(payload):
        result = ToolResult(
            payload["tool"], "Demo", payload.get("target") or "",
            [{"label": "x", "value": "y"}], "done",
            findings=[make_finding(
                "Missing header", severity="low",
                evidence="lab", remediation="add it",
                type="missing-header", status="configuration")])
        return {"report": result.to_dict(),
                "sarif": json.loads(api_mode._render_sarif(result))}

    config = api_mode.ApiConfig(host="127.0.0.1", port=0,
                                token="test-token-0123456789")
    server = api_mode.make_server(config, runner=runner)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    base = "http://127.0.0.1:{}".format(server.server_address[1])
    headers = {"Authorization": "Bearer test-token-0123456789",
               "Content-Type": "application/json"}
    try:
        body = json.dumps({
            "tool": "vuln-scan", "target": "https://example.com",
            "authorize": True, "profile": "quick",
            "scope": {"allowed_hosts": ["example.com"]}}).encode()
        request = urllib.request.Request(
            base + "/jobs", data=body, headers=headers, method="POST")
        with urllib.request.urlopen(request, timeout=5) as response:
            assert response.status == 202
            job_id = json.loads(response.read())["id"]
        deadline = time.time() + 5
        job = {}
        while time.time() < deadline:
            request = urllib.request.Request(
                base + "/jobs/" + job_id, headers=headers)
            with urllib.request.urlopen(request, timeout=5) as response:
                job = json.loads(response.read())
            if job["status"] == "done":
                break
            time.sleep(0.05)
        assert job["status"] == "done"
        assert job["report"]["tool"] == "vuln-scan"
        assert len(job["report"]["findings"]) == 1
        request = urllib.request.Request(
            base + "/jobs/{}/report?format=sarif".format(job_id),
            headers=headers)
        with urllib.request.urlopen(request, timeout=5) as response:
            sarif = json.loads(response.read())
        assert sarif["version"] == "2.1.0"
        assert len(sarif["runs"][0]["results"]) == 1
    finally:
        server.shutdown()
        server.server_close()


def test_integration_plugin_enable_run_disable(tmp_path):
    folder = tmp_path / "demo"
    folder.mkdir()
    (folder / "plugin.json").write_text(json.dumps({
        "name": "demo", "version": "1.0.0", "author": "Tester",
        "description": "Demo.", "entry_point": "demo:register",
        "isf_version": ">=7.0,<9.0", "requires_authorization": False}))
    (folder / "demo.py").write_text(
        "def register():\n"
        "    return [{'slug': 'demo-tool', 'name': 'Demo',\n"
        "             'description': 'demo',\n"
        "             'run': lambda ctx: {'rows': [],"
        " 'summary': 'ran'}}]\n")
    state = tmp_path / "state.json"

    tools, errors = ext.load_enabled_plugin_tools(tmp_path, state)
    assert tools == {} and errors == []

    ext.set_plugin_enabled("demo", True, tmp_path, state)
    tools, errors = ext.load_enabled_plugin_tools(tmp_path, state)
    assert errors == [] and "demo-tool" in tools
    outcome = tools["demo-tool"]["run"](make_ctx())
    assert outcome["summary"] == "ran"

    ext.set_plugin_enabled("demo", False, tmp_path, state)
    tools, _ = ext.load_enabled_plugin_tools(tmp_path, state)
    assert tools == {}


def test_integration_synthetic_apk_to_report(tmp_path):
    from isf.android.apk_analyze import analyze_apk

    manifest = (
        '<manifest xmlns:android="http://schemas.android.com/apk/res/android"'
        ' package="com.example.lab" android:versionCode="1"'
        ' android:versionName="1.0">'
        '<uses-permission android:name="android.permission.INTERNET"/>'
        '<uses-permission android:name="android.permission.SEND_SMS"/>'
        '<application android:debuggable="true"'
        ' android:allowBackup="true"'
        ' android:usesCleartextTraffic="true">'
        '<activity android:name=".Main" android:exported="true">'
        '<intent-filter><action android:name="android.intent.action.VIEW"/>'
        '<category android:name="android.intent.category.BROWSABLE"/>'
        '<data android:scheme="http" android:host="example.com"/>'
        '</intent-filter></activity>'
        '</application></manifest>')
    apk = tmp_path / "lab.apk"
    with zipfile.ZipFile(apk, "w") as archive:
        archive.writestr("AndroidManifest.xml", manifest)
        archive.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 64)

    analysis = analyze_apk(apk)
    assert analysis["manifest"]["package"] == "com.example.lab"
    assert analysis["manifest_deep"]["exported_count"] >= 1

    findings = analysis.get("findings_unified") or []
    result = ToolResult(
        "apk-analyze", "APK Analyzer", str(apk),
        [{"label": "Package", "value": "com.example.lab"}],
        "Synthetic lab APK analysed.", findings=findings)
    payload = json.loads(render_json(result))
    assert payload["tool"] == "apk-analyze"
    assert render_pdf(result).startswith(b"%PDF")
    sarif = json.loads(render_sarif(result))
    assert len(sarif["runs"][0]["results"]) == len(
        result.prepared_findings())
