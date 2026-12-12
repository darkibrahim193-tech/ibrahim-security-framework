"""Batch 6 stabilization regressions (remaining Medium/Low + MD spec).

Findings accuracy (M-5..M-11), safety/robustness (M-12..M-17),
tool 58 cert-vs-protocol, tool 13 dorking evidence, and the Low
list. All offline: mocked transports and crafted fixtures only.
"""

import json
import math
import os
import stat
import struct

import pytest
import requests

from isf.core import external_plugins as ext
from isf.core.api_mode import ApiConfig, make_server
from isf.core.cvss import severity_band
from isf.core.dns_engine import normalize_status, overall_status
from isf.core.engine import EngineError, Scope, profile_from_dict, scope_from_dict
from isf.core.report import ToolResult, render_json, render_sarif, save_report
from isf.core.utils import (
    _clone_session_for_pinned,
    _read_capped,
    get_public_ip,
    get_session,
)
from isf.plugins import ToolContext
from isf.plugins import info_gathering as ig
from isf.plugins import network as net
from isf.plugins import new_tools as nt
from isf.plugins import web
from isf.plugins.ethical_tools import (
    build_dorks,
    parse_exif_bytes,
    parse_nvd,
    run_dorking,
    run_vuln_scan,
    scan_vuln,
)
from isf.plugins.network import (
    grade_headers,
    parse_dmarc_record,
    parse_spf_record,
    run_ip_ping,
)
from isf.plugins.new_tools import is_external_redirect, run_open_redirect
from isf.plugins.security import run_password_gen
from tests.conftest import FakeResponse, make_ctx

ALL_GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


# --- M-5 header grading ---------------------------------------------------

def test_csp_nonce_policy_is_not_weak():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'nonce-abc123' "
        "'unsafe-inline' 'strict-dynamic'")
    score, _grade, findings = grade_headers(headers)
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "good"
    assert score == 100


def test_csp_hash_policy_is_not_weak():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = (
        "script-src 'sha256-abc123=' 'unsafe-inline'")
    _score, _grade, findings = grade_headers(headers)
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "good"


def test_na_headers_scaled_perfect_site_scores_100():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; frame-ancestors 'self'")
    del headers["X-Frame-Options"]
    assert grade_headers(headers)[0] == 100
    # Partial credit still scales: missing CSP on plain HTTP.
    partial = dict(ALL_GOOD)
    del partial["Content-Security-Policy"]
    score, _g, _f = grade_headers(partial, is_https=False)
    assert score == round((75 - 30) * 100 / 75)


def test_hsts_preload_missing_is_not_a_finding():
    _s, _g, findings = grade_headers(ALL_GOOD)
    preload = next(f for f in findings if f["header"] == "HSTS Preload")
    assert preload["status"] == "optional"
    assert preload["severity"] == "info"
    assert preload["finding_status"] == "informational"


# --- M-6 admin finder all-403 WAF ------------------------------------------

def test_admin_finder_all_403_waf_is_inconclusive(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        return FakeResponse(403, {}, "Forbidden", url=url)

    monkeypatch.setattr(web, "safe_fetch", fake_fetch)
    result = web.run_admin_finder(make_ctx(target="https://example.com"))
    assert result is not None
    assert result.extra["waf_blocked"] is True
    assert result.extra["restricted"] == 0
    assert result.extra["found"] == 0
    assert result.findings == []
    assert "inconclusive" in result.summary.lower()


def test_admin_finder_single_403_still_restricted(monkeypatch):
    def fake_fetch(session, url, **kwargs):
        if url.endswith("/admin"):
            return FakeResponse(403, {}, "Forbidden", url=url)
        return FakeResponse(404, {}, "Not found", url=url)

    monkeypatch.setattr(web, "safe_fetch", fake_fetch)
    result = web.run_admin_finder(make_ctx(target="https://example.com"))
    assert result.extra["waf_blocked"] is False
    assert result.extra["restricted"] == 1


# --- M-7 open redirect ------------------------------------------------------

@pytest.mark.parametrize("location", [
    "\\\\evil.com/x", "///evil.com/x", "/\\evil.com/x",
])
def test_open_redirect_backslash_and_triple_slash_external(location):
    assert is_external_redirect(location, "example.com") is True


def test_open_redirect_all_payloads_fail_is_inconclusive(monkeypatch):
    calls = {"n": 0}

    def fake_fetch(session, url, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            return FakeResponse(200, {}, "ok", url=url)
        raise requests.exceptions.ConnectionError("down")

    monkeypatch.setattr(nt, "safe_fetch", fake_fetch)
    result = run_open_redirect(make_ctx(target="https://example.com/"))
    assert result.extra["inconclusive"] is True
    assert result.extra["completed"] == 0
    assert "inconclusive" in result.summary.lower()
    assert "No open redirect found" not in result.summary


# --- M-8 AXFR / DKIM / takeover ---------------------------------------------

def test_takeover_substring_does_not_match():
    assert ig.takeover_signal("notgithub.io") == ""
    assert ig.takeover_signal("github.io.evil.example") == ""
    assert ig.takeover_signal("user.github.io") == "GitHub Pages"
    assert ig.takeover_signal(
        "bucket.s3-website-us-east-1.amazonaws.com") != ""


def test_dkim_missing_p_is_not_revoked():
    parsed = ig.parse_dkim_record(["v=DKIM1; k=rsa"])
    assert parsed["key_present"] is False
    assert parsed["revoked"] is False
    revoked = ig.parse_dkim_record(["v=DKIM1; k=rsa; p="])
    assert revoked["revoked"] is True


def test_axfr_zero_records_is_inconclusive(monkeypatch):
    monkeypatch.setattr(
        ig, "resolve_and_validate_host",
        lambda host, timeout=5.0: (host, ["93.184.216.34"]))

    class _Msg:
        answer = []

    monkeypatch.setattr(
        ig.dns.query, "xfr", lambda *a, **k: iter([_Msg()]))
    results = ig._axfr_check("example.com", ["ns1.example.com"])
    assert results[0]["status"].startswith("inconclusive")
    assert results[0]["records"] == 0


# --- M-9 / tool 58 legacy TLS -----------------------------------------------

def test_legacy_tls_network_error_is_inconclusive(monkeypatch):
    def boom(*a, **k):
        raise OSError("connection reset")

    monkeypatch.setattr(ig, "_pinned_tls_connect", boom)
    probe = ig._legacy_tls_accepted("example.com", 443, 5.0)
    assert probe["accepted"] is None
    assert "inconclusive" in probe["detail"]


def test_legacy_tls_protocol_rejection_is_not_accepted(monkeypatch):
    import ssl as ssl_mod

    def reject(*a, **k):
        raise ssl_mod.SSLError("tlsv1 alert protocol version")

    monkeypatch.setattr(ig, "_pinned_tls_connect", reject)
    probe = ig._legacy_tls_accepted("example.com", 443, 5.0)
    assert probe["accepted"] is False


def test_ssl_discovery_cert_vs_protocol_rows(monkeypatch):
    from datetime import datetime, timedelta, timezone

    now = datetime.now(timezone.utc)
    fmt = "%b %d %H:%M:%S %Y GMT"
    cert = {
        "subject": ((("commonName", "example.com"),),),
        "issuer": ((("organizationName", "Example CA"),),),
        "serialNumber": "0A1B",
        "notBefore": (now - timedelta(days=10)).strftime(fmt),
        "notAfter": (now + timedelta(days=90)).strftime(fmt),
        "subjectAltName": (("DNS", "example.com"),),
    }
    monkeypatch.setattr(ig, "_fetch_tls", lambda *a, **k: {
        "cert": cert, "tls_version": "TLSv1.3",
        "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
        "chain_ok": True, "chain_error": "", "chain": []})
    monkeypatch.setattr(ig, "_legacy_tls_accepted", lambda *a, **k: {
        "accepted": None, "negotiated_version": "",
        "detail": "legacy probe inconclusive (timeout)"})
    monkeypatch.setattr(ig, "_crtsh_names",
                        lambda ctx, domain: ([], "empty", "none"))
    result = ig.run_ssl_discovery(make_ctx(target="example.com"))
    labels = {r["label"]: r["value"] for r in result.rows}
    assert labels["Certificate check"].startswith("PASS")
    assert "TLSv1.3" in labels["Protocol negotiation"]
    assert labels["Legacy TLS probe"].startswith("inconclusive")
    assert labels["Legacy TLS (<=1.1)"].startswith("inconclusive")
    assert result.extra["legacy_tls"] is None
    assert result.extra["certificate_ok"] is True
    assert not any("Legacy TLS accepted" in f["title"]
                   for f in result.findings)


# --- M-10 vuln scanner unverified -------------------------------------------

def _mock_scan(monkeypatch, html, headers, nvd):
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.safe_fetch",
        lambda *a, **k: FakeResponse(200, headers, html,
                                     url="https://example.com/"))
    monkeypatch.setattr("isf.plugins.ethical_tools.query_nvd", nvd)


def test_vuln_scan_nvd_down_never_safe(monkeypatch):
    _mock_scan(monkeypatch, '<script src="/jquery-3.7.1.min.js"></script>',
               {"Server": "nginx/1.25.0"},
               lambda s, n, v: ([], "unavailable"))
    result = scan_vuln("https://example.com", nvd_delay=0)
    assert result["verification"] == "incomplete"
    assert result["score"] <= 89
    assert result["verdict"] != "SAFE"
    assert result["unverified"]


def test_vuln_scan_unknown_version_not_current(monkeypatch):
    _mock_scan(monkeypatch, "<p>wp-content</p>", {},
               lambda s, n, v: ([], "no-results"))
    result = scan_vuln("https://example.com", nvd_delay=0)
    assert result["verification"] == "incomplete"
    assert any("WordPress" in item for item in result["unverified"])
    # And through the tool rows: never labelled "current".
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.scan_vuln",
        lambda url, **kw: dict(result, status="ok", error="",
                               http_status=200,
                               final_url="https://example.com/"))
    tool_result = run_vuln_scan(make_ctx(target="https://example.com"))
    tech_rows = [r["value"] for r in tool_result.rows
                 if r["label"] == "Technology"]
    assert tech_rows and all("current)" not in v or "not checked" in v
                             for v in tech_rows)
    assert "incomplete" in tool_result.summary.lower()


def test_parse_nvd_nan_score_not_critical():
    data = {"vulnerabilities": [{"cve": {
        "id": "CVE-0000-1", "descriptions": [],
        "metrics": {"cvssMetricV31": [{"cvssData": {
            "baseScore": float("nan"),
            "baseSeverity": "CRITICAL"}}]}}}]}
    cves = parse_nvd(data)
    assert cves[0]["score"] is None
    assert cves[0]["severity"] == "UNKNOWN"
    json.dumps(cves, allow_nan=False)


# --- M-11 EXIF ---------------------------------------------------------------

def _tiff(entries, extra=b""):
    """Little-endian TIFF with IFD0 at offset 8."""
    body = struct.pack("<H", len(entries))
    for tag, fmt, count, value in entries:
        body += struct.pack("<HHI", tag, fmt, count) + value
    body += struct.pack("<I", 0)
    return b"II*\x00" + struct.pack("<I", 8) + body + extra


def _jpeg(tiff):
    segment = b"Exif\x00\x00" + tiff
    return (b"\xff\xd8\xff\xe1" + struct.pack(">H", len(segment) + 2)
            + segment + b"\xff\xd9")


def test_exif_crafted_gps_self_reference_no_recursion():
    # GPS pointer (0x8825) points back at IFD0 itself (offset 8).
    tiff = _tiff([(0x8825, 4, 1, struct.pack("<I", 8))])
    result = parse_exif_bytes(_jpeg(tiff))
    assert result["format"] == "JPEG"


def test_exif_sub_ifd_is_read():
    # IFD0: Exif pointer -> sub-IFD right after IFD0.
    sub_offset = 8 + 2 + 12 + 4
    sub = struct.pack("<H", 1)
    sub += struct.pack("<HHI", 0x9003, 2, 20) + struct.pack(
        "<I", sub_offset + 2 + 12 + 4)
    sub += struct.pack("<I", 0)
    tiff = _tiff(
        [(0x8769, 4, 1, struct.pack("<I", sub_offset))],
        extra=sub + b"2026:01:02 03:04:05\x00")
    result = parse_exif_bytes(_jpeg(tiff))
    assert result["exif"]["Date & Time Original"] == "2026:01:02 03:04:05"


# --- M-12 IP pinger scope -----------------------------------------------------

def test_ip_ping_scope_blocked_before_ping(monkeypatch):
    from isf.core.utils import ScopeBlockedError

    def blocked(host, scope=None, count=True):
        raise ScopeBlockedError("Scope blocked: outside scope")

    monkeypatch.setattr(net, "enforce_scope_host", blocked)
    called = []
    monkeypatch.setattr(net.subprocess, "run",
                        lambda *a, **k: called.append(a))
    result = run_ip_ping(make_ctx(target="example.com"))
    assert result is None
    assert called == []


# --- M-13 external plugins ----------------------------------------------------

def _make_plugin(tmp_path, name="demo", code="def register():\n    return []\n",
                 manifest_extra=None):
    folder = tmp_path / name
    folder.mkdir(parents=True, exist_ok=True)
    manifest = {
        "name": name, "version": "1.0.0", "author": "test",
        "description": "demo", "entry_point": "plug:register",
        "isf_version": "*", "requires_authorization": False,
    }
    if manifest_extra:
        manifest.update(manifest_extra)
    (folder / "plugin.json").write_text(json.dumps(manifest))
    (folder / "plug.py").write_text(code)
    return folder


def test_plugin_enablement_bound_to_hash(tmp_path):
    folder = _make_plugin(tmp_path)
    state = tmp_path / "state.json"
    ext.set_plugin_enabled("demo", True, tmp_path, state)
    infos = ext.discover_plugins(tmp_path, state)
    assert infos[0].enabled is True
    # Change the code after approval: disabled until re-approved.
    (folder / "plug.py").write_text("def register():\n    return [1]\n")
    infos = ext.discover_plugins(tmp_path, state)
    assert infos[0].enabled is False
    assert infos[0].approval_required is True
    ext.set_plugin_enabled("demo", True, tmp_path, state)
    assert ext.discover_plugins(tmp_path, state)[0].enabled is True


def test_plugin_state_false_string_never_enables(tmp_path):
    _make_plugin(tmp_path)
    state = tmp_path / "state.json"
    state.write_text(json.dumps({"enabled": {"demo": "false"}}))
    assert ext.load_state(state) == {"demo": False}
    assert ext.discover_plugins(tmp_path, state)[0].enabled is False
    # Legacy bare true has no approved hash: re-approval required.
    state.write_text(json.dumps({"enabled": {"demo": True}}))
    info = ext.discover_plugins(tmp_path, state)[0]
    assert info.enabled is False
    assert info.approval_required is True


def test_plugin_manifest_false_string_parsing(tmp_path):
    _make_plugin(tmp_path, manifest_extra={
        "requires_authorization": "false"})
    info = ext.discover_plugins(tmp_path, tmp_path / "s.json")[0]
    assert info.requires_authorization is False


# --- M-14 safe_fetch deadline / POST retry -----------------------------------

def test_get_session_never_retries_post():
    session = get_session(retries=3)
    try:
        adapter = session.get_adapter("https://")
        assert "POST" not in adapter.max_retries.allowed_methods
    finally:
        session.close()


def test_pinned_clone_post_has_no_retries():
    session = get_session(retries=3)
    try:
        clone = _clone_session_for_pinned(
            session, "https", "93.184.216.34", "example.com",
            method="POST")
        try:
            adapter = clone.get_adapter("https://")
            assert adapter.max_retries.total == 0
        finally:
            clone.close()
    finally:
        session.close()


def test_read_capped_slow_drip_hits_deadline():
    import time as time_mod

    class _DripRaw:
        def read(self, amt=None, decode_content=True):
            time_mod.sleep(0.05)
            return b"x"

    response = FakeResponse(200, {}, "")
    response.raw = _DripRaw()
    deadline = time_mod.monotonic() + 0.12
    with pytest.raises(requests.exceptions.Timeout):
        _read_capped(response, 100000, deadline=deadline)


# --- M-15 API mode --------------------------------------------------------------

def test_api_non_ascii_token_is_401_not_crash():
    import http.client
    import threading

    server = make_server(
        ApiConfig(host="127.0.0.1", port=0,
                  token="test-token-1234567890"),
        runner=lambda payload: {})
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        port = server.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        # Raw non-ASCII bytes in the Authorization header.
        conn.putrequest("GET", "/health")
        conn.putheader("Authorization", b"Bearer \xff\xfe-token")
        conn.endheaders()
        response = conn.getresponse()
        response.read()
        assert response.status == 401
        conn.close()
    finally:
        server.shutdown()
        server.server_close()


def test_api_handler_thread_cap():
    from isf.core.api_mode import MAX_HANDLER_THREADS, _BoundedThreadingHTTPServer

    assert MAX_HANDLER_THREADS <= 64
    server = make_server(
        ApiConfig(host="127.0.0.1", port=0,
                  token="test-token-1234567890"),
        runner=lambda payload: {})
    try:
        assert isinstance(server, _BoundedThreadingHTTPServer)
    finally:
        server.server_close()


# --- M-16 engine config ---------------------------------------------------------

def test_engine_nan_inf_rejected_rate_clamped():
    with pytest.raises(EngineError):
        profile_from_dict({"rate_limit_per_sec": float("nan")})
    with pytest.raises(EngineError):
        profile_from_dict({"max_requests": float("inf")})
    with pytest.raises(EngineError):
        scope_from_dict({"rate_limit_per_sec": float("inf")})
    assert profile_from_dict(
        {"rate_limit_per_sec": 100000}).rate_limit_per_sec == 100
    assert scope_from_dict(
        {"rate_limit_per_sec": 9999}).rate_limit_per_sec == 100.0
    assert Scope(rate_limit_per_sec=500).rate_limit_per_sec == 100.0
    with pytest.raises(EngineError):
        Scope(rate_limit_per_sec=float("nan"))


# --- M-17 file permissions -------------------------------------------------------

@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_report_file_0600_and_symlink_refused(tmp_path):
    result = ToolResult("demo", "Demo", "example.com",
                        [{"label": "a", "value": "b"}], "summary")
    path = save_report(result, "json", tmp_path / "reports")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert stat.S_IMODE((tmp_path / "reports").stat().st_mode) == 0o700
    # A pre-planted symlink at the destination is never followed.
    from isf.core.secure_io import write_private_file

    target = tmp_path / "target.txt"
    target.write_text("original")
    link = tmp_path / "link.txt"
    link.symlink_to(target)
    with pytest.raises(OSError):
        write_private_file(link, "overwrite")
    assert target.read_text() == "original"


@pytest.mark.skipif(os.name != "posix", reason="POSIX modes")
def test_config_and_log_0600(tmp_path):
    from isf.core.config import save_config
    from isf.core.logger import log_run

    config_path = tmp_path / ".isf" / "config.yaml"
    assert save_config({}, config_path) is True
    assert stat.S_IMODE(config_path.stat().st_mode) == 0o600
    log_path = tmp_path / ".isf" / "history.log"
    log_run("demo", "example.com", log_path)
    assert stat.S_IMODE(log_path.stat().st_mode) == 0o600
    # Symlinked history log is refused, target untouched.
    target = tmp_path / "victim.txt"
    target.write_text("keep")
    link = tmp_path / "history-link.log"
    link.symlink_to(target)
    log_run("demo", "example.com", link)
    assert target.read_text() == "keep"


# --- Tool 13 dorking --------------------------------------------------------------

def test_dorking_dedup_keyword_and_evidence():
    dorks = build_dorks("example.com", "site:evil.com admin panel")
    queries = [d["query"] for d in dorks]
    assert len(queries) == len(set(q.lower() for q in queries))
    assert not any("evil.com" in q for q in queries)
    assert 'site:example.com "admin panel"' in queries
    assert "site:example.com inurl:admin" in queries
    assert any("ext:env" in q for q in queries)
    assert any("ext:tar.gz" in q for q in queries)
    for dork in dorks:
        assert dork["verified"] is False
        assert "not verified" in dork["evidence"]
        assert dork["url"].startswith("https://www.google.com/search?q=")


def test_run_dorking_never_claims_file_exists():
    result = run_dorking(make_ctx(target="example.com",
                                  options={"keyword": "backup"}))
    text = (result.summary + " " + " ".join(
        r["value"] for r in result.rows)).lower()
    assert "not verified" in text
    assert "found" not in result.summary.lower()
    assert result.extra["queries"]
    assert all(q["verified"] is False for q in result.extra["queries"])


# --- Low list ----------------------------------------------------------------------

def test_overall_status_labels():
    assert overall_status(["SCOPE_BLOCKED", "SCOPE_BLOCKED"]) == "SCOPE_BLOCKED"
    assert overall_status(["scope-blocked"]) == "SCOPE_BLOCKED"
    assert overall_status(["NXDOMAIN", "NXDOMAIN"]) == "NXDOMAIN"
    assert normalize_status("SCOPE_BLOCKED") == "SCOPE_BLOCKED"
    assert overall_status(["SUCCESS", "NXDOMAIN"]) == "SUCCESS"


def test_spf_qualified_mechanisms_counted():
    parsed = parse_spf_record(
        ["v=spf1 +include:a.example -mx ~a ?exists:x.example -all"])
    assert parsed["lookups"] == "4"


def test_dmarc_sp_is_not_p():
    parsed = parse_dmarc_record(["v=DMARC1; sp=reject; pct=50"])
    assert parsed["policy"] == "not set"
    assert parsed["subdomain_policy"] == "reject"
    parsed = parse_dmarc_record(["v=DMARC1; p=none; sp=reject"])
    assert parsed["policy"] == "none"
    assert parsed["subdomain_policy"] == "reject"


def test_get_public_ip_private_fallback_rejected(monkeypatch):
    from isf.core import utils

    def fake_fetch(session, url, **kwargs):
        if "ip-api" in url:
            return FakeResponse(200, {}, "", url=url,
                                json_data={"status": "success",
                                           "query": "192.168.1.5"})
        return FakeResponse(200, {}, "10.0.0.9", url=url)

    monkeypatch.setattr(utils, "safe_fetch", fake_fetch)
    assert get_public_ip(timeout=1) is None


def test_sarif_malformed_cwe_and_nan_cvss_no_crash():
    result = ToolResult(
        "demo", "Demo", "https://example.com", [], "s",
        findings=[{
            "title": "X", "severity": "high", "confidence": 50,
            "evidence": "e", "remediation": "r", "cwe": "CWE",
            "status": "potential_candidate",
            "cvss": {"base_score": float("nan")},
        }, {
            "title": "Y", "severity": "low", "confidence": 50,
            "evidence": "e", "remediation": "r", "cwe": 79,
            "status": "configuration",
            "cvss": {"base_score": 5.0},
        }])
    text = render_sarif(result)
    parsed = json.loads(text)  # strict JSON: no NaN token
    assert "NaN" not in text
    assert parsed["runs"][0]["results"]
    with pytest.raises(ValueError):
        severity_band(float("nan"))
    # JSON report with NaN extra stays valid JSON.
    result.extra = {"score": float("nan"), "limit": math.inf}
    assert "NaN" not in render_json(result)
    json.loads(render_json(result))


def test_threads_zero_config_no_crash():
    from rich.console import Console

    ctx = ToolContext(console=Console(), config={"threads": 0},
                      interactive=False)
    assert ctx.threads == 1
    ctx = ToolContext(console=Console(),
                      config={"threads": float("inf")},
                      interactive=False)
    assert ctx.threads == 20


def test_password_gen_inf_no_overflow():
    result = run_password_gen(make_ctx(options={"length": "inf"}))
    assert result is None
    result = run_password_gen(make_ctx(options={"length": "nan"}))
    assert result is None


def test_reverse_dns_has_timeout(monkeypatch):
    seen = {}

    class _Result:
        values = ["host.example"]

    def fake_query(name, rtype, timeout=5.0):
        seen["name"] = name
        seen["timeout"] = timeout
        return _Result()

    monkeypatch.setattr(ig, "_query_dns", fake_query)
    assert ig._reverse_dns("93.184.216.34", timeout=3.0) == "host.example"
    assert seen == {"name": "34.216.184.93.in-addr.arpa", "timeout": 3.0}
