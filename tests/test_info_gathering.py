"""Advanced Information Gathering (tools 52-60): mocked-network tests.

No live external network: DNS, crt.sh, WHOIS, IP providers,
Gravatar, TLS and subprocess are all faked at the module seams.
"""

import json
import os
import stat
from datetime import datetime, timedelta, timezone


from isf.plugins import get_plugins
from isf.plugins import info_gathering as ig
from tests.conftest import make_ctx

EXPECTED = [
    (52, "spiderfoot", "SpiderFoot Integration", False),
    (53, "subdomain-discovery", "Subdomain Discovery", True),
    (54, "dns-enum", "DNS Enumeration", True),
    (55, "whois-intel", "WHOIS Intelligence", True),
    (56, "ip-intel", "IP Intelligence", True),
    (57, "email-intel", "Email Intelligence", True),
    (58, "ssl-discovery", "SSL Certificate Discovery", True),
    (59, "osint-report", "OSINT Report Generator", True),
    (60, "osint-export", "JSON / HTML Export", False),
]


def test_60_tools_menu_numbers():
    plugins = get_plugins()
    assert len(plugins) == 60
    for number, slug, name, auth in EXPECTED:
        plugin = plugins[number - 1]
        assert plugin.slug == slug
        assert plugin.name == name
        assert plugin.category == "Advanced Information Gathering"
        assert plugin.requires_authorization is auth
    assert plugins[50].slug == "adv-api"  # tool 51 unchanged


def _dns_fake(mapping):
    def fake(name, rtype, timeout=5.0):
        values = mapping.get((name, rtype))
        if values is None:
            return [], "no-data"
        return list(values), "ok"
    return fake


# --- 53 Subdomain Discovery -------------------------------------------

def test_subdomain_discovery_sources_wildcard_takeover(monkeypatch):
    monkeypatch.setattr(
        ig, "_crtsh_names",
        lambda ctx, domain: (["www.example.com", "old.example.com",
                              "gone.example.com"], "ok", "3 names"))
    mapping = {
        ("www.example.com", "A"): ["93.184.216.34"],
        ("api.example.com", "A"): ["93.184.216.35"],
        ("old.example.com", "CNAME"): ["old.github.io"],
        # gone.example.com: crt.sh only, does not resolve
    }
    monkeypatch.setattr(ig, "_dns_query", _dns_fake(mapping))
    result = ig.run_subdomain_discovery(make_ctx(target="example.com"))
    assert result is not None
    by_host = {r["subdomain"]: r for r in result.rows}
    assert by_host["www.example.com"]["source"] == "crt.sh + wordlist"
    assert by_host["api.example.com"]["source"] == "wordlist"
    assert by_host["gone.example.com"]["state"].startswith("Discovered")
    assert "takeover candidate" in by_host["old.example.com"]["signal"]
    assert any("takeover candidate" in f["title"]
               for f in result.findings)


def test_subdomain_discovery_bad_input_and_takeover_signal():
    assert ig.run_subdomain_discovery(make_ctx(target="not a domain!")) is None
    assert ig.run_subdomain_discovery(make_ctx(target="")) is None
    assert ig.takeover_signal("x.github.io") == "GitHub Pages"
    assert ig.takeover_signal("example.com") == ""


# --- 54 DNS Enumeration ------------------------------------------------

def test_dns_enum_records_spf_dmarc_dkim_caa_axfr(monkeypatch):
    mapping = {
        ("example.com", "A"): ["93.184.216.34"],
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "NS"): ["ns1.example.com"],
        ("example.com", "TXT"): ["v=spf1 include:_spf.example.com -all"],
        ("example.com", "CAA"): ['0 issue "letsencrypt.org"'],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=reject; pct=100"],
        ("google._domainkey.example.com", "TXT"):
            ["v=DKIM1; k=rsa; p=MIGfMA0GCSqGSIb3"],
        ("_imaps._tcp.example.com", "SRV"): ["0 1 993 imap.example.com"],
    }
    monkeypatch.setattr(ig, "_dns_query", _dns_fake(mapping))
    monkeypatch.setattr(
        ig, "_axfr_check",
        lambda domain, ns, timeout=5.0: [
            {"ns": "ns1.example.com", "status": "refused", "records": 0}])
    result = ig.run_dns_enum(make_ctx(target="example.com"))
    labels = [r["label"] for r in result.rows]
    for label in ("A", "MX", "NS", "TXT", "CAA", "SPF", "DMARC",
                  "DKIM google", "AXFR ns1.example.com"):
        assert label in labels, label
    assert result.extra["dkim_selectors"] == ["google"]
    assert result.extra["caa"]["issue"] == ["letsencrypt.org"]
    assert not any("AXFR" in f["title"] and "allowed" in f["title"]
                   for f in result.findings)


def test_dns_enum_axfr_allowed_is_a_finding(monkeypatch):
    monkeypatch.setattr(ig, "_dns_query", _dns_fake({
        ("example.com", "NS"): ["ns1.example.com"]}))
    monkeypatch.setattr(
        ig, "_axfr_check",
        lambda domain, ns, timeout=5.0: [
            {"ns": "ns1.example.com", "status": "allowed", "records": 42}])
    result = ig.run_dns_enum(make_ctx(target="example.com"))
    assert any("Zone transfer" in f["title"] for f in result.findings)
    # Missing SPF/DMARC/CAA are configuration findings, not silence.
    titles = " ".join(f["title"] for f in result.findings)
    assert "No SPF" in titles and "No CAA" in titles


def test_parse_caa_and_dkim_pure():
    assert ig.parse_caa_record(
        ['0 issue "ca.example"', '0 iodef "mailto:a@example.com"']
    ) == {"issue": ["ca.example"], "issuewild": [],
          "iodef": ["mailto:a@example.com"]}
    assert ig.parse_dkim_record(["v=DKIM1; p="])["revoked"] is True
    assert ig.parse_dkim_record(["v=spf1 -all"]) is None


# --- 55 WHOIS Intelligence ---------------------------------------------

def _whois_text(created_days_ago=400, expiry_days=200):
    now = datetime.now(timezone.utc)
    created = (now - timedelta(days=created_days_ago)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    expiry = (now + timedelta(days=expiry_days)).strftime(
        "%Y-%m-%dT%H:%M:%SZ")
    return (
        "Domain Name: EXAMPLE.COM\nRegistrar: Example Registrar LLC\n"
        "Creation Date: {}\nRegistry Expiry Date: {}\n"
        "Updated Date: {}\nDomain Status: clientTransferProhibited\n"
        "Name Server: NS1.EXAMPLE.COM\nName Server: NS2.EXAMPLE.COM\n"
        "DNSSEC: signedDelegation\n".format(created, expiry, created))


def test_whois_intel_parse_and_signals(monkeypatch):
    monkeypatch.setattr(
        ig, "_whois_text",
        lambda domain, timeout: ("whois.example", _whois_text()))
    result = ig.run_whois_intel(make_ctx(target="example.com"))
    assert result.extra["age_days"] >= 399
    assert 199 <= result.extra["expiry_days"] <= 200
    assert result.extra["recently_registered"] is False
    labels = {r["label"]: r["value"] for r in result.rows}
    assert labels["Registrar"] == "Example Registrar LLC"
    assert "clientTransferProhibited" in labels["Domain status"]


def test_whois_intel_recent_and_expiring(monkeypatch):
    monkeypatch.setattr(
        ig, "_whois_text",
        lambda domain, timeout: (
            "whois.example", _whois_text(created_days_ago=5,
                                         expiry_days=10)))
    result = ig.run_whois_intel(make_ctx(target="example.com"))
    titles = " ".join(f["title"] for f in result.findings)
    assert "Recently registered" in titles
    assert "expiring soon" in titles
    assert ig.parse_whois_date("2026-13-40") is None
    assert ig.parse_whois_date("01-Jan-2026") is not None


# --- 56 IP Intelligence --------------------------------------------------

def test_ip_intel_public_and_private(monkeypatch):
    monkeypatch.setattr(ig, "_reverse_dns", lambda ip: "host.example")
    monkeypatch.setattr(
        ig, "_ip_geo",
        lambda ip, timeout: ({"as": "AS15169 Google LLC",
                              "isp": "Google LLC", "org": "Google Cloud",
                              "city": "Mountain View",
                              "country": "United States"}, ""))
    result = ig.run_ip_intel(make_ctx(target="8.8.8.8"))
    row = result.rows[0]
    assert row["type"] == "public"
    assert row["asn"].startswith("AS15169")
    assert "hosting" in row["hosting"]
    private = ig.run_ip_intel(make_ctx(target="192.168.1.10"))
    assert private.rows[0]["type"] == "non-public"
    assert "not geolocated" in private.rows[0]["location"]


def test_ip_intel_resolves_host(monkeypatch):
    monkeypatch.setattr(ig, "resolve_hostname",
                        lambda host, timeout=5.0: ["93.184.216.34"])
    monkeypatch.setattr(ig, "_reverse_dns", lambda ip: "")
    monkeypatch.setattr(ig, "_ip_geo", lambda ip, timeout: (None, "down"))
    result = ig.run_ip_intel(make_ctx(target="example.com"))
    assert result.rows[0]["ip"] == "93.184.216.34"
    assert "unavailable" in result.rows[0]["location"]
    assert ig.run_ip_intel(make_ctx(target="bad host!")) is None


# --- 57 Email Intelligence -----------------------------------------------

def test_email_intel_full(monkeypatch):
    mapping = {
        ("example.com", "MX"): ["10 mail.example.com"],
        ("example.com", "TXT"): ["v=spf1 -all"],
        ("_dmarc.example.com", "TXT"): ["v=DMARC1; p=quarantine"],
    }
    monkeypatch.setattr(ig, "_dns_query", _dns_fake(mapping))
    monkeypatch.setattr(ig, "_gravatar_exists",
                        lambda email, timeout: True)
    result = ig.run_email_intel(make_ctx(target="Admin@Example.com"))
    labels = {r["label"]: r["value"] for r in result.rows}
    assert labels["Format"] == "valid"
    assert labels["Role account"].startswith("yes")
    assert labels["Disposable domain"] == "no"
    assert labels["Gravatar"] == "profile image exists"
    assert labels["DMARC policy"] == "p=quarantine"


def test_email_intel_disposable_and_domain_only(monkeypatch):
    monkeypatch.setattr(ig, "_dns_query", _dns_fake({}))
    result = ig.run_email_intel(make_ctx(target="mailinator.com"))
    labels = {r["label"]: r["value"] for r in result.rows}
    assert labels["Disposable domain"] == "yes"
    assert "Gravatar" not in labels  # domain-only: no mailbox check
    assert ig.run_email_intel(make_ctx(target="not-an-email@")) is None
    assert ig.parse_email_target("a@b.example.com")[1] == "b.example.com"


# --- 58 SSL Certificate Discovery ----------------------------------------

def _fake_tls(chain_ok=True, days=90, self_signed=False):
    now = datetime.now(timezone.utc)
    fmt = "%b %d %H:%M:%S %Y GMT"
    subject = ((("commonName", "example.com"),),)
    issuer = subject if self_signed else (
        (("organizationName", "Example CA"),),)
    cert = {
        "subject": subject, "issuer": issuer,
        "serialNumber": "0A1B",
        "notBefore": (now - timedelta(days=10)).strftime(fmt),
        "notAfter": (now + timedelta(days=days)).strftime(fmt),
        "subjectAltName": (("DNS", "example.com"),
                           ("DNS", "www.example.com")),
    }
    return {"cert": cert, "tls_version": "TLSv1.3",
            "cipher": ("TLS_AES_256_GCM_SHA384", "TLSv1.3", 256),
            "chain_ok": chain_ok,
            "chain_error": "" if chain_ok else "self-signed",
            "chain": []}


def test_ssl_discovery_healthy(monkeypatch):
    monkeypatch.setattr(ig, "_fetch_tls",
                        lambda host, port, timeout, allow=False: _fake_tls())
    monkeypatch.setattr(ig, "_legacy_tls_accepted",
                        lambda host, port, timeout, allow=False: False)
    monkeypatch.setattr(
        ig, "_crtsh_names",
        lambda ctx, domain: (["www.example.com"], "ok", "1 names"))
    result = ig.run_ssl_discovery(make_ctx(target="example.com"))
    labels = {r["label"]: r["value"] for r in result.rows}
    assert labels["TLS version"] == "TLSv1.3"
    assert labels["Hostname check"].startswith("PASS")
    assert labels["Legacy TLS (<=1.1)"] == "not accepted"
    assert result.extra["ct_names"] == ["www.example.com"]


def test_ssl_discovery_weak_signals(monkeypatch):
    monkeypatch.setattr(
        ig, "_fetch_tls",
        lambda host, port, timeout, allow=False: _fake_tls(
            chain_ok=False, days=-2, self_signed=True))
    monkeypatch.setattr(ig, "_legacy_tls_accepted",
                        lambda host, port, timeout, allow=False: True)
    monkeypatch.setattr(ig, "_crtsh_names",
                        lambda ctx, domain: ([], "empty", "none"))
    result = ig.run_ssl_discovery(make_ctx(target="example.com"))
    titles = " ".join(f["title"] for f in result.findings)
    assert "Expired certificate" in titles
    assert "Self-signed" in titles
    assert "Legacy TLS" in titles
    assert ig.run_ssl_discovery(
        make_ctx(target="example.com", options={"port": 99999})) is None


# --- 52 SpiderFoot ---------------------------------------------------------

SF_JSON = json.dumps([
    {"type": "DOMAIN_NAME", "data": "example.com",
     "module": "sfp_dnsresolve", "risk": "info"},
    {"type": "VULNERABILITY", "data": "token=<redacted>",
     "module": "sfp_test", "risk": "high"},
])
SF_CSV = ("type,data,module,risk\n"
          "IP_ADDRESS,93.184.216.34,sfp_dnsresolve,info\n")


def test_spiderfoot_import_json_and_csv(tmp_path, monkeypatch):
    monkeypatch.setattr(ig, "_find_spiderfoot", lambda: None)
    json_file = tmp_path / "export.json"
    json_file.write_text(SF_JSON, encoding="utf-8")
    result = ig.run_spiderfoot(
        make_ctx(options={"file": str(json_file)}))
    assert result.extra["records"] == 2
    assert "hunter2secret" not in json.dumps(result.rows)
    assert any("SpiderFoot" in f["title"] for f in result.findings)
    csv_file = tmp_path / "export.csv"
    csv_file.write_text(SF_CSV, encoding="utf-8")
    result = ig.run_spiderfoot(
        make_ctx(options={"file": str(csv_file)}))
    assert result.extra["records"] == 1


def test_spiderfoot_not_installed_and_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(ig, "_find_spiderfoot", lambda: None)
    result = ig.run_spiderfoot(make_ctx(
        target="example.com", options={"authorize": True}))
    assert result.extra["installed"] is False
    assert "not installed" in result.summary
    # Run mode without authorization refuses before anything runs.
    assert ig.run_spiderfoot(make_ctx(target="example.com")) is None
    # Missing / empty import files are clean errors.
    assert ig.run_spiderfoot(
        make_ctx(options={"file": str(tmp_path / "nope.json")})) is None
    empty = tmp_path / "empty.json"
    empty.write_text("", encoding="utf-8")
    assert ig.run_spiderfoot(
        make_ctx(options={"file": str(empty)})) is None


def test_spiderfoot_run_mode_subprocess(monkeypatch):
    monkeypatch.setattr(ig, "_find_spiderfoot",
                        lambda: "/usr/bin/spiderfoot")
    calls = {}

    class Completed:
        returncode = 0
        stdout = SF_JSON
        stderr = ""

    def fake_run(command, **kwargs):
        calls["command"] = command
        calls["kwargs"] = kwargs
        return Completed()

    monkeypatch.setattr(ig.subprocess, "run", fake_run)
    result = ig.run_spiderfoot(make_ctx(
        target="example.com", options={"authorize": True}))
    assert result.extra["records"] == 2
    assert calls["command"][0] == "/usr/bin/spiderfoot"
    assert "shell" not in calls["kwargs"]  # list args, no shell
    assert calls["kwargs"]["timeout"] <= 300


# --- 59 OSINT Report -------------------------------------------------------

def test_osint_report_aggregates_and_isolates_failures(monkeypatch):
    from isf.core.report import ToolResult

    def ok(ctx):
        return ToolResult("dns-enum", "DNS Enumeration", ctx.target,
                          [{"label": "A", "value": "1.2.3.4"}],
                          "dns done")

    def boom(ctx):
        raise RuntimeError("module exploded")

    monkeypatch.setitem(ig.OSINT_MODULES, "dns", ("dns-enum", ok))
    monkeypatch.setitem(ig.OSINT_MODULES, "whois", ("whois-intel", boom))
    result = ig.run_osint_report(make_ctx(
        target="example.com", options={"modules": "dns,whois"}))
    statuses = {r["module"]: r["status"] for r in result.rows}
    assert statuses == {"dns-enum": "completed",
                        "whois-intel": "error: RuntimeError"}
    assert result.extra["completed"] == 1
    assert ig.run_osint_report(make_ctx(
        target="example.com", options={"modules": "nope"})) is None


# --- 60 JSON / HTML Export -------------------------------------------------

def _sample_report(tmp_path):
    payload = {
        "tool": "dns-enum", "title": "DNS <script>alert(1)</script>",
        "target": "example.com", "summary": "done token=<redacted>",
        "results": [{"label": "A", "value": "93.184.216.34"},
                    {"label": "note",
                     "value": "<b>bold</b> password=hunter2secret"}],
        "findings": [{"title": "No SPF", "severity": "low",
                      "confidence": 90, "evidence": "cookie=<redacted>",
                      "remediation": "add SPF", "status": "configuration"}],
        "extra": {"api_key": "supersecretvalue"},
    }
    path = tmp_path / "report.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    return path


def test_osint_export_both_escaping_redaction_mode(tmp_path):
    source = _sample_report(tmp_path)
    out_dir = tmp_path / "out"
    result = ig.run_osint_export(make_ctx(options={
        "file": str(source), "mode": "both", "output": str(out_dir)}))
    assert result is not None
    assert len(result.extra["exports"]) == 2
    for entry in result.extra["exports"]:
        path = entry["path"]
        assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
        text = open(path, encoding="utf-8").read()
        assert "hunter2secret" not in text
        assert "supersecretvalue" not in text
        assert "abc123secret" not in text
    html_text = open(result.extra["exports"][1]["path"],
                     encoding="utf-8").read()
    assert "<script>alert(1)</script>" not in html_text
    assert "&lt;script&gt;" in html_text


def test_osint_export_latest_and_errors(tmp_path):
    report_dir = tmp_path / "reports"
    report_dir.mkdir()
    source = _sample_report(report_dir)
    ctx = make_ctx(options={"mode": "json",
                            "output": str(tmp_path / "one.json")})
    ctx.config["report_dir"] = str(report_dir)
    result = ig.run_osint_export(ctx)
    assert result is not None
    assert str(source) in result.summary
    # Bad inputs are clean errors, never tracebacks.
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert ig.run_osint_export(
        make_ctx(options={"file": str(bad)})) is None
    assert ig.run_osint_export(make_ctx(options={
        "file": str(source), "mode": "pdf"})) is None
    empty_ctx = make_ctx()
    empty_ctx.config["report_dir"] = str(tmp_path / "empty")
    assert ig.run_osint_export(empty_ctx) is None
    # Symlink output is refused.
    target = tmp_path / "real.json"
    target.write_text("original", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(target)
    assert ig.run_osint_export(make_ctx(options={
        "file": str(source), "mode": "json",
        "output": str(link)})) is None
    assert target.read_text(encoding="utf-8") == "original"
