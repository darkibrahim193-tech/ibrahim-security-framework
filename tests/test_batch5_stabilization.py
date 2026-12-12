"""Batch 5 (DNS/WHOIS completion) regression tests.

Mocked only: DNS engine seam, plugin DNS seams and the WHOIS
transport seam are faked; no live network.
"""

import threading

import dns.exception
import dns.resolver
import pytest

from isf.core import dns_engine
from isf.core.dns_engine import DnsResult, query_dns
from isf.plugins import info_gathering as ig
from isf.plugins import network as net
from isf.plugins import new_tools as nt
from isf.plugins import web
from tests.conftest import make_ctx


class _Rdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


class _FakeClock:
    """Monotonic clock advanced by each stalled attempt."""

    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


# --- M-1: DNS budget starvation ---------------------------------------------

def test_long_chain_budget_reaches_public_and_tcp(monkeypatch):
    """System resolvers stall, public UDP stalls, TCP answers.

    Every stage (3 system + 2 public, retry round, TCP) must get a
    real attempt inside the total budget.
    """
    clock = _FakeClock()
    calls = []

    def handler(ns, name, rtype, timeout, tcp=False):
        calls.append((ns, tcp, timeout))
        clock.now += timeout  # the attempt stalls for its full slice
        if tcp:
            return [_Rdata("93.184.216.34")]
        raise dns.exception.Timeout()

    monkeypatch.setattr(dns_engine, "_resolve_once", handler)
    monkeypatch.setattr(dns_engine, "system_nameservers",
                        lambda: ["192.0.2.1", "192.0.2.2", "192.0.2.3"])
    monkeypatch.setattr(dns_engine.time, "monotonic", clock.monotonic)
    result = query_dns("example.com", "A", timeout=10,
                       sleep=clock.sleep)
    assert result.status == "SUCCESS"
    assert result.transport == "tcp"
    udp_servers = [ns for ns, tcp, _t in calls if not tcp]
    assert "8.8.8.8" in udp_servers and "1.1.1.1" in udp_servers
    assert calls[-1][1] is True  # TCP fallback reached
    assert all(t > 0.2 for _ns, _tcp, t in calls)  # real slices
    assert clock.now <= 10.5  # bounded by budget + small slack


def test_long_chain_all_timeout_still_attempts_tcp(monkeypatch):
    clock = _FakeClock()
    calls = []

    def handler(ns, name, rtype, timeout, tcp=False):
        calls.append((ns, tcp))
        clock.now += timeout
        raise dns.exception.Timeout()

    monkeypatch.setattr(dns_engine, "_resolve_once", handler)
    monkeypatch.setattr(
        dns_engine, "system_nameservers",
        lambda: ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"])
    monkeypatch.setattr(dns_engine.time, "monotonic", clock.monotonic)
    result = query_dns("example.com", "A", timeout=6, sleep=clock.sleep)
    assert result.status == "TIMEOUT"
    assert any(tcp for _ns, tcp in calls)
    assert clock.now <= 6.5


# --- M-2: subdomain finder (11) timeout is not "did not resolve" -------------

def _web_query_fake(mapping, default="NO_DATA"):
    def fake(host, rtype, timeout=5.0):
        status, values = mapping.get((host, rtype), (default, []))
        return DnsResult(host, rtype, status, list(values))
    return fake


def test_subdomain_finder_timeout_not_checked(monkeypatch):
    monkeypatch.setattr(
        web, "_query_crtsh",
        lambda session, domain, timeout, allow_private=False:
        (["slow.example.com"], "ok", "1 names"))
    monkeypatch.setattr(web, "_query_dns", _web_query_fake(
        {}, default="TIMEOUT"))
    monkeypatch.setattr(web, "_cname_lookup",
                        lambda host, timeout=5.0: [])
    result = web.run_subdomain_finder(make_ctx(target="example.com"))
    rows = {r["subdomain"]: r for r in result.rows}
    assert rows["slow.example.com"]["state"] == \
        web.SUBDOMAIN_STATE_NOT_CHECKED
    assert result.extra["counts"]["dns_failed"] == 0
    assert result.extra["counts"]["dns_not_checked"] >= 1
    assert "not checked" in result.summary


def test_resolve_records_timeout_inconclusive(monkeypatch):
    monkeypatch.setattr(web, "_query_dns", _web_query_fake(
        {("example.com", "A"): ("NO_DATA", [])}, default="TIMEOUT"))
    records = web._resolve_records("example.com")
    assert records["not_checked"] is True
    assert records["status"] == "TIMEOUT"


# --- M-2: subdomain discovery (53) takeover evidence -------------------------

def _ig_dns_fake(mapping, default="no-data"):
    def fake(name, rtype, timeout=5.0):
        status, values = mapping.get((name, rtype), (default, []))
        return list(values), status
    return fake


def _run_discovery(monkeypatch, mapping, default="no-data"):
    monkeypatch.setattr(
        ig, "_crtsh_names",
        lambda ctx, domain: (["old.example.com"], "ok", "1 names"))
    monkeypatch.setattr(ig, "_dns_query",
                        _ig_dns_fake(mapping, default))
    return ig.run_subdomain_discovery(make_ctx(target="example.com"))


def test_takeover_never_fires_on_timeout(monkeypatch):
    result = _run_discovery(monkeypatch, {
        ("old.example.com", "CNAME"): ("ok", ["old.github.io"]),
        ("old.github.io", "A"): ("error: TIMEOUT", []),
        ("old.github.io", "AAAA"): ("error: TIMEOUT", []),
    })
    assert not any("takeover" in f["title"] for f in result.findings)
    row = [r for r in result.rows
           if r["subdomain"] == "old.example.com"][0]
    assert "not checked" in row["signal"]


def test_takeover_fires_on_confirmed_dangling(monkeypatch):
    result = _run_discovery(monkeypatch, {
        ("old.example.com", "CNAME"): ("ok", ["old.github.io"]),
        ("old.github.io", "A"): ("nxdomain", []),
        ("old.github.io", "AAAA"): ("nxdomain", []),
    })
    assert any("takeover candidate" in f["title"]
               for f in result.findings)


def test_discovery_timeout_state_not_unresolved(monkeypatch):
    monkeypatch.setattr(
        ig, "_crtsh_names",
        lambda ctx, domain: (["slow.example.com"], "ok", "1 names"))
    monkeypatch.setattr(ig, "_dns_query",
                        _ig_dns_fake({}, default="error: TIMEOUT"))
    result = ig.run_subdomain_discovery(make_ctx(target="example.com"))
    row = [r for r in result.rows
           if r["subdomain"] == "slow.example.com"][0]
    assert "not checked" in row["state"]
    assert "does not resolve" not in row["state"]
    assert result.extra["not_checked"] >= 1


# --- M-2: email intel (57) missing-MX logic ----------------------------------

def test_email_missing_mx_fires_on_no_data(monkeypatch):
    monkeypatch.setattr(ig, "_dns_query", _ig_dns_fake({}))
    result = ig.run_email_intel(make_ctx(target="example.com"))
    assert any("No MX records" in f["title"] for f in result.findings)
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["MX"].startswith("none")


def test_email_missing_mx_never_on_timeout(monkeypatch):
    monkeypatch.setattr(ig, "_dns_query",
                        _ig_dns_fake({}, default="error: TIMEOUT"))
    result = ig.run_email_intel(make_ctx(target="example.com"))
    assert not any("No MX" in f["title"] for f in result.findings)
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["MX"] == "not checked (TIMEOUT)"
    assert rows["SPF"] == "not checked (TIMEOUT)"
    assert rows["DMARC"] == "not checked (TIMEOUT)"
    assert result.extra["mx_status"] == "TIMEOUT"
    assert result.extra["spf"] == {"spf": "not checked"}


def test_email_null_mx_is_not_missing(monkeypatch):
    monkeypatch.setattr(ig, "_dns_query", _ig_dns_fake({
        ("example.com", "MX"): ("ok", ["0 ."]),
    }))
    result = ig.run_email_intel(make_ctx(target="example.com"))
    assert not any("No MX" in f["title"] for f in result.findings)
    rows = {r["label"]: r["value"] for r in result.rows}
    assert "null MX" in rows["MX"]


# --- M-2: DNS timing (39) / IP version (40) timeout --------------------------

def test_dns_timing_timeout_not_checked(monkeypatch):
    monkeypatch.setattr(
        net, "query_dns",
        lambda host, rtype, timeout=5, resolver=None:
        DnsResult(host, rtype, "TIMEOUT", [], error="timed out"))
    monkeypatch.setattr(
        net.socket, "getaddrinfo",
        lambda *a, **k: (_ for _ in ()).throw(
            __import__("socket").gaierror("nope")))
    result = net.measure_dns_time("example.com", samples=2, timeout=5)
    assert result["average_ms"] is None
    assert result["times"] == [None, None]
    # Stub fallback was tried and labelled; direct statuses kept.
    assert result["direct_statuses"] == ["TIMEOUT", "TIMEOUT"]


def test_dns_timing_nxdomain_not_masked_by_stub(monkeypatch):
    monkeypatch.setattr(
        net, "query_dns",
        lambda host, rtype, timeout=5, resolver=None:
        DnsResult(host, rtype, "NXDOMAIN", [], error="nx"))
    called = []
    monkeypatch.setattr(
        net.socket, "getaddrinfo",
        lambda *a, **k: called.append(1))
    result = net.measure_dns_time("gone.example.com", samples=2,
                                  timeout=5)
    assert result["status"] == "NXDOMAIN"
    assert called == []


def test_ip_version_timeout_not_checked(monkeypatch):
    monkeypatch.setattr(
        net, "query_dns",
        lambda host, rtype, timeout=5:
        DnsResult(host, rtype, "TIMEOUT", []))
    result = net.run_ip_version(make_ctx(target="example.com"))
    assert result.extra["status"] == "TIMEOUT"
    assert result.extra["stack"] == "not checked"
    assert "not checked" in result.summary
    assert "Could not resolve" not in result.summary


def test_ip_version_partial_family_timeout(monkeypatch):
    def fake(host, rtype, timeout=5):
        if rtype == "A":
            return DnsResult(host, rtype, "SUCCESS", ["93.184.216.34"])
        return DnsResult(host, rtype, "TIMEOUT", [])

    monkeypatch.setattr(net, "query_dns", fake)
    monkeypatch.setattr(net, "check_family_reachable",
                        lambda addresses, timeout=3.0: True)
    result = net.run_ip_version(make_ctx(target="example.com"))
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["IPv6 addresses"] == "not checked (TIMEOUT)"
    assert result.extra["status"] == "PARTIAL"


# --- M-3: no retained globals / concurrent metadata --------------------------

def test_no_metadata_globals_retained():
    assert not hasattr(ig, "_DNS_QUERY_META")
    assert not hasattr(ig, "_WHOIS_META")


def test_whois_raw_reply_not_in_globals(monkeypatch):
    secret = "Registrant Name: PRIVATE PERSON XYZ"
    monkeypatch.setattr(
        nt, "_whois_query",
        lambda server, query, timeout=10:
        "whois: whois.verisign-grs.com\n"
        if server == "whois.iana.org" else
        "Domain Name: EXAMPLE.COM\nRegistrar: Example LLC\n"
        + secret + "\n")
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""))
    result = ig.run_whois_intel(make_ctx(target="example.com"))
    assert result.extra["status"] == "SUCCESS"
    assert result.extra["reply_sha256"]
    for module in (ig, nt):
        for value in vars(module).values():
            assert secret not in repr(value)
    assert secret not in repr(result.extra)
    assert secret not in repr(result.rows)


def test_concurrent_whois_runs_do_not_cross_metadata(monkeypatch):
    barrier = threading.Barrier(2)

    def fake_lookup(domain, timeout=10):
        barrier.wait(timeout=5)
        return {"server": "whois.{}".format(domain), "reply":
                "Domain Name: {}\nRegistrar: R-{}\n".format(
                    domain.upper(), domain),
                "status": "SUCCESS", "servers_tried": [domain],
                "error": "", "iana_error": "",
                "referral_rejected": "",
                "reply_sha256": "hash-{}".format(domain),
                "reply_bytes": len(domain)}

    monkeypatch.setattr(ig, "whois_lookup", fake_lookup)
    results = {}

    def run(domain):
        results[domain] = ig.run_whois_intel(make_ctx(target=domain))

    threads = [threading.Thread(target=run, args=(d,))
               for d in ("one.example.com", "two.example.com")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    for domain, result in results.items():
        assert result.extra["reply_sha256"] == "hash-{}".format(domain)
        assert result.extra["servers_tried"] == [domain]
        assert result.extra["fields"]["registrar"] == "R-{}".format(domain)


def test_concurrent_dns_enum_metadata_not_crossed(monkeypatch):
    barrier = threading.Barrier(2)

    def fake_query(name, rtype, timeout=5.0):
        if rtype == "A":
            barrier.wait(timeout=5)
        values = ["93.184.216.34"] if rtype == "A" else []
        status = "ok" if values else "no-data"
        return ig._DnsQueryResult(
            values, status,
            {"name": name, "query_type": rtype,
             "status": "SUCCESS" if values else "NO_DATA",
             "values": values, "resolver": "ns-{}".format(name),
             "response_ms": 1.0, "attempts": 1, "retries": 0,
             "transport": "udp", "error": ""})

    monkeypatch.setattr(ig, "_dns_query", fake_query)
    monkeypatch.setattr(ig, "_axfr_check",
                        lambda domain, ns, timeout=5.0: [])
    results = {}

    def run(domain):
        results[domain] = ig.run_dns_enum(make_ctx(target=domain))

    threads = [threading.Thread(target=run, args=(d,))
               for d in ("one.example.com", "two.example.com")]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=10)
    for domain, result in results.items():
        assert result.extra["queries"]
        a_queries = [q for q in result.extra["queries"]
                     if q["query_type"] == "A"]
        assert a_queries[0]["name"] == domain
        assert a_queries[0]["resolver"] == "ns-{}".format(domain)


# --- M-4: WHOIS no-match is NOT_FOUND ----------------------------------------

@pytest.mark.parametrize("reply", [
    'No match for domain "GONE12345.COM".\n'
    ">>> Last update of whois database: 2026-01-01T00:00:00Z <<<\n",
    "Domain not found.\n",
    "% This query returned 0 objects.\n",
    "Domain: gone12345.de\nStatus: free\n",
    "No entries found for the selected source(s).\n",
])
def test_whois_no_match_not_found(monkeypatch, reply):
    monkeypatch.setattr(
        nt, "_whois_query",
        lambda server, query, timeout=10:
        "whois: whois.verisign-grs.com\n"
        if server == "whois.iana.org" else reply)
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""))
    outcome = nt.whois_lookup("gone12345.com", timeout=10)
    assert outcome["status"] == "NOT_FOUND"
    result = nt.run_whois(make_ctx(target="gone12345.com"))
    assert result.extra["status"] == "NOT_FOUND"
    assert result.extra["fields"] == {}
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["Status"] == "NOT_FOUND"
    intel = ig.run_whois_intel(make_ctx(target="gone12345.com"))
    assert intel.extra["status"] == "NOT_FOUND"
    assert intel.extra["fields"] == {}
    assert "NOT_FOUND" in intel.summary


def test_whois_registered_reply_stays_success():
    reply = ("Domain Name: EXAMPLE.COM\nRegistrar: Example LLC\n"
             "Creation Date: 1995-08-14T04:00:00Z\n")
    assert nt.whois_not_found(reply) is False
    assert nt.whois_not_found("garbage with no fields") is False


# --- Conditional SPF/DMARC wording + DNSSEC presence -------------------------

def test_spf_dmarc_advice_is_conditional():
    spf = net.parse_spf_record(["v=spf1 include:_spf.example.com ~all"])
    assert "only after verifying" in spf["verdict"]
    spf_plus = net.parse_spf_record(["v=spf1 +all"])
    assert "only after verifying" in spf_plus["verdict"]
    dmarc = net.parse_dmarc_record(["v=DMARC1; p=none; rua=mailto:a@b.c"])
    assert "only after" in dmarc["advice"]
    assert "alignment" in dmarc["advice"]


def test_dns_enum_spf_softfail_conditional_finding(monkeypatch):
    monkeypatch.setattr(ig, "_dns_query", _ig_dns_fake({
        ("example.com", "TXT"): ("ok", ["v=spf1 mx ~all"]),
        ("_dmarc.example.com", "TXT"):
            ("ok", ["v=DMARC1; p=none"]),
        ("example.com", "DS"): ("ok", ["12345 13 2 ABCDEF"]),
    }))
    monkeypatch.setattr(ig, "_axfr_check",
                        lambda domain, ns, timeout=5.0: [])
    result = ig.run_dns_enum(make_ctx(target="example.com"))
    remediations = " ".join(f["remediation"] for f in result.findings)
    assert "only after verifying" in remediations
    assert "only after aggregate reports confirm" in remediations
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["DNSSEC"].startswith("present")
    assert result.extra["dnssec"]["status"] == "SUCCESS"


def test_dns_enum_dnssec_not_checked_on_timeout(monkeypatch):
    def fake(name, rtype, timeout=5.0):
        if rtype in ("DS", "DNSKEY"):
            return [], "error: TIMEOUT"
        if (name, rtype) == ("example.com", "A"):
            return ["93.184.216.34"], "ok"
        return [], "no-data"

    monkeypatch.setattr(ig, "_dns_query", fake)
    monkeypatch.setattr(ig, "_axfr_check",
                        lambda domain, ns, timeout=5.0: [])
    result = ig.run_dns_enum(make_ctx(target="example.com"))
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["DNSSEC"] == "not checked (TIMEOUT)"
    assert result.extra["dnssec"]["status"] == "TIMEOUT"


def test_dns_lookup_dnssec_present(monkeypatch):
    class _Resolver:
        nameservers = ["1.1.1.1"]

        def resolve(self, domain, rtype):
            if rtype == "DS":
                return [_Rdata("12345 13 2 ABCDEF")]
            if rtype == "A":
                return [_Rdata("93.184.216.34")]
            raise dns.resolver.NoAnswer()

    monkeypatch.setattr(net, "make_resolver",
                        lambda timeout=10: (_Resolver(), False))
    result = net.run_dns_lookup(make_ctx(target="example.com"))
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["DNSSEC"].startswith("present")
    assert result.extra["dnssec"]["ds"]
