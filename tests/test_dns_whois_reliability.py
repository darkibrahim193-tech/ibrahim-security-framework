"""DNS & WHOIS reliability: mocked engine/transport tests.

No live network: the DNS engine seam (``_resolve_once``), the WHOIS
socket seam and the plugin DNS/WHOIS seams are all faked.
"""

import socket

import dns.exception
import dns.message
import dns.resolver
import pytest

from isf.core import dns_engine
from isf.core.dns_engine import overall_status, query_dns
from isf.plugins import info_gathering as ig
from isf.plugins import network as net
from isf.plugins import new_tools as nt
from tests.conftest import make_ctx


class _Rdata:
    def __init__(self, text):
        self._text = text

    def to_text(self):
        return self._text


def _patch_engine(monkeypatch, handler):
    monkeypatch.setattr(dns_engine, "_resolve_once", handler)
    monkeypatch.setattr(dns_engine, "system_nameservers",
                        lambda: ["192.0.2.53"])


# --- DNS engine -------------------------------------------------------------

def test_dns_success_first_resolver(monkeypatch):
    _patch_engine(monkeypatch,
                  lambda ns, name, rtype, timeout, tcp=False:
                  [_Rdata("93.184.216.34")])
    result = query_dns("example.com", "A", timeout=10)
    assert result.status == "SUCCESS"
    assert result.values == ["93.184.216.34"]
    assert result.resolver == "192.0.2.53"
    assert result.attempts == 1 and result.retries == 0


def test_dns_timeout_falls_back_to_public_resolver(monkeypatch):
    def handler(ns, name, rtype, timeout, tcp=False):
        if ns == "192.0.2.53":
            raise dns.exception.Timeout()
        return [_Rdata("93.184.216.34")]

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "A", timeout=10)
    assert result.status == "SUCCESS"
    assert result.resolver == "8.8.8.8"
    assert result.attempts == 2


def test_dns_all_timeout_classified(monkeypatch):
    def handler(ns, name, rtype, timeout, tcp=False):
        raise dns.exception.Timeout()

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "A", timeout=10,
                       sleep=lambda s: None)
    assert result.status == "TIMEOUT"
    assert result.values == []
    assert result.attempts > 1  # chain + retry + TCP attempt


def test_dns_nxdomain_terminal(monkeypatch):
    calls = []

    def handler(ns, name, rtype, timeout, tcp=False):
        calls.append(ns)
        raise dns.resolver.NXDOMAIN()

    _patch_engine(monkeypatch, handler)
    result = query_dns("gone.example.com", "A", timeout=10)
    assert result.status == "NXDOMAIN"
    assert len(calls) == 1  # never retried, never falls back


def test_dns_no_answer_is_no_data(monkeypatch):
    def handler(ns, name, rtype, timeout, tcp=False):
        raise dns.resolver.NoAnswer()

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "AAAA", timeout=10)
    assert result.status == "NO_DATA"
    assert result.answered is True


def test_dns_servfail_classified_and_retried(monkeypatch):
    def handler(ns, name, rtype, timeout, tcp=False):
        raise dns.resolver.NoNameservers(
            errors=[(ns, 53, "UDP", "SERVFAIL")], request=dns.message.make_query(name, rtype))

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "A", timeout=10,
                       sleep=lambda s: None)
    assert result.status == "SERVFAIL"


def test_dns_refused_classified_not_retried(monkeypatch):
    calls = []

    def handler(ns, name, rtype, timeout, tcp=False):
        calls.append((ns, tcp))
        raise dns.resolver.NoNameservers(
            errors=[(ns, 53, "UDP", "REFUSED")], request=dns.message.make_query(name, rtype))

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "A", timeout=10,
                       sleep=lambda s: None)
    assert result.status == "REFUSED"
    # One pass over the chain, no retry round, no TCP attempt.
    assert len(calls) == 3
    assert all(tcp is False for _ns, tcp in calls)


def test_dns_tcp_fallback_after_udp_timeout(monkeypatch):
    def handler(ns, name, rtype, timeout, tcp=False):
        if tcp:
            return [_Rdata("93.184.216.34")]
        raise dns.exception.Timeout()

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "A", timeout=10,
                       sleep=lambda s: None)
    assert result.status == "SUCCESS"
    assert result.transport == "tcp"


def test_dns_network_error_classified(monkeypatch):
    def handler(ns, name, rtype, timeout, tcp=False):
        raise OSError("network unreachable")

    _patch_engine(monkeypatch, handler)
    result = query_dns("example.com", "A", timeout=10,
                       sleep=lambda s: None)
    assert result.status == "NETWORK_ERROR"


def test_overall_status_partial():
    assert overall_status(["SUCCESS", "TIMEOUT"]) == "PARTIAL"
    assert overall_status(["SUCCESS", "NO_DATA"]) == "SUCCESS"
    assert overall_status(["TIMEOUT", "TIMEOUT"]) == "TIMEOUT"
    assert overall_status(["NXDOMAIN"]) == "NXDOMAIN"


def test_make_resolver_attempt_timeout_below_lifetime(monkeypatch):
    fake = type("R", (), {"nameservers": ["1.1.1.1"]})()
    monkeypatch.setattr(dns.resolver, "Resolver",
                        lambda configure=True: fake)
    resolver, used_fallback = net.make_resolver(timeout=10)
    assert used_fallback is False
    assert resolver.lifetime == 10
    assert resolver.timeout < resolver.lifetime


# --- Tool 03 / 54: timeout is never "missing" -------------------------------

class _TimeoutResolver:
    nameservers = ["1.1.1.1"]

    def resolve(self, domain, rtype):
        if rtype == "A":
            return [_Rdata("93.184.216.34")]
        raise dns.exception.Timeout()


def test_dns_lookup_spf_dmarc_not_missing_on_timeout(monkeypatch):
    monkeypatch.setattr(net, "make_resolver",
                        lambda timeout=10: (_TimeoutResolver(), True))
    result = net.run_dns_lookup(make_ctx(target="example.com"))
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["SPF"] == "not checked (TIMEOUT)"
    assert rows["DMARC"] == "not checked (TIMEOUT)"
    assert "missing" not in " ".join(rows.values())
    assert result.extra["status"] == "PARTIAL"
    assert result.extra["queries"]  # resolver/status metadata present
    assert any(q["query_type"] == "CAA" for q in result.extra["queries"])


def test_dns_enum_timeout_not_missing_and_partial(monkeypatch):
    def fake(name, rtype, timeout=5.0):
        if (name, rtype) == ("example.com", "A"):
            return ["93.184.216.34"], "ok"
        return [], "error: TIMEOUT"

    monkeypatch.setattr(ig, "_dns_query", fake)
    monkeypatch.setattr(ig, "_axfr_check",
                        lambda domain, ns, timeout=5.0: [])
    result = ig.run_dns_enum(make_ctx(target="example.com"))
    rows = {r["label"]: r["value"] for r in result.rows}
    assert rows["SPF"] == "not checked (TIMEOUT)"
    assert rows["DMARC"] == "not checked (TIMEOUT)"
    assert rows["DKIM"] == "not checked (TIMEOUT)"
    assert rows["SRV"] == "not checked (TIMEOUT)"
    assert rows["AXFR"] == "not checked (TIMEOUT)"
    titles = " ".join(f["title"] for f in result.findings)
    assert "No SPF" not in titles and "No DMARC" not in titles
    assert "No CAA" not in titles
    assert result.extra["status"] == "PARTIAL"
    assert "CNAME" in result.extra["statuses"]


# --- WHOIS ------------------------------------------------------------------

def _whois_reply(server, domain):
    if server == "whois.iana.org":
        return "domain: EXAMPLE.COM\nwhois: whois.verisign-grs.com\n"
    return ("Domain Name: EXAMPLE.COM\n"
            "Registrar: Example Registrar, Inc.\n"
            "Creation Date: 1995-08-14T04:00:00Z\n"
            "Name Server: A.IANA-SERVERS.NET\n")


def test_whois_success_and_referral(monkeypatch):
    monkeypatch.setattr(nt, "_whois_query",
                        lambda server, query, timeout=10:
                        _whois_reply(server, query))
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""))
    outcome = nt.whois_lookup("example.com", timeout=10)
    assert outcome["status"] == "SUCCESS"
    assert outcome["server"] == "whois.verisign-grs.com"
    assert outcome["reply_sha256"]
    assert outcome["reply_bytes"] > 0


def test_whois_iana_dns_failure_falls_back_to_tld_server(monkeypatch):
    def fake_query(server, query, timeout=10):
        if server == "whois.iana.org":
            raise nt.WhoisLookupError(
                "DNS_FAILURE", "Could not resolve whois.iana.org",
                server=server)
        return _whois_reply(server, query)

    monkeypatch.setattr(nt, "_whois_query", fake_query)
    outcome = nt.whois_lookup("example.com", timeout=10)
    assert outcome["status"] == "SUCCESS"
    assert outcome["server"] == "whois.verisign-grs.com"
    assert "DNS_FAILURE" in outcome["iana_error"]


def test_whois_registrar_referral_followed(monkeypatch):
    def fake_query(server, query, timeout=10):
        if server == "whois.iana.org":
            return "whois: whois.verisign-grs.com\n"
        if server == "whois.verisign-grs.com":
            return ("Domain Name: EXAMPLE.COM\n"
                    "Registrar WHOIS Server: whois.registrar.example\n")
        return ("Domain Name: EXAMPLE.COM\n"
                "Registrar: Example Registrar, Inc.\n")

    monkeypatch.setattr(nt, "_whois_query", fake_query)
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""))
    outcome = nt.whois_lookup("example.com", timeout=10)
    assert outcome["status"] == "SUCCESS"
    assert outcome["server"] == "whois.registrar.example"


def _patch_whois_transport(monkeypatch, create_connection):
    monkeypatch.setattr(
        nt, "_resolve_whois_ips",
        lambda server, timeout=10.0: ["93.184.216.34"])
    monkeypatch.setattr(nt.socket, "create_connection",
                        create_connection)
    monkeypatch.setattr(nt.time, "sleep", lambda s: None)


def test_whois_connect_timeout_classified(monkeypatch):
    def refuse(addr, timeout=None):
        raise socket.timeout("timed out")

    _patch_whois_transport(monkeypatch, refuse)
    with pytest.raises(nt.WhoisLookupError) as excinfo:
        nt._whois_query("whois.iana.org", "example.com", timeout=5)
    assert excinfo.value.status == "CONNECT_TIMEOUT"
    assert excinfo.value.attempts == 2  # one retry


def test_whois_connection_refused_classified(monkeypatch):
    def refuse(addr, timeout=None):
        raise ConnectionRefusedError("refused")

    _patch_whois_transport(monkeypatch, refuse)
    with pytest.raises(nt.WhoisLookupError) as excinfo:
        nt._whois_query("whois.iana.org", "example.com", timeout=5)
    assert excinfo.value.status == "CONNECTION_REFUSED"
    assert excinfo.value.attempts == 1  # refusal is not retried


class _FakeSocket:
    def __init__(self, payload):
        self._payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def sendall(self, data):
        pass

    def settimeout(self, value):
        pass

    def recv(self, size):
        payload, self._payload = self._payload, b""
        return payload


def test_whois_empty_response_classified(monkeypatch):
    _patch_whois_transport(
        monkeypatch, lambda addr, timeout=None: _FakeSocket(b""))
    with pytest.raises(nt.WhoisLookupError) as excinfo:
        nt._whois_query("whois.iana.org", "example.com", timeout=5)
    assert excinfo.value.status == "EMPTY_RESPONSE"


def test_whois_dns_failure_classified(monkeypatch):
    def fail(server, timeout=10.0):
        raise nt.WhoisLookupError(
            "DNS_FAILURE", "Could not resolve", server=server)

    monkeypatch.setattr(nt, "_resolve_whois_ips", fail)
    with pytest.raises(nt.WhoisLookupError) as excinfo:
        nt._whois_query("whois.iana.org", "example.com", timeout=5)
    assert excinfo.value.status == "DNS_FAILURE"


def test_whois_malformed_response_no_fields(monkeypatch):
    monkeypatch.setattr(
        nt, "_whois_query",
        lambda server, query, timeout=10:
        "whois: whois.verisign-grs.com\n" if server == "whois.iana.org"
        else "\x00\x01 garbage with no standard fields \xff\n")
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""))
    result = nt.run_whois(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["status"] == "SUCCESS"
    assert result.extra["fields"] == {}
    assert any("No standard fields" in r["value"] for r in result.rows)
    # Raw reply is never stored; only hash + size evidence.
    assert "raw" not in result.extra
    assert result.extra["reply_sha256"]


def test_whois_server_resolution_uses_dns_engine_fallback(monkeypatch):
    """System resolver fails (NetHunter rootless) -> DNS engine path."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: ([], "DNS lookup timed out after 5s"))

    class _Result:
        values = ["192.0.43.7"]

    monkeypatch.setattr(nt, "query_dns",
                        lambda name, rtype, timeout=10: _Result())
    ips = nt._resolve_whois_ips("whois.iana.org", timeout=10)
    assert ips == ["192.0.43.7"]


def test_whois_intel_failure_is_classified_result(monkeypatch):
    def fail(domain, timeout):
        raise nt.WhoisLookupError("DNS_FAILURE", "Could not resolve",
                                  server="whois.iana.org")

    monkeypatch.setattr(ig, "_whois_text", fail)
    result = ig.run_whois_intel(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["status"] == "DNS_FAILURE"
