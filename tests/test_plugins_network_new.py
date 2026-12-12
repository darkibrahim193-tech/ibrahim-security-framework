"""Tests for the v7.9.0 network tools 05-07 (isf/plugins/network.py).

05 DNS Resolution Time, 06 IPv4/IPv6 Detection, 07 Network Quality
Classification. All measurements are real in production; here the
network is mocked so the tests run offline and deterministically.
"""

import socket
import subprocess

import dns.exception

from isf.core.dns_engine import DnsResult

from isf.plugins.network import (
    check_family_reachable,
    classify_ip_versions,
    classify_network_quality,
    measure_dns_time,
    measure_tcp_latency,
    parse_ping_output,
    run_dns_timing,
    run_ip_version,
    run_net_quality,
)
from tests.conftest import make_ctx


# ---------------------------------------------------------------------------
# 39 - DNS Resolution Time
# ---------------------------------------------------------------------------

class _FakeResolver:
    """Fake dnspython resolver: instant answers, nameserver 8.8.8.8."""

    def __init__(self, fail=False):
        self.nameservers = ["8.8.8.8"]
        self.fail = fail
        self.cache = {}

    def resolve(self, domain, rdtype):
        if self.fail:
            raise dns.exception.Timeout()
        return ["93.184.216.34"]


def test_measure_dns_time_reports_real_times(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_FakeResolver(), False),
    )
    result = measure_dns_time("example.com", samples=3, timeout=5)
    assert len(result["times"]) == 3
    assert all(ms is not None and ms >= 0 for ms in result["times"])
    assert result["average_ms"] == round(sum(result["times"]) / 3, 2)
    assert "8.8.8.8" in result["resolver"]
    assert "system resolver" in result["resolver"]


def test_measure_dns_time_fallback_resolver_labelled(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_FakeResolver(), True),
    )
    result = measure_dns_time("example.com", samples=1, timeout=5)
    assert "fallback resolver" in result["resolver"]


def test_measure_dns_time_all_failed_is_not_zero(monkeypatch):
    """Failed queries are reported as failed, never as 0 ms.

    Direct DNS fails and the getaddrinfo fallback fails too here
    (nonexistent domain), so every sample is None and the average
    stays None — with the fallback resolver named honestly."""
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_FakeResolver(fail=True), False),
    )
    # The sandbox stub resolver answers every name, so force the
    # fallback to fail too — otherwise this test could never fail.
    monkeypatch.setattr(
        "isf.plugins.network.socket.getaddrinfo",
        lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("Name or service not known")),
    )
    result = measure_dns_time("nonexistent.invalid", samples=3, timeout=5)
    assert result["times"] == [None, None, None]
    assert result["average_ms"] is None
    assert "getaddrinfo" in result["resolver"]


def test_measure_dns_time_falls_back_to_getaddrinfo(monkeypatch):
    """Direct DNS blocked, system stub works: real times, honest label."""
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_FakeResolver(fail=True), False),
    )
    monkeypatch.setattr(
        "isf.plugins.network.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    result = measure_dns_time("example.com", samples=3, timeout=5)
    assert len(result["times"]) == 3
    assert all(ms is not None and ms >= 0 for ms in result["times"])
    assert result["average_ms"] is not None
    assert "direct DNS blocked" in result["resolver"]


def test_measure_dns_time_without_dnspython_uses_getaddrinfo(monkeypatch):
    monkeypatch.setattr("isf.plugins.network.dns", None)
    monkeypatch.setattr(
        "isf.plugins.network.socket.getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))],
    )
    result = measure_dns_time("example.com", samples=2, timeout=5)
    assert len(result["times"]) == 2
    assert result["average_ms"] is not None
    assert "getaddrinfo" in result["resolver"]


def test_run_dns_timing(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_FakeResolver(), False),
    )
    result = run_dns_timing(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["average_ms"] is not None
    assert "example.com" in result.summary
    labels = [row["label"] for row in result.rows]
    assert "Average" in labels and "Resolver" in labels


def test_run_dns_timing_failure_returns_result(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.make_resolver",
        lambda timeout=10: (_FakeResolver(fail=True), False),
    )
    monkeypatch.setattr(
        "isf.plugins.network.socket.getaddrinfo",
        lambda *a, **k: (_ for _ in ()).throw(socket.gaierror("Name or service not known")),
    )
    result = run_dns_timing(make_ctx(target="nonexistent.invalid"))
    assert result is not None
    assert "failed" in result.summary


# ---------------------------------------------------------------------------
# 40 - IPv4 / IPv6 Detection
# ---------------------------------------------------------------------------

def test_classify_ip_versions():
    assert classify_ip_versions(["1.2.3.4"], ["2001:db8::1"]) == "dual-stack"
    assert classify_ip_versions(["1.2.3.4"], []) == "IPv4-only"
    assert classify_ip_versions([], ["2001:db8::1"]) == "IPv6-only"
    assert classify_ip_versions([], []) == "none"


class _FakeConn:
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_check_family_reachable_prefers_443(monkeypatch):
    seen = []

    def fake_create_connection(addr, timeout=None):
        seen.append(addr)
        if addr[1] == 443:
            return _FakeConn()
        raise OSError("refused")

    monkeypatch.setattr("isf.plugins.network.socket.create_connection", fake_create_connection)
    assert check_family_reachable(["93.184.216.34"]) is True
    assert seen == [("93.184.216.34", 443)]


def test_check_family_reachable_falls_back_to_80(monkeypatch):
    def fake_create_connection(addr, timeout=None):
        if addr[1] == 80:
            return _FakeConn()
        raise OSError("refused")

    monkeypatch.setattr("isf.plugins.network.socket.create_connection", fake_create_connection)
    assert check_family_reachable(["93.184.216.34"]) is True


def test_check_family_reachable_false_when_both_refused(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.socket.create_connection",
        lambda addr, timeout=None: (_ for _ in ()).throw(OSError("refused")),
    )
    assert check_family_reachable(["93.184.216.34"]) is False
    assert check_family_reachable([]) is False


def test_run_ip_version_dual_stack(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.query_dns",
        lambda host, rtype, timeout=5: DnsResult(
            host, rtype, "SUCCESS",
            ["93.184.216.34"] if rtype == "A"
            else ["2606:2800:220:1:248:1893:25c8:1946"]),
    )
    monkeypatch.setattr(
        "isf.plugins.network.socket.create_connection",
        lambda addr, timeout=None: _FakeConn(),
    )
    result = run_ip_version(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["stack"] == "dual-stack"
    assert result.extra["ipv4"] == ["93.184.216.34"]
    assert result.extra["ipv6"] == ["2606:2800:220:1:248:1893:25c8:1946"]
    assert result.extra["ipv4_reachable"] is True
    assert result.extra["ipv6_reachable"] is True
    assert "dual-stack" in result.summary


def test_run_ip_version_ipv4_only_unreachable(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.query_dns",
        lambda host, rtype, timeout=5: DnsResult(
            host, rtype,
            "SUCCESS" if rtype == "A" else "NO_DATA",
            ["93.184.216.34"] if rtype == "A" else []),
    )
    monkeypatch.setattr(
        "isf.plugins.network.socket.create_connection",
        lambda addr, timeout=None: (_ for _ in ()).throw(OSError("refused")),
    )
    result = run_ip_version(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["stack"] == "IPv4-only"
    assert result.extra["ipv4_reachable"] is False
    assert result.extra["ipv6_reachable"] is None


def test_run_ip_version_unresolvable(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.network.query_dns",
        lambda host, rtype, timeout=5: DnsResult(
            host, rtype, "NO_DATA", []))
    result = run_ip_version(make_ctx(target="nonexistent.invalid"))
    assert result is not None
    assert "Could not resolve" in result.summary


# ---------------------------------------------------------------------------
# 41 - Network Quality Classification
# ---------------------------------------------------------------------------

def test_classify_network_quality_bands():
    assert classify_network_quality(12.0, 0.0) == "Excellent"
    assert classify_network_quality(29.9, 0.0) == "Excellent"
    assert classify_network_quality(30.0, 0.0) == "Good"       # 30 ms is not < 30
    assert classify_network_quality(50.0, 0.0) == "Good"
    assert classify_network_quality(50.0, 0.5) == "Good"
    assert classify_network_quality(120.0, 2.0) == "Fair"
    assert classify_network_quality(200.0, 0.0) == "Poor"
    assert classify_network_quality(50.0, 10.0) == "Poor"
    assert classify_network_quality(None, 100.0) == "Poor"


LINUX_PING = """PING example.com (93.184.216.34) 56(84) bytes of data.
64 bytes from 93.184.216.34: icmp_seq=1 ttl=57 time=12.3 ms
64 bytes from 93.184.216.34: icmp_seq=2 ttl=57 time=11.1 ms
64 bytes from 93.184.216.34: icmp_seq=3 ttl=57 time=13.0 ms
64 bytes from 93.184.216.34: icmp_seq=4 ttl=57 time=12.0 ms

--- example.com ping statistics ---
4 packets transmitted, 4 received, 0% packet loss, time 3004ms
rtt min/avg/max/mdev = 11.100/12.100/13.000/0.700 ms
"""

WINDOWS_PING = """Pinging example.com [93.184.216.34] with 32 bytes of data:
Reply from 93.184.216.34: bytes=32 time=12ms TTL=57
Reply from 93.184.216.34: bytes=32 time=11ms TTL=57
Reply from 93.184.216.34: bytes=32 time=13ms TTL=57
Reply from 93.184.216.34: bytes=32 time=12ms TTL=57

Ping statistics for 93.184.216.34:
    Packets: Sent = 4, Received = 4, Lost = 0 (0% loss),
"""


def test_parse_ping_output_linux():
    parsed = parse_ping_output(LINUX_PING, sent=4)
    assert parsed["times_ms"] == [12.3, 11.1, 13.0, 12.0]
    assert parsed["transmitted"] == 4
    assert parsed["received"] == 4
    assert parsed["loss_pct"] == 0.0


def test_parse_ping_output_windows():
    parsed = parse_ping_output(WINDOWS_PING, sent=4)
    assert parsed["times_ms"] == [12.0, 11.0, 13.0, 12.0]
    assert parsed["loss_pct"] == 0.0


def test_parse_ping_output_loss_derived_from_replies():
    """No loss line: loss comes from replies counted against sent."""
    parsed = parse_ping_output(
        "64 bytes from 93.184.216.34: icmp_seq=1 time=12.3 ms\n"
        "64 bytes from 93.184.216.34: icmp_seq=2 time=11.1 ms\n",
        sent=4,
    )
    assert parsed["times_ms"] == [12.3, 11.1]
    assert parsed["loss_pct"] == 50.0


def test_parse_ping_output_empty():
    parsed = parse_ping_output("", sent=4)
    assert parsed["times_ms"] == []
    assert parsed["loss_pct"] == 100.0


def test_measure_tcp_latency_counts_failures_as_loss(monkeypatch):
    calls = {"n": 0}

    def fake_create_connection(addr, timeout=None):
        calls["n"] += 1
        if calls["n"] <= 2:
            return _FakeConn()
        raise OSError("refused")

    monkeypatch.setattr("isf.plugins.network.socket.create_connection", fake_create_connection)
    measured = measure_tcp_latency("93.184.216.34", samples=4)
    assert len(measured["times_ms"]) == 2
    assert measured["loss_pct"] == 50.0


def _fake_ping(monkeypatch, stdout, returncode=0):
    def fake_run(cmd, **kwargs):
        assert cmd[0] == "ping"
        return subprocess.CompletedProcess(args=cmd, returncode=returncode,
                                           stdout=stdout, stderr="")
    monkeypatch.setattr("isf.plugins.network.subprocess.run", fake_run)


def test_run_net_quality_excellent_via_ping(monkeypatch):
    _fake_ping(monkeypatch, LINUX_PING)
    result = run_net_quality(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["grade"] == "Excellent"
    assert result.extra["average_ms"] == 12.1
    assert result.extra["loss_pct"] == 0.0
    assert result.extra["method"] == "ICMP ping"
    assert "Excellent" in result.summary
    assert "0% loss" in result.summary
    labels = [row["label"] for row in result.rows]
    assert "Grade bands" in labels


def test_run_net_quality_icmp_blocked_falls_back_to_tcp(monkeypatch):
    _fake_ping(monkeypatch, "4 packets transmitted, 0 received, 100% packet loss", returncode=1)
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "93.184.216.34")
    monkeypatch.setattr(
        "isf.plugins.network.measure_tcp_latency",
        lambda ip, port=443, samples=4, timeout=3.0: {"times_ms": [45.0, 50.0], "loss_pct": 50.0},
    )
    result = run_net_quality(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["grade"] == "Poor"  # 50% loss is Poor whatever the latency
    assert result.extra["loss_pct"] == 50.0
    assert result.extra["method"].startswith("TCP connect to 93.184.216.34")


def test_run_net_quality_no_ping_binary_uses_tcp(monkeypatch):
    def fake_run(cmd, **kwargs):
        raise FileNotFoundError("no ping")

    monkeypatch.setattr("isf.plugins.network.subprocess.run", fake_run)
    monkeypatch.setattr("isf.plugins.network.resolve_host", lambda h, timeout=5: "93.184.216.34")
    monkeypatch.setattr(
        "isf.plugins.network.measure_tcp_latency",
        lambda ip, port=443, samples=4, timeout=3.0: {"times_ms": [20.0, 22.0, 21.0, 19.0], "loss_pct": 0.0},
    )
    result = run_net_quality(make_ctx(target="example.com"))
    assert result is not None
    assert result.extra["grade"] == "Excellent"
    assert result.extra["method"].startswith("TCP connect")
