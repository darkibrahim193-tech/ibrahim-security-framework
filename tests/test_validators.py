"""Tests for the shared validators in isf.core.utils.

Pure logic only — no network calls.
"""

import pytest

from isf.core.utils import (
    TOP_100_PORTS,
    TOP_1000_PORTS,
    is_valid_host,
    normalize_domain,
    normalize_url,
    parse_port_range,
    service_name,
    validate_host,
)


class TestHostValidation:
    def test_valid_hostnames_and_ips(self):
        assert is_valid_host("example.com") is True
        assert is_valid_host("sub.example.com") is True
        assert is_valid_host("192.168.1.1") is True
        assert is_valid_host("localhost") is True

    def test_rejects_leading_dash(self):
        # A leading "-" could turn the target into a ping flag.
        assert is_valid_host("-c") is False
        assert is_valid_host("--help") is False
        with pytest.raises(ValueError):
            validate_host("-c 4 example.com")

    def test_rejects_shell_characters(self):
        for bad in (
            "example.com; rm -rf /",
            "example.com | cat /etc/passwd",
            "example.com && whoami",
            "example.com $(whoami)",
            "example.com `whoami`",
            "example.com > /tmp/x",
            "example.com' OR '1'='1",
            'example.com"',
            "example.com (test)",
            "example.com {test}",
            "example.com\n127.0.0.1",
        ):
            assert is_valid_host(bad) is False, bad

    def test_rejects_empty_and_spaces(self):
        assert is_valid_host("") is False
        assert is_valid_host("   ") is False
        assert is_valid_host("exa mple.com") is False

    def test_validate_host_returns_cleaned(self):
        assert validate_host("  example.com  ") == "example.com"

    def test_validate_host_rejects_non_string(self):
        with pytest.raises(ValueError):
            validate_host(None)  # type: ignore[arg-type]


class TestPortRangeParser:
    def test_single_port(self):
        assert parse_port_range("80") == [80]

    def test_comma_list(self):
        assert parse_port_range("22,80,443") == [22, 80, 443]

    def test_range(self):
        assert parse_port_range("1-5") == [1, 2, 3, 4, 5]

    def test_mixed_and_deduped(self):
        assert parse_port_range("80,22,80,8000-8002") == [22, 80, 8000, 8001, 8002]

    def test_full_1000_range(self):
        ports = parse_port_range("1-1000")
        assert len(ports) == 1000
        assert ports[0] == 1 and ports[-1] == 1000

    def test_rejects_out_of_range(self):
        with pytest.raises(ValueError):
            parse_port_range("0")
        with pytest.raises(ValueError):
            parse_port_range("70000")
        with pytest.raises(ValueError):
            parse_port_range("1-70000")

    def test_rejects_reversed_range(self):
        with pytest.raises(ValueError):
            parse_port_range("100-1")

    def test_rejects_garbage(self):
        with pytest.raises(ValueError):
            parse_port_range("abc")
        with pytest.raises(ValueError):
            parse_port_range("")
        with pytest.raises(ValueError):
            parse_port_range("80-")


class TestUrlAndDomain:
    def test_normalize_url_adds_https(self):
        assert normalize_url("example.com") == "https://example.com"

    def test_normalize_url_keeps_scheme(self):
        assert normalize_url("http://example.com") == "http://example.com"

    def test_normalize_url_empty(self):
        assert normalize_url("") is None
        assert normalize_url("   ") is None

    def test_normalize_domain(self):
        assert normalize_domain("https://Example.COM:443/path") == "example.com"
        assert normalize_domain("example.com.") == "example.com"


class TestPortTables:
    def test_top100_has_100_ports(self):
        assert len(TOP_100_PORTS) == 100
        assert len(set(TOP_100_PORTS)) == 100
        assert all(1 <= p <= 65535 for p in TOP_100_PORTS)

    def test_top1000_has_1000_ports(self):
        assert len(TOP_1000_PORTS) == 1000
        assert len(set(TOP_1000_PORTS)) == 1000

    def test_service_names(self):
        assert service_name(80) == "HTTP"
        assert service_name(443) == "HTTPS"
        assert service_name(22) == "SSH"
        assert service_name(9999) == "unknown"
