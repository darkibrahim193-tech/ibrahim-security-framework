"""Tests for the IP lookup (isf/core/utils.py ip_api_lookup).

Provider order (MD's specification):
- PRIMARY: https://ipwho.is/{IP} — free, no key, HTTPS works, 1,000
  requests/day per client IP; over the limit HTTP 429 with Retry-After.
- FALLBACK: https://ip-api.com/json/{IP} first; on HTTP 403 retry ONCE
  over http://ip-api.com/json/{IP} — the ip-api.com free tier is
  HTTP-only (HTTPS is a paid Pro feature). Free limit 45 req/min.

Only public IPs are looked up; private/loopback/link-local/CGNAT/
reserved/multicast addresses are rejected before any request. All
network access is mocked — the live APIs are never hit.
"""

import socket

import pytest
import requests

from isf.core.utils import ip_api_lookup, ip_api_lookup_detailed


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """Fixed-host API calls now go through safe_fetch, which resolves
    and validates DNS before the (mocked) transport runs. Resolve
    every name to a public address so no live DNS is needed."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )


class _FakeIPResponse:
    """Minimal stand-in for a requests.Response for IP lookups."""

    def __init__(self, status_code=200, json_data=None, json_error=False,
                 headers=None):
        self.status_code = status_code
        self._json_data = json_data
        self._json_error = json_error
        self.headers = dict(headers or {})

    def json(self):
        if self._json_error:
            raise ValueError("No JSON object could be decoded")
        return self._json_data


class _FakeIPSession:
    """Session whose get() dispatches on the service in the URL."""

    def __init__(self, ipwhois=None, ipapi_https=None, ipapi_http=None):
        # Each value is either a _FakeIPResponse or an exception to raise.
        self._ipwhois = ipwhois
        self._ipapi_https = ipapi_https
        self._ipapi_http = ipapi_http
        self.calls = []

    def get(self, url, timeout=None, **kwargs):
        self.calls.append(url)
        if url.startswith("https://ipwho.is/"):
            outcome = self._ipwhois
        elif url.startswith("https://ip-api.com/"):
            outcome = self._ipapi_https
        elif url.startswith("http://ip-api.com/"):
            outcome = self._ipapi_http
        else:  # pragma: no cover - only the two lookup URLs are used
            raise AssertionError("unexpected URL: {}".format(url))
        if outcome is None:
            raise AssertionError("no outcome configured for {}".format(url))
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome


def _patch_session(monkeypatch, ipwhois=None, ipapi_https=None, ipapi_http=None):
    session = _FakeIPSession(
        ipwhois=ipwhois, ipapi_https=ipapi_https, ipapi_http=ipapi_http)
    monkeypatch.setattr(
        "isf.core.utils.get_session", lambda timeout=10, retries=1: session)
    return session


IPWHOIS_OK = {
    "ip": "8.8.8.8", "success": True, "type": "IPv4", "country": "United States",
    "country_code": "US", "region": "Virginia", "city": "Ashburn",
    "latitude": 39.03, "longitude": -77.5, "postal": "20149",
    "calling_code": "1",
    "timezone": {"id": "America/New_York", "abbr": "EST"},
    "connection": {"asn": 15169, "org": "Google LLC", "isp": "Google LLC",
                   "domain": "google.com"},
}

# MD's verified live ipwho.is data for 103.153.170.4 (2026-12-03):
# success=true, Bangladesh, Chittagong, ASN 137526, ISP Plusnet Inc,
# timezone Asia/Dhaka. (Live response spells the city "Chattogram".)
IPWHOIS_BD = {
    "ip": "103.153.170.4", "success": True, "type": "IPv4",
    "country": "Bangladesh", "country_code": "BD", "region": "Chittagong",
    "city": "Chattogram", "latitude": 22.3383752, "longitude": 91.8316837,
    "postal": "4000", "calling_code": "880",
    "timezone": {"id": "Asia/Dhaka", "abbr": "BST"},
    "connection": {"asn": 137526, "org": "Plusnet Inc", "isp": "Plusnet Inc",
                   "domain": "plusnet.com.bd"},
}

IP_API_OK = {
    "status": "success", "query": "8.8.8.8", "country": "United States",
    "countryCode": "US", "regionName": "Virginia", "city": "Ashburn",
    "zip": "20149", "timezone": "America/New_York", "isp": "Google LLC",
    "org": "Google LLC", "as": "AS15169 Google LLC",
    "lat": 39.03, "lon": -77.5,
}

IP_API_BD = {
    "status": "success", "query": "103.153.170.4", "country": "Bangladesh",
    "countryCode": "BD", "regionName": "Chittagong", "city": "Chittagong",
    "zip": "4000", "timezone": "Asia/Dhaka", "isp": "Plusnet Inc",
    "org": "Diginet", "as": "AS137526 Plusnet Inc",
    "lat": 22.3569, "lon": 91.7832,
}


def test_primary_ipwhois_success(monkeypatch):
    session = _patch_session(monkeypatch, ipwhois=_FakeIPResponse(200, IPWHOIS_OK))
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["error"] is None
    assert result["source"] == "ipwho.is"
    data = result["data"]
    assert data["country"] == "United States"
    assert data["regionName"] == "Virginia"
    assert data["city"] == "Ashburn"
    assert data["isp"] == "Google LLC"
    assert data["as"] == "AS15169"
    assert data["timezone"] == "America/New_York"
    assert data["lat"] == 39.03
    # Primary is HTTPS ipwho.is; the fallback is never called.
    assert session.calls == ["https://ipwho.is/8.8.8.8"]
    # The simple wrapper returns the same data.
    assert ip_api_lookup("8.8.8.8")["country"] == "United States"


def test_primary_ipwhois_bangladesh_103_153_170_4(monkeypatch):
    """103.153.170.4 via the primary (MD's verified live data)."""
    _patch_session(monkeypatch, ipwhois=_FakeIPResponse(200, IPWHOIS_BD))
    data = ip_api_lookup("103.153.170.4")
    assert data is not None
    assert data["country"] == "Bangladesh"
    assert data["regionName"] == "Chittagong"
    assert data["isp"] == "Plusnet Inc"
    assert data["as"] == "AS137526"
    assert data["timezone"] == "Asia/Dhaka"
    assert data["source"] == "ipwho.is"


def test_primary_429_then_fallback_success(monkeypatch):
    """Primary rate-limited (429 + Retry-After) -> fallback succeeds once."""
    session = _patch_session(
        monkeypatch,
        ipwhois=_FakeIPResponse(429, {}, headers={"Retry-After": "60"}),
        ipapi_https=_FakeIPResponse(200, IP_API_OK),
    )
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["error"] is None
    assert result["source"] == "ip-api.com"
    assert result["data"]["country"] == "United States"
    # Each provider tried once — no hammering.
    assert session.calls == [
        "https://ipwho.is/8.8.8.8", "https://ip-api.com/json/8.8.8.8"]


def test_fallback_403_then_http_success(monkeypatch):
    """Fallback HTTPS 403 (free tier is HTTP-only) -> one HTTP retry works."""
    session = _patch_session(
        monkeypatch,
        ipwhois=requests.exceptions.ConnectionError("connection reset"),
        ipapi_https=_FakeIPResponse(403, {"message": "SSL unavailable for this endpoint"}),
        ipapi_http=_FakeIPResponse(200, IP_API_BD),
    )
    result = ip_api_lookup_detailed("103.153.170.4")
    assert result["error"] is None
    assert result["source"] == "ip-api.com"
    data = result["data"]
    assert data["country"] == "Bangladesh"
    assert data["regionName"] == "Chittagong"
    assert data["city"] == "Chittagong"
    assert data["isp"] == "Plusnet Inc"
    assert data["org"] == "Diginet"
    assert data["as"] == "AS137526 Plusnet Inc"
    assert session.calls == [
        "https://ipwho.is/103.153.170.4",
        "https://ip-api.com/json/103.153.170.4",
        "http://ip-api.com/json/103.153.170.4",
    ]


def test_both_providers_fail(monkeypatch):
    _patch_session(
        monkeypatch,
        ipwhois=_FakeIPResponse(500, {}),
        ipapi_https=_FakeIPResponse(403, {}),
        ipapi_http=_FakeIPResponse(500, {}),
    )
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["source"] is None
    assert result["error"]["reason"] == "http"  # primary's reason
    assert "500" in result["error"]["detail"]
    assert "Fallback (ip-api.com)" in result["error"]["detail"]
    assert ip_api_lookup("8.8.8.8") is None


def test_rate_limited_both_providers(monkeypatch):
    """Both providers 429: report the Retry-After value and stop."""
    session = _patch_session(
        monkeypatch,
        ipwhois=_FakeIPResponse(429, {}, headers={"Retry-After": "120"}),
        ipapi_https=_FakeIPResponse(429, {}, headers={"Retry-After": "30"}),
    )
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["error"]["reason"] == "rate_limited"
    assert "Retry after 120s" in result["error"]["detail"]
    assert "try again" in result["error"]["detail"]
    # The HTTP retry is NOT attempted after a 429 (only after a 403).
    assert session.calls == [
        "https://ipwho.is/8.8.8.8", "https://ip-api.com/json/8.8.8.8"]


def test_connection_failure(monkeypatch):
    error = requests.exceptions.ConnectionError(
        "Failed to establish a new connection: [Errno 111] Connection refused")
    _patch_session(monkeypatch, ipwhois=error, ipapi_https=error, ipapi_http=error)
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["error"]["reason"] == "connection"
    assert "Could not connect" in result["error"]["detail"]


def test_dns_failure(monkeypatch):
    error = requests.exceptions.ConnectionError("Failed to establish a new connection")
    error.__cause__ = socket.gaierror(-2, "Name or service not known")
    _patch_session(monkeypatch, ipwhois=error, ipapi_https=error, ipapi_http=error)
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["error"]["reason"] == "dns"
    assert "DNS" in result["error"]["detail"]


def test_timeout(monkeypatch):
    error = requests.exceptions.Timeout("Read timed out")
    _patch_session(monkeypatch, ipwhois=error, ipapi_https=error, ipapi_http=error)
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["error"]["reason"] == "timeout"


def test_invalid_json(monkeypatch):
    _patch_session(
        monkeypatch,
        ipwhois=_FakeIPResponse(200, None, json_error=True),
        ipapi_https=_FakeIPResponse(200, None, json_error=True),
    )
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["error"]["reason"] == "invalid_json"


def test_success_false_with_provider_message(monkeypatch):
    _patch_session(
        monkeypatch,
        ipwhois=_FakeIPResponse(200, {"success": False, "message": "Invalid IP address"}),
        ipapi_https=_FakeIPResponse(200, {"status": "fail", "message": "reserved range"}),
    )
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["data"] is None
    assert result["error"]["reason"] == "api_fail"
    assert "Invalid IP address" in result["error"]["detail"]
    assert "reserved range" in result["error"]["detail"]


@pytest.mark.parametrize("ip,kind", [
    ("10.0.0.1", "private"),
    ("192.168.1.1", "private"),
    ("172.16.0.1", "private"),
    ("127.0.0.1", "loopback"),
    ("100.64.0.1", "shared (CGNAT)"),
    ("169.254.1.1", "link-local"),
    ("224.0.0.1", "multicast"),
    ("0.0.0.0", "unspecified"),
    ("240.0.0.1", "reserved"),
])
def test_non_public_ips_rejected_before_any_request(monkeypatch, ip, kind):
    """A private/local IP is never reported as a public geolocation result."""

    def boom(*args, **kwargs):
        raise AssertionError("get_session must not be called for " + ip)

    monkeypatch.setattr("isf.core.utils.get_session", boom)
    result = ip_api_lookup_detailed(ip)
    assert result["data"] is None
    assert result["error"]["reason"] == "not_public"
    assert kind in result["error"]["detail"]
    assert ip_api_lookup(ip) is None


def test_invalid_ip_never_fetches(monkeypatch):
    def boom(*args, **kwargs):
        raise AssertionError("get_session must not be called for an invalid IP")

    monkeypatch.setattr("isf.core.utils.get_session", boom)
    result = ip_api_lookup_detailed("999.1.1.1")
    assert result["data"] is None
    assert result["error"]["reason"] == "invalid_ip"
    assert ip_api_lookup("999.1.1.1") is None


def test_missing_fields_are_none_not_an_error(monkeypatch):
    """A success reply with missing fields is still a success — the
    display layer shows 'not available' for them."""
    _patch_session(
        monkeypatch,
        ipwhois=_FakeIPResponse(200, {"success": True, "ip": "8.8.8.8",
                                      "country": "United States"}),
    )
    result = ip_api_lookup_detailed("8.8.8.8")
    assert result["error"] is None
    assert result["data"]["country"] == "United States"
    assert result["data"]["city"] is None
    assert result["data"]["isp"] is None


def test_free_tier_reply_omits_hosting_proxy_keys(monkeypatch):
    """The VPN check distinguishes 'field absent' from 'field false',
    so the normalizer must not invent hosting/proxy keys."""
    _patch_session(
        monkeypatch,
        ipwhois=requests.exceptions.ConnectionError("down"),
        ipapi_https=_FakeIPResponse(200, IP_API_OK),
    )
    data = ip_api_lookup("8.8.8.8")
    assert "hosting" not in data
    assert "proxy" not in data
    # When the service does return them, they are kept.
    payload = dict(IP_API_OK, hosting=True, proxy=False)
    _patch_session(
        monkeypatch,
        ipwhois=requests.exceptions.ConnectionError("down"),
        ipapi_https=_FakeIPResponse(200, payload),
    )
    data = ip_api_lookup("8.8.8.8")
    assert data["hosting"] is True
    assert data["proxy"] is False
