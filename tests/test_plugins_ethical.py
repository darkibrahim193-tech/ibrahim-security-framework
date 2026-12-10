"""Tests for the v7.9.0 ethical power tools (isf/plugins/ethical_tools.py).

No live network calls: NVD, target fetches and username checks are
all mocked. The EXIF tests build real JPEG/PNG bytes with Pillow.
"""

import hashlib
import io
from fractions import Fraction

import pytest
from PIL import Image
from PIL.ExifTags import IFD
from PIL.PngImagePlugin import PngInfo

from isf.plugins import get_plugin, get_plugins
from isf.plugins.ethical_tools import (
    audit_hash,
    build_dorks,
    calculate_score,
    check_username_platform,
    detect_sqli_errors,
    detect_technologies,
    dms_to_decimal,
    estimate_strength,
    is_outdated,
    parse_exif_bytes,
    parse_nvd,
    probe_sqli_xss,
    reflection_found,
    run_dorking,
    run_exif,
    run_pass_audit,
    run_username_osint,
    run_vuln_scan,
    scan_vuln,
)
from tests.conftest import FakeResponse, make_ctx


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch):
    """Fixed-host API calls now go through safe_fetch, which resolves
    and validates DNS before the (mocked) transport runs. Resolve
    every name to a public address so no live DNS is needed."""
    monkeypatch.setattr(
        "isf.core.utils.resolve_hostname_detailed",
        lambda host, timeout=5.0: (["93.184.216.34"], ""),
    )


# ---------------------------------------------------------------------------
# 33. Website Vulnerability Scanner
# ---------------------------------------------------------------------------

def test_detect_technologies_wordpress_and_jquery():
    html = (
        '<meta name="generator" content="WordPress 6.4.2">'
        '<script src="/wp-content/themes/x/jquery-3.6.0.min.js"></script>'
    )
    found = detect_technologies({"Server": "nginx/1.18.0"}, html)
    by_name = {t["name"]: t for t in found}
    assert by_name["WordPress"]["version"] == "6.4.2"
    assert by_name["jQuery"]["version"] == "3.6.0"
    assert by_name["nginx"]["version"] == "1.18.0"
    assert is_outdated(by_name["jQuery"]) is True
    assert is_outdated(by_name["WordPress"]) is False


def test_parse_nvd_prefers_cvss31():
    data = {"vulnerabilities": [{
        "cve": {
            "id": "CVE-2023-1234",
            "descriptions": [{"lang": "en", "value": "A test flaw."}],
            "metrics": {"cvssMetricV31": [{"cvssData": {
                "baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        },
    }]}
    cves = parse_nvd(data)
    assert cves == [{"id": "CVE-2023-1234", "score": 9.8,
                     "severity": "CRITICAL", "description": "A test flaw."}]
    assert parse_nvd({}) == []
    assert parse_nvd({"vulnerabilities": [{"cve": {}}]}) == []


def test_calculate_score_grades():
    score, grade, verdict, _ = calculate_score([], 0, [])
    assert (score, grade, verdict) == (100, "A+", "SAFE")
    cves = [{"id": "CVE-1", "score": 9.8, "severity": "CRITICAL", "description": ""}]
    score, grade, verdict, deductions = calculate_score(cves, 1, [{"points": 4}])
    assert score == 100 - 40 - 8 - 4
    assert grade == "F"
    assert deductions


def test_scan_vuln_with_mocked_fetch_and_nvd(monkeypatch):
    html = '<script src="/js/jquery-3.6.0.min.js"></script>'
    fake = FakeResponse(
        status_code=200,
        headers={"Server": "nginx/1.18.0"},
        text=html, url="https://example.com/",
    )
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.safe_fetch", lambda *a, **k: fake)
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.query_nvd",
        lambda session, name, version: (
            [{"id": "CVE-2020-11022", "score": 6.1, "severity": "MEDIUM",
              "description": "jQuery XSS."}], "ok"))
    result = scan_vuln("https://example.com", nvd_delay=0)
    assert result["status"] == "ok"
    assert result["score"] < 100
    assert any(c["id"] == "CVE-2020-11022" for c in result["cves"])
    assert result["cve_status"]["jQuery 3.6.0"] == "ok"
    assert result["cve_status"]["nginx 1.18.0"] == "ok"


def test_scan_vuln_nvd_uses_no_retry_session(monkeypatch):
    """NVD queries must use a no-retry session: a rate-limited NVD
    (HTTP 429) would otherwise stall the scan for minutes while
    urllib3 retries. The fetch session keeps its retries."""
    calls = []

    class _DummySession:
        def close(self):
            pass

    def fake_get_session(*args, **kwargs):
        calls.append(kwargs)
        return _DummySession()

    monkeypatch.setattr("isf.plugins.ethical_tools.get_session", fake_get_session)
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.safe_fetch",
        lambda *a, **k: FakeResponse(200, {"Server": "nginx/1.18.0"},
                                     '<script src="/js/jquery-3.6.0.min.js"></script>',
                                     url="https://example.com/"))
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.query_nvd",
        lambda session, name, version: ([], "no-results"))
    result = scan_vuln("https://example.com", nvd_delay=0)
    assert result["status"] == "ok"
    assert any(call.get("retries") == 0 for call in calls), calls


def test_scan_vuln_blocked_target(monkeypatch):
    from isf.core.utils import SSRFBlockedError

    def blocked(*a, **k):
        raise SSRFBlockedError("Blocked.")

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", blocked)
    result = scan_vuln("http://127.0.0.1/", nvd_delay=0)
    assert result["status"] == "blocked"
    assert result["cves"] == []


def test_run_vuln_scan_cli_smoke(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.scan_vuln",
        lambda url, **kwargs: {"status": "ok", "final_url": url, "http_status": 200,
                     "score": 88, "grade": "A", "verdict": "SAFE",
                     "technologies": [], "cves": [], "headers": [],
                     "deductions": [], "cve_status": {}})
    result = run_vuln_scan(make_ctx(target="https://example.com"))
    assert result is not None
    assert "88/100" in str(result.rows)


# ---------------------------------------------------------------------------
# 34. Google Dorking Query Builder
# ---------------------------------------------------------------------------

def test_build_dorks_without_keyword():
    dorks = build_dorks("example.com")
    queries = [d["query"] for d in dorks]
    assert "site:example.com filetype:pdf" in queries
    assert "site:example.com inurl:admin OR inurl:login" in queries
    assert not any("{keyword}" in q for q in queries)
    assert all(d["url"].startswith("https://www.google.com/search?q=") for d in dorks)


def test_build_dorks_with_keyword():
    dorks = build_dorks("https://Example.com/", "admin")
    queries = [d["query"] for d in dorks]
    assert 'site:example.com "admin"' in queries
    assert "site:example.com inurl:admin" in queries


def test_run_dorking():
    result = run_dorking(make_ctx(target="example.com", options={"keyword": "login"}))
    assert result is not None
    assert result.extra["dorks"] >= 7
    assert "example.com" in result.summary


def test_run_dorking_rejects_bad_keyword():
    result = run_dorking(make_ctx(target="example.com", options={"keyword": 'a"b'}))
    assert result is None


# ---------------------------------------------------------------------------
# 35. Image EXIF Analyzer
# ---------------------------------------------------------------------------

def _make_jpeg_with_exif(tmp_path):
    img = Image.new("RGB", (10, 10), color="red")
    exif = Image.Exif()
    exif[0x010F] = "TestMake"
    exif[0x0110] = "TestModel"
    exif[0x9003] = "2026:01:02 03:04:05"
    gps = {1: "N", 2: (Fraction(23), Fraction(34), Fraction(0)),
           3: "E", 4: (Fraction(90), Fraction(0), Fraction(0)),
           5: 0, 6: Fraction(100)}
    exif[IFD.GPSInfo] = gps
    path = tmp_path / "photo.jpg"
    img.save(path, format="JPEG", exif=exif)
    return path


def test_dms_to_decimal():
    assert dms_to_decimal([(23, 1), (34, 1), (0, 1)], "N") == 23.566667
    assert dms_to_decimal([(90, 1), (0, 1), (0, 1)], "W") == -90.0
    assert dms_to_decimal(None, "N") is None
    assert dms_to_decimal([(1, 1)], "N") is None


def test_parse_exif_bytes_real_jpeg(tmp_path):
    path = _make_jpeg_with_exif(tmp_path)
    result = parse_exif_bytes(path.read_bytes())
    assert result["format"] == "JPEG"
    assert result["exif"]["Camera Make"] == "TestMake"
    assert result["exif"]["Date & Time Original"] == "2026:01:02 03:04:05"
    assert result["latitude"] == 23.566667
    assert result["longitude"] == 90.0


def test_parse_exif_bytes_no_metadata(tmp_path):
    img = Image.new("RGB", (8, 8), color="blue")
    path = tmp_path / "plain.jpg"
    img.save(path, format="JPEG")
    result = parse_exif_bytes(path.read_bytes())
    assert result["exif"] == {}
    assert result["latitude"] is None
    assert parse_exif_bytes(b"not an image")["format"] == "unknown"
    assert parse_exif_bytes(b"")["exif"] == {}


def test_parse_exif_bytes_png_text(tmp_path):
    img = Image.new("RGB", (8, 8), color="green")
    info = PngInfo()
    info.add_text("Software", "TestSoft")
    path = tmp_path / "plain.png"
    img.save(path, format="PNG", pnginfo=info)
    result = parse_exif_bytes(path.read_bytes())
    assert result["format"] == "PNG"
    assert result["text_chunks"]["Software"] == "TestSoft"


def test_run_exif_warns_about_gps(tmp_path):
    path = _make_jpeg_with_exif(tmp_path)
    result = run_exif(make_ctx(options={"file": str(path)}))
    assert result is not None
    assert result.extra["gps"] is True
    assert result.extra["risk"] >= 40
    assert any("GPS data is sensitive" in str(r["value"]) for r in result.rows)


def test_run_exif_missing_file():
    assert run_exif(make_ctx(options={"file": "/no/such/photo.jpg"})) is None


# ---------------------------------------------------------------------------
# 36. Instagram & Username OSINT
# ---------------------------------------------------------------------------

class _FakeSession:
    """Fake session: GitHub found, GitLab not found, Instagram blocked."""

    def get(self, url, timeout=None, allow_redirects=True, **kwargs):
        if "api.github.com" in url:
            return FakeResponse(status_code=200, json_data={"login": "octocat"})
        if "gitlab.com" in url:
            return FakeResponse(status_code=404)
        if "instagram.com" in url:
            return FakeResponse(status_code=403)
        return FakeResponse(status_code=404)


def test_check_username_platform_statuses():
    session = _FakeSession()
    assert check_username_platform(
        session, "GitHub", "https://api.github.com/users/octocat", "api")[0] == "found"
    assert check_username_platform(
        session, "GitLab", "https://gitlab.com/octocat", "page")[0] == "not found"
    assert check_username_platform(
        session, "Instagram", "https://www.instagram.com/octocat/", "page")[0] == "blocked"


def test_run_username_osint(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.get_session", lambda timeout=10, **kwargs: _FakeSession())
    result = run_username_osint(make_ctx(target="octocat"))
    assert result is not None
    assert result.extra["found"] >= 1
    assert result.extra["blocked"] >= 1
    assert any("Instagram" in str(r["label"]) for r in result.rows)


def test_run_username_osint_uses_no_retry_session(monkeypatch):
    """A hanging or rate-limiting platform must fail fast (no retries),
    or a 7-platform check can stall for minutes. The session used for
    the platform checks is built with retries=0."""
    calls = []

    def fake_get_session(timeout=10, **kwargs):
        calls.append(kwargs)
        return _FakeSession()

    monkeypatch.setattr("isf.plugins.ethical_tools.get_session", fake_get_session)
    result = run_username_osint(make_ctx(target="octocat"))
    assert result is not None
    assert any(call.get("retries") == 0 for call in calls), calls


def test_run_username_osint_rejects_bad_username():
    assert run_username_osint(make_ctx(target="bad user!")) is None
    assert run_username_osint(make_ctx(target="")) is None


# ---------------------------------------------------------------------------
# 37. SQLi / XSS Checker
# ---------------------------------------------------------------------------

def test_detect_sqli_errors():
    assert detect_sqli_errors("You have an error in your SQL syntax near 'x'") == ["MySQL syntax error"]
    assert detect_sqli_errors("hello world") == []
    assert "PostgreSQL error" in detect_sqli_errors("PG::SyntaxError at line 1")


def test_reflection_found():
    assert reflection_found("hello isfxss7d3 <script>alert(1)</script>") is True
    assert reflection_found("hello isfxss7d3 &lt;script&gt;") is False
    assert reflection_found("hello world") is False


def test_probe_sqli_xss_candidates(monkeypatch):
    def fake_fetch(session, url, timeout=None, allow_private=False):
        if "%27" in url or "'" in url:
            return FakeResponse(
                status_code=200, text="You have an error in your SQL syntax", url=url)
        if "isfxss7d3" in url:
            return FakeResponse(
                status_code=200, text="reflected isfxss7d3 <script>alert(1)</script>", url=url)
        return FakeResponse(status_code=200, text="hello world", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", fake_fetch)
    result = probe_sqli_xss("https://example.com/search?q=test", mode="both", timeout=5)
    assert result["error"] == ""
    kinds = {(f["parameter"], f["test"]) for f in result["findings"]}
    assert ("q", "SQLi") in kinds
    assert ("q", "XSS") in kinds


def test_probe_sqli_xss_clean_site(monkeypatch):
    monkeypatch.setattr(
        "isf.plugins.ethical_tools.safe_fetch",
        lambda *a, **k: FakeResponse(status_code=200, text="hello world", url="https://example.com/"))
    result = probe_sqli_xss("https://example.com/search?q=test", mode="both", timeout=5)
    assert result["findings"] == []


def test_probe_sqli_xss_no_params_gets_q(monkeypatch):
    seen = []
    def fake_fetch(session, url, timeout=None, allow_private=False):
        seen.append(url)
        return FakeResponse(status_code=200, text="hello", url=url)

    monkeypatch.setattr("isf.plugins.ethical_tools.safe_fetch", fake_fetch)
    result = probe_sqli_xss("https://example.com/page", mode="xss", timeout=5)
    assert result["params"] == ["q"]
    assert any("q=" in u for u in seen)


# ---------------------------------------------------------------------------
# 38. Password Strength & Hash Audit
# ---------------------------------------------------------------------------

def test_estimate_strength_weak_and_strong():
    weak = estimate_strength("password")
    assert weak["verdict"] == "VERY WEAK"
    assert weak["score"] < 40
    assert weak["issues"]
    strong = estimate_strength("Tr0ub4dor&3xK9!mQz")
    assert strong["verdict"] == "STRONG"
    assert strong["score"] >= 80
    assert strong["entropy"] > 100
    assert estimate_strength("")["score"] == 0
    assert estimate_strength("abc")["length"] == 3


def test_audit_hash_common_md5():
    md5_password = hashlib.md5(b"password").hexdigest()
    audit = audit_hash(md5_password)
    assert "MD5" in audit["types"]
    assert audit["common_match"] == "password"
    assert "MD5" in audit["weak"]


def test_audit_hash_no_match():
    audit = audit_hash(hashlib.sha256(b"a-very-random-value-9f3k2").hexdigest())
    assert audit["common_match"] is None
    assert "SHA-256" in audit["types"]


def test_audit_hash_unknown():
    audit = audit_hash("not-a-hash")
    assert audit["types"] == []
    assert audit["common_match"] is None


def test_run_pass_audit_password_masks_value():
    password = "Tr0ub4dor&3xK9!mQz"
    result = run_pass_audit(make_ctx(options={"text": password}))
    assert result is not None
    assert password not in str(result.rows)
    assert "STRONG" in result.summary


def test_run_pass_audit_hash():
    md5_password = hashlib.md5(b"123456").hexdigest()
    result = run_pass_audit(make_ctx(options={"hash": md5_password}))
    assert result is not None
    assert "common password found" in result.summary


def test_run_pass_audit_nothing_given():
    assert run_pass_audit(make_ctx(options={})) is None


# ---------------------------------------------------------------------------
# Registry / menu for the six new tools
# ---------------------------------------------------------------------------

def test_ethical_tools_registered_in_order():
    slugs = [p.slug for p in get_plugins()]
    assert len(slugs) == 60
    # The v7.9.0 tools sit inside their own categories in number
    # order, so the menu reads 01-60 sequentially by category.
    assert slugs.index("vuln-scan") == 22
    assert slugs.index("dorking") == 12
    assert slugs.index("exif-analyze") == 13
    assert slugs.index("username-osint") == 14
    assert slugs.index("sqli-xss") == 23
    assert slugs.index("pass-audit") == 31
    assert slugs.index("dns-timing") == 4
    assert slugs.index("ip-version") == 5
    assert slugs.index("net-quality") == 6
    assert slugs.index("quarantine") == 40
    # Numbers: OSINT tools sit in the OSINT box, Web tools in Web.
    by_slug = {p.slug: p for p in get_plugins()}
    assert by_slug["vuln-scan"].category == "Web Utilities"
    assert by_slug["dorking"].category == "OSINT"
    assert by_slug["exif-analyze"].category == "OSINT"
    assert by_slug["username-osint"].category == "OSINT"
    assert by_slug["sqli-xss"].category == "Web Utilities"
    assert by_slug["pass-audit"].category == "Security Utilities"
    for slug in ("vuln-scan", "dorking", "exif-analyze",
                 "username-osint", "sqli-xss", "pass-audit"):
        assert get_plugin(slug) is not None


def test_menu_numbers_sequential_by_category(capsys):
    from isf.main import show_menu

    number_map = show_menu(get_plugins(), {"accent": "red"})
    assert len(number_map) == 60
    assert number_map["05"].slug == "dns-timing"
    assert number_map["06"].slug == "ip-version"
    assert number_map["07"].slug == "net-quality"
    assert number_map["13"].slug == "dorking"
    assert number_map["14"].slug == "exif-analyze"
    assert number_map["15"].slug == "username-osint"
    assert number_map["23"].slug == "vuln-scan"
    assert number_map["24"].slug == "sqli-xss"
    assert number_map["32"].slug == "pass-audit"
    assert number_map["01"].slug == "ip-ping"
    assert number_map["41"].slug == "quarantine"
    out = capsys.readouterr().out
    assert out.count("┏") == 8  # 8 category boxes incl. Advanced Information Gathering
    for name in ("Website Vulnerability Scanner", "Google Dorking Query Builder",
                 "Image EXIF Analyzer", "Instagram & Username OSINT",
                 "SQLi / XSS Checker", "Password Strength & Hash Audit"):
        assert name in out
