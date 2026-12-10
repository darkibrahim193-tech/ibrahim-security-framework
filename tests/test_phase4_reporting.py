"""Tests for ISF v8.0.0 Phase 4 — Professional Reporting.

CVSS v3.1 formula against known FIRST example vectors, curated
CWE/CVSS catalog coverage and severity-band consistency, SARIF
2.1.0 structure, stdlib PDF generation, evidence hashing /
redaction / deduplication, and cross-format count consistency
from one mocked local-lab scan. No real target data anywhere.
"""

import hashlib
import json
import re
import zlib
from collections import Counter
from urllib.parse import urlparse

import pytest

from isf import __version__
from isf.core.cvss import base_score, parse_vector, severity_band
from isf.core.evidence import (build_evidence_bundle, evidence_hash,
                               redact_text, redact_value)
from isf.core.finding_catalog import CATALOG_KEYS, enrich_finding
from isf.core.report import (ToolResult, make_finding, normalize_finding,
                             render_html, render_json, render_pdf,
                             render_sarif, render_txt, save_report)
from isf.main import build_parser
from isf.plugins.advanced_web import analyze_api
from tests.conftest import FakeResponse

# ---------------------------------------------------------------------------
# CVSS v3.1 formula
# ---------------------------------------------------------------------------

KNOWN_VECTORS = {
    # FIRST CVSS v3.1 specification / calculator examples.
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H": 8.1,
    "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 6.8,
    "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H": 7.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
}


@pytest.mark.parametrize("vector,expected", sorted(KNOWN_VECTORS.items()))
def test_cvss_known_first_vectors(vector, expected):
    assert base_score(vector) == expected


@pytest.mark.parametrize("bad", [
    "", "AV:N/AC:L", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F",
])
def test_cvss_malformed_vector_rejected(bad):
    with pytest.raises(ValueError):
        parse_vector(bad)


def test_cvss_severity_bands():
    assert [severity_band(s) for s in (0, 0.1, 3.9, 4.0, 6.9, 7.0,
                                       8.9, 9.0, 10.0)] == [
        "none", "low", "low", "medium", "medium", "high", "high",
        "critical", "critical"]


# ---------------------------------------------------------------------------
# Catalog enrichment
# ---------------------------------------------------------------------------

def test_catalog_enrichment_fills_cwe_and_cvss():
    finding = make_finding(
        "Cross-account object access (IDOR/BOLA candidate)",
        severity="high", confidence=70, evidence="similar bodies",
        status="potential_candidate")
    assert finding["finding_type"] == "idor-cross-account"
    assert finding["cwe"] == "CWE-639"
    assert "User-Controlled Key" in finding["cwe_name"]
    assert finding["cwe_url"].endswith("/639.html")
    assert finding["cvss"]["version"] == "3.1"
    assert finding["cvss"]["severity_band"] == "high"
    assert finding["cvss"]["base_score"] == base_score(
        finding["cvss"]["vector"])
    assert finding["cvss_rationale"]


def test_unmapped_finding_gets_no_invented_score():
    finding = make_finding("Something entirely new", severity="medium")
    assert finding["finding_type"] == "unmapped"
    assert finding["cwe"] is None
    assert finding["cvss"] is None
    assert "no score assigned" in finding["cvss_note"]


def test_producer_cwe_wins_over_catalog():
    finding = make_finding("Open redirect via ?next=", severity="medium",
                           cwe="CWE-601", status="potential_candidate")
    assert finding["cwe"] == "CWE-601"
    assert finding["cvss"]["severity_band"] == "medium"


def test_severity_band_consistency_across_catalog():
    # Every catalog vector, at every severity it serves, must land
    # in the matching band — checked through the public enrich path.
    from isf.core.finding_catalog import _CATALOG
    for key, _pattern, _cwe, vectors, _why in _CATALOG:
        if isinstance(vectors, dict):
            severities = list(vectors)
        elif vectors:
            severities = [severity_band(base_score(vectors))]
        else:
            continue
        for severity in severities:
            finding = enrich_finding({
                "title": "x", "severity": severity,
                "finding_type": key, "cwe": None})
            assert finding["cvss"] is not None, (key, severity)
            assert finding["cvss"]["severity_band"] == severity, (
                key, severity, finding["cvss"])


def test_mismatched_severity_gets_null_cvss_with_note():
    finding = enrich_finding({
        "title": "Verified boot", "severity": "critical",
        "finding_type": "verified-boot", "cwe": None})
    assert finding["cvss"] is None
    assert finding["cwe"] == "CWE-347"
    assert "critical" in finding["cvss_note"]


def test_cve_candidate_carries_nvd_score_without_vector():
    finding = make_finding("CVE candidate CVE-2024-0001 for nginx",
                           severity="high", confidence=40,
                           status="potential_candidate",
                           cve_id="CVE-2024-0001", cvss_score=7.5)
    assert finding["cvss"]["base_score"] == 7.5
    assert finding["cvss"]["vector"] is None
    assert finding["cvss"]["source"] == "NVD"
    assert finding["cwe"] is None  # never guessed per-CVE


def test_header_findings_get_cwe_and_cvss():
    from isf.plugins.network import _finding
    for header, severity in (("HSTS", "medium"), ("CSP", "medium"),
                             ("X-Frame-Options", "low"),
                             ("X-Content-Type-Options", "low"),
                             ("Referrer-Policy", "low"),
                             ("Permissions-Policy", "low")):
        finding = _finding(header, "missing", "detail", "fix", 0, 10)
        assert finding["severity"] == severity
        assert finding["cwe"] and finding["cwe_name"]
        assert finding["cvss"]["severity_band"] == severity


def test_android_and_adb_titles_map():
    cases = [
        ("Exported content provider without permission protection",
         "high", "CWE-862"),
        ("Browsable deep link over cleartext HTTP", "medium", "CWE-319"),
        ("SMS access with internet access", "high", "CWE-359"),
        ("ADB over TCP", "high", "CWE-489"),
        ("Screen lock", "high", "CWE-1390"),
        ("Security patch level", "medium", "CWE-1104"),
    ]
    for title, severity, cwe in cases:
        finding = make_finding(title, severity=severity,
                               status="configuration")
        assert finding["cwe"] == cwe, title
        if title == "Security patch level":
            assert finding["cvss"] is None  # documented: no score
        else:
            assert finding["cvss"]["severity_band"] == severity, title


def test_normalize_legacy_sqli_finding_enriched():
    finding = normalize_finding({
        "parameter": "id", "test": "SQLi",
        "result": "POTENTIAL CANDIDATE", "severity": "Medium",
        "title": "Possible SQL injection in parameter 'id'",
        "status": "potential_candidate", "cwe": "CWE-89",
        "evidence": "DB error", "confidence": 70})
    assert finding["finding_type"] == "sql-injection-candidate"
    assert finding["cvss"]["severity_band"] == "medium"
    assert finding["parameter"] == "id"  # legacy keys preserved


# ---------------------------------------------------------------------------
# Evidence: redaction, hashing, dedup
# ---------------------------------------------------------------------------

def test_redaction_covers_secrets_and_serials():
    text = redact_text(
        "Cookie: session=TOPSECRET1\n"
        "Authorization: Bearer abcdef123456\n"
        "password=hunter2 token=xyz789 "
        "https://user:p4ssw0rd@lab.local/x?api_key=KEY123&ok=1 "
        "serial=ABC123456789 serial_masked=****6789 "
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepart")
    for secret in ("TOPSECRET1", "abcdef123456", "hunter2", "xyz789",
                   "p4ssw0rd", "KEY123", "ABC123456789",
                   "eyJhbGciOiJIUzI1NiJ9"):
        assert secret not in text
    assert "****6789" in text  # already-masked serial survives


def test_redact_value_secret_keys():
    data = redact_value({"token": "abc", "nested": {"password": "x"},
                         "note": "Cookie: session=zzz", "count": 3})
    assert data["token"] != "abc"
    assert data["nested"]["password"] != "x"
    assert "zzz" not in data["note"]
    assert data["count"] == 3


def test_evidence_bundle_hash_dedup_index():
    findings = [
        make_finding("Open redirect via ?a=", severity="medium",
                     evidence="same evidence", status="potential_candidate"),
        make_finding("Open redirect via ?b=", severity="medium",
                     evidence="same evidence", status="potential_candidate"),
        make_finding("DOM XSS signal: source and sink in the same script",
                     severity="medium",
                     evidence="Cookie: session=SECRET42 in script",
                     status="potential_candidate"),
    ]
    bundle = build_evidence_bundle(findings, "vuln-scan",
                                   "https://lab.local/")
    assert bundle["finding_count"] == 3
    assert bundle["unique_evidence_count"] == 2
    digest = evidence_hash("same evidence")
    assert bundle["index"][digest] == [0, 1]
    assert findings[0]["evidence_sha256"] == digest
    assert digest == hashlib.sha256(b"same evidence").hexdigest()
    blob = json.dumps(bundle)
    assert "SECRET42" not in blob
    entry = next(e for e in bundle["evidence"]
                 if e["sha256"] != digest)
    assert entry["redacted"] is True
    assert entry["captured_at"].endswith("UTC")
    assert entry["source"]["tool"] == "vuln-scan"


# ---------------------------------------------------------------------------
# Mocked local-lab scan -> all exporters, identical counts
# ---------------------------------------------------------------------------

def _lab_result() -> ToolResult:
    routes = {
        "/": (200, {"Content-Type": "application/json"},
              '{"status": "ok", "email": "a@lab.local"}'),
        "/api/openapi.json": (
            200, {"Content-Type": "application/json",
                  "X-Content-Type-Options": "nosniff"},
            '{"openapi": "3.0.0", "paths": {}}'),
        "/api/users": (200, {
            "Content-Type": "application/json",
            "Access-Control-Allow-Origin":
                "https://isf-cors-test.example",
            "Access-Control-Allow-Credentials": "true",
        }, '[{"id": 1, "email": "a@lab.local", '
           '"password": "lab-secret-value"}]'),
    }

    def get_fn(session, url, timeout, allow_private, headers):
        path = urlparse(url).path or "/"
        status, resp_headers, text = routes.get(
            path, (404, {}, "not found"))
        return FakeResponse(status_code=status, headers=resp_headers,
                            text=text, url=url)

    scan = analyze_api("https://lab.local", get_fn=get_fn)
    assert scan["findings"], "lab scan must produce findings"
    return ToolResult(
        "vuln-scan", "Website Vulnerability Scanner",
        "https://lab.local",
        [{"label": "Target", "value": "https://lab.local"}],
        "Local lab scan complete.", {"lab": True},
        findings=list(scan["findings"]))


def _pdf_text(pdf: bytes) -> str:
    chunks = []
    for match in re.finditer(rb"stream\n(.*?)endstream", pdf, re.S):
        try:
            chunks.append(zlib.decompress(match.group(1)).decode(
                "latin-1"))
        except zlib.error:
            continue
    text = "\n".join(chunks)
    return text.replace("\\(", "(").replace("\\)", ")")


def test_cross_format_count_consistency(tmp_path):
    result = _lab_result()
    prepared = result.prepared_findings()
    expected = Counter(f["severity"] for f in prepared)
    total = len(prepared)

    data = json.loads(render_json(result))
    assert Counter(f["severity"] for f in data["findings"]) == expected
    assert all("cvss" in f and "cwe" in f for f in data["findings"])
    assert "lab-secret-value" not in json.dumps(data)

    sarif = json.loads(render_sarif(result))
    results = sarif["runs"][0]["results"]
    assert len(results) == total
    assert Counter(r["properties"]["severity"]
                   for r in results) == expected

    txt = render_txt(result)
    assert txt.count("confidence ") >= total
    html = render_html(result)
    for finding in prepared:
        assert finding["title"] in txt
        assert finding["title"] in html

    pdf = render_pdf(result)
    assert pdf.startswith(b"%PDF-")
    text = _pdf_text(pdf)
    for severity, count in expected.items():
        assert "{}: {}".format(severity.capitalize(), count) in text
    assert "DARK IBRAHIM" in text
    assert "lab-secret-value" not in text

    bundle = result.evidence_bundle()
    assert bundle["finding_count"] == total
    assert "lab-secret-value" not in json.dumps(bundle)


def test_save_report_all_formats_and_bundle_alongside(tmp_path):
    result = _lab_result()
    paths = {}
    for fmt in ("json", "html", "txt", "pdf", "sarif", "evidence"):
        paths[fmt] = save_report(result, fmt, report_dir=tmp_path)
        assert paths[fmt].exists() and paths[fmt].stat().st_size > 0
    assert paths["pdf"].read_bytes().startswith(b"%PDF-")
    assert paths["evidence"].name.endswith(".evidence.json")
    bundles = list(tmp_path.glob("*.evidence.json"))
    assert bundles, "evidence bundle must sit alongside reports"
    bundle = json.loads(bundles[0].read_text(encoding="utf-8"))
    assert bundle["finding_count"] == len(result.findings)
    sarif = json.loads(paths["sarif"].read_text(encoding="utf-8"))
    assert sarif["version"] == "2.1.0"


# ---------------------------------------------------------------------------
# SARIF structure
# ---------------------------------------------------------------------------

def test_sarif_structure_and_cross_references():
    result = _lab_result()
    sarif = json.loads(render_sarif(result))
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"].endswith("sarif-2.1.0.json")
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "ISF"
    assert driver["version"] == __version__
    rule_ids = {rule["id"] for rule in driver["rules"]}
    assert rule_ids
    for rule in driver["rules"]:
        assert rule["shortDescription"]["text"]
        assert rule["help"]["text"]
        assert rule["defaultConfiguration"]["level"] in (
            "error", "warning", "note")
    for entry in run["results"]:
        assert entry["ruleId"] in rule_ids
        assert entry["level"] in ("error", "warning", "note")
        assert entry["message"]["text"]
        uri = entry["locations"][0]["physicalLocation"][
            "artifactLocation"]["uri"]
        assert uri.startswith("https://lab.local")
        fingerprint = entry["partialFingerprints"]["isfFindingHash"]
        assert re.fullmatch(r"[0-9a-f]{64}", fingerprint)
    # Rules carry CWE/CVSS properties where mapped.
    mapped = [r for r in driver["rules"]
              if r["properties"].get("cwe")]
    assert mapped
    assert any(r["properties"].get("security-severity")
               for r in mapped)


def test_sarif_candidate_labelling():
    result = ToolResult(
        "sqli-xss", "SQLi/XSS", "https://lab.local/search?q=1", [],
        "", {}, findings=[{
            "title": "Possible SQL injection in parameter 'q'",
            "severity": "medium", "confidence": 70,
            "evidence": "DB error", "status": "potential_candidate",
            "cwe": "CWE-89", "remediation": "Parameterise."}])
    sarif = json.loads(render_sarif(result))
    entry = sarif["runs"][0]["results"][0]
    assert entry["message"]["text"].startswith("POTENTIAL CANDIDATE")
    assert entry["properties"]["candidate"] is True
    assert entry["level"] == "warning"


# ---------------------------------------------------------------------------
# PDF generation
# ---------------------------------------------------------------------------

def test_pdf_multipage_unicode_and_long_evidence():
    findings = []
    for i in range(14):
        findings.append(make_finding(
            "Open redirect via ?p{}=".format(i), severity="medium",
            confidence=85, status="potential_candidate",
            evidence=("Unicode caf\u00e9 \u2603 (parens) \\ slash "
                      + "evidence-word " * 160),
            remediation="Allow-list redirect destinations."))
    result = ToolResult("open-redirect", "Open Redirect Checker",
                        "https://lab.local/", [], "Lab summary.", {},
                        findings=findings)
    pdf = render_pdf(result)
    assert pdf.startswith(b"%PDF-")
    assert pdf.rstrip().endswith(b"%%EOF")
    pages = len(re.findall(rb"/Type /Page[^s]", pdf))
    assert pages >= 2
    text = _pdf_text(pdf)
    assert "Executive Summary" in text
    assert "Medium: 14" in text
    assert "POTENTIAL CANDIDATE" in text
    assert "CWE-601" in text
    assert "CVSS v3.1: 6.1" in text
    assert "Page 1 of {}".format(pages) in text
    assert "truncated in PDF" in text
    assert "caf" in text  # unicode replaced cleanly, no crash


def test_pdf_no_findings():
    result = ToolResult("dns-lookup", "DNS Lookup", "lab.local",
                        [{"label": "A", "value": "127.0.0.1"}],
                        "Done.", {}, findings=[])
    pdf = render_pdf(result)
    assert pdf.startswith(b"%PDF-")
    assert "No findings" in _pdf_text(pdf)


# ---------------------------------------------------------------------------
# CLI / menu integration
# ---------------------------------------------------------------------------

def test_cli_report_flags_exist():
    parser = build_parser()
    args = parser.parse_args(
        ["--tool", "vuln-scan", "-t", "lab.local", "--authorize",
         "--pdf", "--sarif", "--evidence"])
    assert args.pdf and args.sarif and args.evidence


def test_catalog_keys_unique():
    assert len(CATALOG_KEYS) == len(set(CATALOG_KEYS))
    assert len(CATALOG_KEYS) >= 50
