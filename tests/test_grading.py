"""Tests for security-header grading (isf.plugins.network.grade_headers).

Pure logic only — no network calls.
"""

from isf.plugins.network import grade_headers

ALL_GOOD = {
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
    "Content-Security-Policy": "default-src 'self'",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
}


def test_all_headers_good_scores_100_grade_a():
    score, grade, findings = grade_headers(ALL_GOOD)
    assert score == 100
    assert grade == "A"
    assert all(f["status"] == "good" for f in findings)
    assert len(findings) == 6


def test_no_headers_scores_0_grade_f():
    score, grade, findings = grade_headers({})
    assert score == 0
    assert grade == "F"
    assert all(f["status"] == "missing" for f in findings)
    # Every missing header must carry a fix suggestion.
    assert all(f["fix"] for f in findings)


def test_header_names_are_case_insensitive():
    headers = {k.lower(): v for k, v in ALL_GOOD.items()}
    score, grade, _ = grade_headers(headers)
    assert score == 100
    assert grade == "A"


def test_weak_hsts_gets_half_points():
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "max-age=86400"
    score, grade, findings = grade_headers(headers)
    assert score == 90  # 100 - 10 (half of the 20 HSTS points)
    assert grade == "A"
    hsts = next(f for f in findings if f["header"] == "HSTS")
    assert hsts["status"] == "weak"


def test_bad_x_frame_options_is_weak():
    headers = dict(ALL_GOOD)
    headers["X-Frame-Options"] = "ALLOWALL"
    score, _, findings = grade_headers(headers)
    assert score == 85
    xfo = next(f for f in findings if f["header"] == "X-Frame-Options")
    assert xfo["status"] == "weak"


def test_sameorigin_is_accepted():
    headers = dict(ALL_GOOD)
    headers["X-Frame-Options"] = "SAMEORIGIN"
    score, grade, _ = grade_headers(headers)
    assert score == 100
    assert grade == "A"


def test_partial_headers_grade_d():
    headers = {
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
    }
    score, grade, _ = grade_headers(headers)
    assert score == 60  # 25 + 15 + 10 + 10
    assert grade == "D"


def test_empty_header_value_counts_as_missing():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = "   "
    _, _, findings = grade_headers(headers)
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "missing"
