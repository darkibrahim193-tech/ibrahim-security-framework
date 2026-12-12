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
    # 6 header findings + 1 separate HSTS Preload finding (0 points).
    assert len(findings) == 7
    header_findings = [f for f in findings if f["header"] != "HSTS Preload"]
    assert all(f["status"] == "good" for f in header_findings)
    preload = next(f for f in findings if f["header"] == "HSTS Preload")
    # ALL_GOOD has no preload directive: preload is optional and
    # informational only, never a missing-header finding.
    assert preload["status"] == "optional"
    assert preload["points"] == 0


def test_no_headers_scores_0_grade_f():
    score, grade, findings = grade_headers({})
    assert score == 0
    assert grade == "F"
    header_findings = [f for f in findings
                       if f["header"] != "HSTS Preload"]
    assert all(f["status"] == "missing" for f in header_findings)
    # Every missing header must carry a fix suggestion.
    assert all(f["fix"] for f in header_findings)


def test_header_names_are_case_insensitive():
    headers = {k.lower(): v for k, v in ALL_GOOD.items()}
    score, grade, _ = grade_headers(headers)
    assert score == 100
    assert grade == "A"


def test_short_hsts_max_age_scores_10_of_25():
    """A 1-day max-age is weak: HSTS earns 10 of 25 points (-15)."""
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "max-age=86400"
    score, grade, findings = grade_headers(headers)
    assert score == 85  # 100 - 15 (HSTS is worth 25, earns 10)
    assert grade == "B"
    hsts = next(f for f in findings if f["header"] == "HSTS")
    assert hsts["status"] == "weak"
    assert hsts["points"] == 10
    assert "under 6 months" in hsts["detail"]


def test_bad_x_frame_options_is_invalid():
    """An unrecognised X-Frame-Options value is invalid, not just weak."""
    headers = dict(ALL_GOOD)
    headers["X-Frame-Options"] = "ALLOWALL"
    score, _, findings = grade_headers(headers)
    assert score == 85  # 100 - 15 (XFO earns 0)
    xfo = next(f for f in findings if f["header"] == "X-Frame-Options")
    assert xfo["status"] == "invalid"
    assert xfo["points"] == 0
    assert xfo["deduction"]  # every deduction must be explained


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
    assert score == 65  # CSP 30 + XFO 15 + XCTO 10 + RP 10
    assert grade == "D"


def test_empty_header_value_counts_as_missing():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = "   "
    _, _, findings = grade_headers(headers)
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "missing"


# --- New scoring model (v7.9.0) --------------------------------------------


def test_optional_headers_missing_is_not_f():
    """Missing only the optional headers still scores 70 (Grade C), not F."""
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
    }
    score, grade, findings = grade_headers(headers)
    assert score == 70  # 25 + 30 + 15
    assert grade == "C"
    for name in ("X-Content-Type-Options", "Referrer-Policy", "Permissions-Policy"):
        finding = next(f for f in findings if f["header"] == name)
        assert finding["status"] == "missing"


def test_grade_boundaries():
    """Grade bands: A >= 90, B >= 80, C >= 70, D >= 60, F < 60."""
    # 90 -> A: all good except Referrer-Policy missing (-10).
    headers = dict(ALL_GOOD)
    del headers["Referrer-Policy"]
    score, grade, _ = grade_headers(headers)
    assert (score, grade) == (90, "A")
    # 80 -> B: XCTO + Referrer-Policy missing (-20).
    headers = dict(ALL_GOOD)
    del headers["X-Content-Type-Options"]
    del headers["Referrer-Policy"]
    score, grade, _ = grade_headers(headers)
    assert (score, grade) == (80, "B")
    # 70 -> C: all three optional headers missing (-30).
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'",
        "X-Frame-Options": "DENY",
    }
    score, grade, _ = grade_headers(headers)
    assert (score, grade) == (70, "C")
    # 60 -> D: HSTS 25 + CSP with unsafe-inline 20 + XFO 15.
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'",
        "X-Frame-Options": "DENY",
    }
    score, grade, _ = grade_headers(headers)
    assert (score, grade) == (60, "D")
    # 55 -> F: HSTS 25 + CSP with wildcard 15 + XFO 15.
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src *",
        "X-Frame-Options": "DENY",
    }
    score, grade, _ = grade_headers(headers)
    assert (score, grade) == (55, "F")


def test_csp_unsafe_eval_scores_10():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-eval'"
    score, _, findings = grade_headers(headers)
    assert score == 80  # CSP earns 10 of 30
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "weak"
    assert csp["points"] == 10
    assert "unsafe-eval" in csp["detail"]


def test_csp_unsafe_inline_scores_20():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'"
    score, _, findings = grade_headers(headers)
    assert score == 90  # CSP earns 20 of 30
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "weak"
    assert csp["points"] == 20
    assert "unsafe-inline" in csp["detail"]


def test_csp_strong_policy_scores_full():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'self'"
    )
    score, grade, findings = grade_headers(headers)
    assert score == 100
    assert grade == "A"
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "good"


def test_csp_without_default_or_script_src_is_weak():
    headers = dict(ALL_GOOD)
    headers["Content-Security-Policy"] = "img-src 'self'"
    score, _, findings = grade_headers(headers)
    assert score == 80  # CSP earns 10 of 30
    csp = next(f for f in findings if f["header"] == "CSP")
    assert csp["status"] == "weak"
    assert "no default-src" in csp["detail"]


def test_hsts_preload_is_a_separate_finding():
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains; preload"
    score, grade, findings = grade_headers(headers)
    assert score == 100  # preload adds no points
    assert grade == "A"
    preload = next(f for f in findings if f["header"] == "HSTS Preload")
    assert preload["status"] == "good"
    assert preload["points"] == 0


def test_hsts_on_plain_http_is_not_applicable():
    """On plain HTTP, HSTS is n/a (not missing) — browsers ignore it there."""
    score, grade, findings = grade_headers(ALL_GOOD, is_https=False)
    # HSTS is n/a on plain HTTP: excluded from the denominator
    # and scaled, so a perfect applicable set scores 100.
    assert score == 100
    assert grade == "A"
    hsts = next(f for f in findings if f["header"] == "HSTS")
    assert hsts["status"] == "n/a"
    assert hsts["points"] == 0
    preload = next(f for f in findings if f["header"] == "HSTS Preload")
    assert preload["status"] == "n/a"


def test_xfo_not_applicable_when_csp_frame_ancestors():
    """CSP frame-ancestors already controls framing, so a missing XFO
    is not applicable — the site is not penalised twice."""
    headers = {
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
    }
    score, grade, findings = grade_headers(headers)
    # XFO is n/a (frame-ancestors covers it): excluded and
    # scaled, so this perfect applicable set scores 100.
    assert score == 100
    assert grade == "A"
    xfo = next(f for f in findings if f["header"] == "X-Frame-Options")
    assert xfo["status"] == "n/a"


def test_malformed_header_values_are_invalid():
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "garbage"
    headers["X-Frame-Options"] = "ALLOWALL"
    headers["X-Content-Type-Options"] = "sniff"
    headers["Referrer-Policy"] = "bogus-policy"
    headers["Permissions-Policy"] = "garbage-no-equals"
    score, _, findings = grade_headers(headers)
    # HSTS 0 + CSP 30 + XFO 0 + XCTO 0 + RP 0 + PP 0 = 30.
    assert score == 30
    for name in ("HSTS", "X-Frame-Options", "X-Content-Type-Options",
                 "Referrer-Policy", "Permissions-Policy"):
        finding = next(f for f in findings if f["header"] == name)
        assert finding["status"] == "invalid", name
        assert finding["points"] == 0
        assert finding["deduction"]
        assert finding["fix"]


def test_hsts_max_age_zero_is_invalid():
    headers = dict(ALL_GOOD)
    headers["Strict-Transport-Security"] = "max-age=0"
    score, _, findings = grade_headers(headers)
    assert score == 75  # HSTS earns 0
    hsts = next(f for f in findings if f["header"] == "HSTS")
    assert hsts["status"] == "invalid"
    assert "disables HSTS" in hsts["detail"]


def test_referrer_policy_tiers():
    headers = dict(ALL_GOOD)
    headers["Referrer-Policy"] = "unsafe-url"
    _, _, findings = grade_headers(headers)
    rp = next(f for f in findings if f["header"] == "Referrer-Policy")
    assert rp["status"] == "invalid"
    assert rp["points"] == 0
    headers["Referrer-Policy"] = "no-referrer-when-downgrade"
    score, _, findings = grade_headers(headers)
    assert score == 95  # RP earns 5 of 10
    rp = next(f for f in findings if f["header"] == "Referrer-Policy")
    assert rp["status"] == "weak"
    assert rp["points"] == 5


def test_permissions_policy_wildcard_is_weak():
    headers = dict(ALL_GOOD)
    headers["Permissions-Policy"] = "camera=*"
    score, _, findings = grade_headers(headers)
    assert score == 95  # PP earns 5 of 10
    pp = next(f for f in findings if f["header"] == "Permissions-Policy")
    assert pp["status"] == "weak"
    assert pp["points"] == 5


def test_feature_policy_fallback_is_weak():
    """A deprecated Feature-Policy header earns half the PP points."""
    headers = dict(ALL_GOOD)
    del headers["Permissions-Policy"]
    headers["Feature-Policy"] = "camera 'none'"
    score, _, findings = grade_headers(headers)
    assert score == 95  # PP earns 5 of 10 via the fallback
    pp = next(f for f in findings if f["header"] == "Permissions-Policy")
    assert pp["status"] == "weak"
    assert "Feature-Policy" in pp["detail"]


def test_every_deduction_is_explained():
    """Any finding that lost points must carry a non-empty deduction string,
    and every finding must carry points / max_points."""
    headers = {
        "Strict-Transport-Security": "max-age=86400",
        "Content-Security-Policy": "default-src * 'unsafe-inline'",
        "X-Frame-Options": "ALLOWALL",
    }
    _, _, findings = grade_headers(headers)
    for finding in findings:
        assert "points" in finding and "max_points" in finding
        assert "deduction" in finding
        if finding["points"] < finding["max_points"]:
            assert finding["deduction"], finding["header"]
