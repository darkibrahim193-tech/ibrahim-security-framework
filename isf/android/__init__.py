"""ISF Android Security & Malware Intelligence subsystem (v7.8.0).

Defensive-only static analysis helpers. Nothing in this package
executes, installs, or contacts a device or a remote host: every
module analyses files or data the user supplies (an APK, a log file,
a connection list, a device report) and returns structured findings.

Shared helpers live here; each of the seven engines is an
independent module under this package.
"""

from __future__ import annotations

__version__ = "7.8.0"


def grade_risk(score: int) -> str:
    """Map a 0-100 risk score (higher = more suspicious) to a grade.

    0-9 A+ (clean), 10-29 A, 30-49 B, 50-69 C, 70-89 D, 90-100 F.
    """
    score = max(0, min(100, int(score)))
    if score < 10:
        return "A+"
    if score < 30:
        return "A"
    if score < 50:
        return "B"
    if score < 70:
        return "C"
    if score < 90:
        return "D"
    return "F"


def verdict_for_score(score: int) -> str:
    """Map a 0-100 risk score to a plain-language verdict."""
    score = max(0, min(100, int(score)))
    if score < 10:
        return "CLEAN"
    if score < 30:
        return "LOW RISK"
    if score < 50:
        return "MEDIUM RISK"
    if score < 70:
        return "HIGH RISK"
    return "CRITICAL"
