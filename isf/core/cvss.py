"""CVSS v3.1 base-score calculator (FIRST specification).

Pure stdlib implementation of the CVSS v3.1 base metrics formula,
including the official ``round_up`` with 5-decimal precision. Only
base metrics are scored; temporal/environmental metrics are not
invented. A malformed vector raises :class:`ValueError` instead of
producing a made-up score.
"""

from __future__ import annotations

import math
from typing import Any

CVSS_VERSION = "3.1"

_ATTACK_VECTOR = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_ATTACK_COMPLEXITY = {"L": 0.77, "H": 0.44}
_PRIVILEGES_REQUIRED = {
    # Scope unchanged / scope changed values differ for L and H.
    "U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "C": {"N": 0.85, "L": 0.68, "H": 0.5},
}
_USER_INTERACTION = {"N": 0.85, "R": 0.62}
_IMPACT = {"H": 0.56, "L": 0.22, "N": 0.0}

_METRIC_VALUES = {
    "AV": set(_ATTACK_VECTOR),
    "AC": set(_ATTACK_COMPLEXITY),
    "PR": {"N", "L", "H"},
    "UI": set(_USER_INTERACTION),
    "S": {"U", "C"},
    "C": set(_IMPACT),
    "I": set(_IMPACT),
    "A": set(_IMPACT),
}
_BASE_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def parse_vector(vector: str) -> dict[str, str]:
    """Parse a CVSS v3.1 base vector into a metric dict.

    Accepts the canonical ``CVSS:3.1/AV:N/AC:L/...`` form. Every base
    metric must be present exactly once with a valid value; anything
    else raises ValueError.
    """
    text = str(vector or "").strip()
    prefix = "CVSS:{}/".format(CVSS_VERSION)
    if not text.startswith(prefix):
        raise ValueError("CVSS vector must start with {!r}".format(prefix))
    metrics: dict[str, str] = {}
    for part in text[len(prefix):].split("/"):
        if ":" not in part:
            raise ValueError("Malformed CVSS metric {!r}".format(part))
        name, value = part.split(":", 1)
        if name not in _METRIC_VALUES:
            raise ValueError("Unknown CVSS base metric {!r}".format(name))
        if name in metrics:
            raise ValueError("Duplicate CVSS metric {!r}".format(name))
        if value not in _METRIC_VALUES[name]:
            raise ValueError(
                "Invalid value {!r} for CVSS metric {}".format(value, name))
        metrics[name] = value
    missing = [m for m in _BASE_METRICS if m not in metrics]
    if missing:
        raise ValueError(
            "CVSS vector is missing base metric(s): {}".format(
                ", ".join(missing)))
    return metrics


def format_vector(metrics: dict[str, str]) -> str:
    """Render a metric dict back to the canonical vector string."""
    return "CVSS:{}/{}".format(
        CVSS_VERSION,
        "/".join("{}:{}".format(m, metrics[m]) for m in _BASE_METRICS))


def round_up(value: float) -> float:
    """CVSS v3.1 round-up: smallest 1-decimal number >= value,
    computed at 5-decimal precision per the FIRST specification."""
    int_input = int(round(value * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def base_score(vector: str) -> float:
    """Compute the CVSS v3.1 base score (0.0-10.0) for a vector."""
    m = parse_vector(vector)
    scope = m["S"]
    iss = 1.0 - (
        (1.0 - _IMPACT[m["C"]])
        * (1.0 - _IMPACT[m["I"]])
        * (1.0 - _IMPACT[m["A"]])
    )
    if scope == "U":
        impact = 6.42 * iss
    else:
        impact = 7.52 * (iss - 0.029) - 3.25 * ((iss - 0.02) ** 15)
    exploitability = (
        8.22
        * _ATTACK_VECTOR[m["AV"]]
        * _ATTACK_COMPLEXITY[m["AC"]]
        * _PRIVILEGES_REQUIRED[scope][m["PR"]]
        * _USER_INTERACTION[m["UI"]]
    )
    if impact <= 0:
        return 0.0
    if scope == "U":
        return round_up(min(impact + exploitability, 10.0))
    return round_up(min(1.08 * (impact + exploitability), 10.0))


def severity_band(score: float) -> str:
    """CVSS v3.1 qualitative severity rating for a base score."""
    value = float(score)
    if not math.isfinite(value) or not 0.0 <= value <= 10.0:
        raise ValueError(
            "CVSS base score must be a finite number from 0.0 to 10.0")
    if value <= 0.0:
        return "none"
    if value < 4.0:
        return "low"
    if value < 7.0:
        return "medium"
    if value < 9.0:
        return "high"
    return "critical"


def cvss_dict(vector: str) -> dict[str, Any]:
    """Build the unified-schema ``cvss`` block for a vector string."""
    metrics = parse_vector(vector)
    score = base_score(vector)
    return {
        "version": CVSS_VERSION,
        "vector": format_vector(metrics),
        "base_score": score,
        "severity_band": severity_band(score),
    }
