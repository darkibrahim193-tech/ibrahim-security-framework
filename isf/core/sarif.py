"""SARIF 2.1.0 export for ISF findings (Phase 4).

One rule per finding type (with CWE/CVSS properties), one result
per finding, level mapped from severity, locations from the
finding endpoint/path or the scan target, and stable
partialFingerprints from the finding hash. Candidate findings stay
labelled as candidates in the result message and properties.
"""

from __future__ import annotations

import json
import math
import re
from typing import Any
from urllib.parse import urlparse

from isf import __version__
from isf.core.evidence import (finding_fingerprint, redact_text,
                               redact_value)

SARIF_VERSION = "2.1.0"
SARIF_SCHEMA = ("https://json.schemastore.org/sarif-2.1.0.json")

_LEVELS = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _rule_id(finding: dict[str, Any]) -> str:
    return "ISF-{}".format(
        str(finding.get("finding_type") or "unmapped").upper())


def _location_uri(finding: dict[str, Any], target: str) -> str:
    for key in ("endpoint", "path", "url", "location"):
        value = finding.get(key)
        if value:
            text = redact_text(value)
            if text.startswith(("http://", "https://")):
                return text
            if target.startswith(("http://", "https://")):
                base = urlparse(target)
                return "{}://{}{}".format(
                    base.scheme, base.netloc,
                    text if text.startswith("/") else "/" + text)
            return text
    return redact_text(target) or "isf-target"


def build_sarif(result: Any, findings: list[dict[str, Any]]) -> dict[str, Any]:
    """Build a SARIF log dict from a ToolResult + prepared findings."""
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for finding in findings:
        rule_id = _rule_id(finding)
        clean_cvss = None
        cvss = finding.get("cvss")
        if isinstance(cvss, dict) and cvss:
            try:
                numeric = float(cvss.get("base_score"))
            except (TypeError, ValueError):
                numeric = None
            if numeric is not None and math.isfinite(numeric) \
                    and 0.0 <= numeric <= 10.0:
                clean_cvss = dict(cvss)
                clean_cvss["base_score"] = numeric
        if rule_id not in rules:
            properties: dict[str, Any] = {
                "tags": ["security", str(finding.get("finding_type"))],
            }
            cwe_text = str(finding.get("cwe") or "")
            if cwe_text:
                properties["cwe"] = cwe_text
                properties["cwe_name"] = finding.get("cwe_name")
                properties["cwe_url"] = finding.get("cwe_url")
                # Only a well-formed CWE-<number> earns the
                # external/cwe tag; a malformed value is kept as
                # data and must never crash the export.
                match = re.fullmatch(r"CWE-(\d+)", cwe_text.strip(),
                                     re.IGNORECASE)
                if match:
                    properties["tags"].append(
                        "external/cwe/{}".format(match.group(1)))
            if clean_cvss is not None:
                properties["cvss"] = clean_cvss
                # GitHub code scanning reads security-severity.
                properties["security-severity"] = "{:.1f}".format(
                    clean_cvss["base_score"])
            help_text = finding.get("remediation") or finding.get("title")
            rules[rule_id] = {
                "id": rule_id,
                "name": str(finding.get("finding_type") or "unmapped"),
                "shortDescription": {"text": str(finding.get("title"))},
                "fullDescription": {
                    "text": str(finding.get("cvss_rationale")
                                or finding.get("title"))},
                "help": {"text": str(help_text)},
                "defaultConfiguration": {
                    "level": _LEVELS.get(
                        str(finding.get("severity")), "note")},
                "properties": properties,
            }
        status = str(finding.get("status") or "informational")
        candidate = status == "potential_candidate"
        message = "{}: {}".format(
            "POTENTIAL CANDIDATE" if candidate else status.upper(),
            finding.get("title"))
        if finding.get("evidence"):
            message += " — {}".format(finding["evidence"])
        results.append({
            "ruleId": rule_id,
            "level": _LEVELS.get(str(finding.get("severity")), "note"),
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {
                        "uri": _location_uri(finding, result.target)},
                },
            }],
            "partialFingerprints": {
                "isfFindingHash": finding_fingerprint(
                    finding, result.target)},
            "properties": {
                "severity": finding.get("severity"),
                "status": status,
                "candidate": candidate,
                "confidence": finding.get("confidence"),
                "cwe": (str(finding["cwe"])
                        if finding.get("cwe") else None),
                "cvss": clean_cvss,
                "evidence_sha256": finding.get("evidence_sha256"),
                "remediation": finding.get("remediation"),
                "classification": finding.get("classification"),
                "primary_classification": finding.get(
                    "primary_classification"
                ),
                "professional_classification": finding.get(
                    "professional_classification"
                ),
                "status_code": finding.get("status_code"),
                "redirect_destination": finding.get(
                    "redirect_destination"
                ),
                "redirect_destination_kind": finding.get(
                    "redirect_destination_kind"
                ),
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ISF",
                    "fullName": "IBRAHIM SECURITY FRAMEWORK (ISF)",
                    "version": __version__,
                    "informationUri":
                        "https://github.com/darkibrahim193-tech",
                    "rules": [rules[k] for k in sorted(rules)],
                },
            },
            "results": results,
            "properties": {
                "tool": redact_text(result.tool),
                "title": redact_text(result.title),
                "target": redact_text(result.target),
                "author": "DARK IBRAHIM",
                "finding_count": len(findings),
                "classification_summary": (
                    (getattr(result, "extra", None) or {}).get("summary")
                ),
            },
        }],
    }


def render_sarif(result: Any, findings: list[dict[str, Any]]) -> str:
    # Final redaction pass over the whole log (titles, messages,
    # remediation, locations) as defence in depth.
    return json.dumps(redact_value(build_sarif(result, findings)),
                      indent=2, ensure_ascii=False, default=str,
                      allow_nan=False) + "\n"
