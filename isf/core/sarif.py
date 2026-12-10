"""SARIF 2.1.0 export for ISF findings (Phase 4).

One rule per finding type (with CWE/CVSS properties), one result
per finding, level mapped from severity, locations from the
finding endpoint/path or the scan target, and stable
partialFingerprints from the finding hash. Candidate findings stay
labelled as candidates in the result message and properties.
"""

from __future__ import annotations

import json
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
        if rule_id not in rules:
            properties: dict[str, Any] = {
                "tags": ["security", str(finding.get("finding_type"))],
            }
            if finding.get("cwe"):
                properties["cwe"] = finding["cwe"]
                properties["cwe_name"] = finding.get("cwe_name")
                properties["cwe_url"] = finding.get("cwe_url")
                properties["tags"].append(
                    "external/cwe/{}".format(
                        finding["cwe"].split("-")[1]))
            cvss = finding.get("cvss")
            if cvss:
                properties["cvss"] = cvss
                # GitHub code scanning reads security-severity.
                properties["security-severity"] = "{:.1f}".format(
                    float(cvss["base_score"]))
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
                "cwe": finding.get("cwe"),
                "cvss": finding.get("cvss"),
                "evidence_sha256": finding.get("evidence_sha256"),
                "remediation": finding.get("remediation"),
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
            },
        }],
    }


def render_sarif(result: Any, findings: list[dict[str, Any]]) -> str:
    # Final redaction pass over the whole log (titles, messages,
    # remediation, locations) as defence in depth.
    return json.dumps(redact_value(build_sarif(result, findings)),
                      indent=2, ensure_ascii=False, default=str) + "\n"
