"""Finding data model for ISF Advanced Web Security.

Confidence classes (strongest first):

* ``confirmed`` -- control/canary differential evidence: the probe
  result was reproduced against a control request or a second,
  different canary, on a response that reached the application.
* ``probable`` -- strong single-signal evidence without a full
  differential (reported as a POTENTIAL CANDIDATE).
* ``likely`` -- legacy synonym of ``probable``, kept so existing
  modules and reports keep working unchanged.
* ``possible`` -- a weak signal that needs manual verification
  (POTENTIAL CANDIDATE).
* ``informational`` -- an observation worth knowing about, not a
  vulnerability claim on its own.

``confidence_score`` is the per-finding 0-100 score assigned by the
module that produced the evidence; when a module does not assign
one, a class-based default is used. ``status`` mirrors the core ISF
finding schema: ``confirmed``, ``potential_candidate`` or
``informational``.
"""

from dataclasses import dataclass
from typing import Optional

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("confirmed", "probable", "likely", "possible",
               "informational")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Class-based fallback scores, used only when a module did not
# assign an evidence-specific score.
CONFIDENCE_SCORES = {
    "confirmed": 90,
    "probable": 70,
    "likely": 70,
    "possible": 45,
    "informational": 25,
}

_STATUS_BY_CONFIDENCE = {
    "confirmed": "confirmed",
    "probable": "potential_candidate",
    "likely": "potential_candidate",
    "possible": "potential_candidate",
    "informational": "informational",
}


@dataclass
class Finding:
    module: str = ""
    title: str = ""
    severity: str = "info"
    confidence: str = "possible"
    url: str = ""
    parameter: str = ""
    evidence: str = ""
    description: str = ""
    remediation: str = ""
    confidence_score: Optional[int] = None
    status: str = ""

    def __post_init__(self):
        self.module = str(self.module or "")
        self.title = str(self.title or "")
        self.severity = str(self.severity or "info").strip().lower()
        if self.severity not in SEVERITIES:
            self.severity = "info"
        self.confidence = str(self.confidence or "possible").strip().lower()
        if self.confidence not in CONFIDENCES:
            self.confidence = "possible"
        self.url = str(self.url or "")
        self.parameter = str(self.parameter or "")
        self.evidence = str(self.evidence or "")
        self.description = str(self.description or "")
        self.remediation = str(self.remediation or "")
        try:
            score = int(self.confidence_score) \
                if self.confidence_score is not None else None
        except (TypeError, ValueError):
            score = None
        if score is None:
            score = CONFIDENCE_SCORES[self.confidence]
        self.confidence_score = max(0, min(100, score))
        self.status = str(self.status or "").strip().lower()
        if self.status not in ("confirmed", "potential_candidate",
                               "informational"):
            self.status = _STATUS_BY_CONFIDENCE[self.confidence]

    def to_dict(self):
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
            "confidence_score": self.confidence_score,
            "status": self.status,
            "url": self.url,
            "parameter": self.parameter,
            "evidence": self.evidence,
            "description": self.description,
            "remediation": self.remediation,
        }


def dedupe(findings):
    # type: (Iterable[Finding]) -> List[Finding]
    """Remove duplicate findings, keeping the first occurrence.

    The identity key is (module, title, url, parameter) as defined by the
    interface contract.
    """
    seen = set()
    result = []
    for finding in findings or []:
        if finding is None:
            continue
        key = (finding.module, finding.title, finding.url, finding.parameter)
        if key in seen:
            continue
        seen.add(key)
        result.append(finding)
    return result
