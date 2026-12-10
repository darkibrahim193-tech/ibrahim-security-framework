"""Finding data model for ISF Advanced Web Security."""

from dataclasses import dataclass

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("confirmed", "likely", "possible")
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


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

    def to_dict(self):
        # type: () -> Dict[str, str]
        return {
            "module": self.module,
            "title": self.title,
            "severity": self.severity,
            "confidence": self.confidence,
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
