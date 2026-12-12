"""Per-module scan coverage accounting.

Every request a module makes is counted as attempted, then as
completed (the application answered), blocked (a WAF/challenge/
rate-limit/scope refusal meant the request never reached the
application logic) or failed (transport error). A scan may only be
described as matching the expected secure behaviour when coverage
is complete: the baseline target page was reachable and not
blocked, at least one page was collected, and every selected
module ran without error and without a blocked or failed request.
Anything else is incomplete/inconclusive, never a clean result.
"""

from dataclasses import dataclass, field
from typing import List

from .utils import response_block_reason

# Any baseline error status means the target page itself could
# not be used as a testing surface: authentication/forbidden/
# rate-limit walls, a missing target page, and server errors all
# leave coverage inconclusive, however the modules then perform.


def classify_response(resp):
    # type: (object) -> str
    """'completed', 'blocked' or 'failed' for one response."""
    if resp is None:
        return "failed"
    status = int(getattr(resp, "status", 0) or 0)
    error = str(getattr(resp, "error", "") or "")
    if status == 0:
        lowered = error.lower()
        if ("blocked" in lowered or "scope" in lowered
                or "budget" in lowered or "not sent" in lowered):
            return "blocked"
        return "failed"
    if response_block_reason(resp):
        return "blocked"
    return "completed"


def baseline_block_reason(page):
    # type: (object) -> str
    """Why the baseline target page is not a usable surface, or ''."""
    if page is None:
        return "no target page was collected"
    status = int(getattr(page, "status", 0) or 0)
    if status == 0:
        detail = str(getattr(page, "error", "") or "no response")
        return "baseline request failed: {0}".format(detail)
    reason = response_block_reason(page)
    if reason:
        return "baseline blocked: {0} (HTTP {1})".format(reason, status)
    if status >= 400:
        return ("baseline returned HTTP {0}; the target page could "
                "not be used as a testing surface".format(status))
    return ""


@dataclass
class ModuleCoverage:
    module: str = ""
    attempted: int = 0
    completed: int = 0
    blocked: int = 0
    failed: int = 0
    error: str = ""

    def record(self, resp):
        outcome = classify_response(resp)
        self.attempted += 1
        if outcome == "completed":
            self.completed += 1
        elif outcome == "blocked":
            self.blocked += 1
        else:
            self.failed += 1
        return outcome

    @property
    def status(self):
        if self.error:
            return "error"
        if self.attempted and not self.completed and self.blocked:
            return "blocked"
        if self.attempted and not self.completed and self.failed:
            return "failed"
        if self.blocked or self.failed:
            return "partial"
        return "complete"

    @property
    def complete(self):
        return self.status == "complete"

    def to_dict(self):
        return {
            "module": self.module,
            "attempted": self.attempted,
            "completed": self.completed,
            "blocked": self.blocked,
            "failed": self.failed,
            "status": self.status,
            "error": self.error,
        }


@dataclass
class ScanCoverage:
    modules: List[ModuleCoverage] = field(default_factory=list)
    baseline_status: int = 0
    baseline_reason: str = ""
    pages_collected: int = 0

    def module(self, name):
        # type: (str) -> ModuleCoverage
        for entry in self.modules:
            if entry.module == name:
                return entry
        entry = ModuleCoverage(module=name)
        self.modules.append(entry)
        return entry

    @property
    def attempted(self):
        return sum(entry.attempted for entry in self.modules)

    @property
    def completed(self):
        return sum(entry.completed for entry in self.modules)

    @property
    def blocked(self):
        return sum(entry.blocked for entry in self.modules)

    @property
    def failed(self):
        return sum(entry.failed for entry in self.modules)

    @property
    def reasons(self):
        # type: () -> List[str]
        reasons = []
        if self.baseline_reason:
            reasons.append(self.baseline_reason)
        if not self.pages_collected:
            reasons.append("no target page was collected")
        for entry in self.modules:
            if entry.error:
                reasons.append(
                    "module {0} stopped with an error".format(entry.module))
            elif entry.blocked or entry.failed:
                reasons.append(
                    "module {0}: {1} of {2} request(s) did not "
                    "complete ({3} blocked, {4} failed)".format(
                        entry.module, entry.blocked + entry.failed,
                        entry.attempted, entry.blocked, entry.failed))
        return reasons

    @property
    def complete(self):
        return not self.reasons

    def summary_line(self):
        return ("Coverage: {0} request(s) attempted, {1} completed, "
                "{2} blocked, {3} failed across {4} module(s); "
                "baseline HTTP {5}; {6} page(s) collected.").format(
                    self.attempted, self.completed, self.blocked,
                    self.failed, len(self.modules),
                    self.baseline_status or "none", self.pages_collected)

    def to_dict(self):
        return {
            "complete": self.complete,
            "baseline_status": self.baseline_status,
            "baseline_reason": self.baseline_reason,
            "pages_collected": self.pages_collected,
            "attempted": self.attempted,
            "completed": self.completed,
            "blocked": self.blocked,
            "failed": self.failed,
            "reasons": self.reasons,
            "modules": [entry.to_dict() for entry in self.modules],
        }


class ScanFindings(list):
    """A findings list that also carries its scan coverage.

    ``run_scan`` keeps returning a plain list-like of findings for
    every existing caller; the additive ``coverage`` attribute is
    what reports use to decide whether a no-findings result may be
    described as matching the expected secure behaviour.
    """

    def __init__(self, findings=(), coverage=None):
        list.__init__(self, findings or [])
        self.coverage = coverage


def coverage_dict(coverage):
    """Normalise a ScanCoverage / dict / None to a dict or None."""
    if coverage is None:
        return None
    if isinstance(coverage, dict):
        return coverage
    to_dict = getattr(coverage, "to_dict", None)
    if callable(to_dict):
        return to_dict()
    return None


def coverage_complete(coverage):
    data = coverage_dict(coverage)
    return bool(data and data.get("complete"))
