"""Scan orchestration: permission gate, crawl, modules, dedupe.

Coverage accounting: every module request is counted as
attempted/completed/blocked/failed (see ``core.coverage``). A
blocked or WAF-challenged baseline, a module error, or any blocked
or failed probe makes the scan incomplete/inconclusive; the result
carries an explicit incomplete finding and the coverage record, so
no report can describe such a scan as matching the expected secure
behaviour. That wording is reserved for full coverage.
"""

from urllib.parse import urlparse

from .core.context import ScanContext
from .core.coverage import (ModuleCoverage, ScanCoverage, ScanFindings,
                            baseline_block_reason)
from .core.crawler import crawl, soft_404_baseline
from .core.finding import Finding, dedupe
from .core.http_client import HttpClient
from .core.utils import redact

ALL_MODULE_NAMES = [
    "sqli", "xss", "csrf", "idor", "ssrf",
    "ssti", "traversal", "smuggling", "misconfig", "api",
]

MODULE_TITLES = {
    "sqli": "SQL Injection",
    "xss": "Cross-Site Scripting (XSS)",
    "csrf": "Cross-Site Request Forgery (CSRF)",
    "idor": "Insecure Direct Object Reference (IDOR)",
    "ssrf": "Server-Side Request Forgery (SSRF)",
    "ssti": "Server-Side Template Injection (SSTI)",
    "traversal": "Path Traversal",
    "smuggling": "HTTP Request Smuggling Indicators",
    "misconfig": "Security Misconfiguration",
    "api": "API Security",
}


def _module_error(name, exc, secrets):
    return Finding(
        module=name,
        title="Module error: {0}".format(name),
        severity="info",
        confidence="possible",
        url="",
        parameter="",
        evidence=redact("{0}: {1}".format(type(exc).__name__, exc), secrets),
        description="The {0} module stopped with an error; the remaining "
                    "modules continued normally.".format(name),
        remediation="Re-run the scan. If the error repeats, report it with "
                    "the evidence above.",
    )


class _CountingClient(object):
    """Delegate to the real client, counting outcomes per module.

    The wrapper in ``isf.plugins.web_security_tools`` guards
    ``HttpClient.request`` itself, so counting here (around the
    module-facing get/post/request calls) sees the guarded result
    of every request, including scope/budget refusals.
    """

    def __init__(self, client):
        self._client = client
        self.current = None  # ModuleCoverage being recorded into

    def __getattr__(self, name):
        return getattr(self._client, name)

    def _record(self, response):
        if self.current is not None:
            self.current.record(response)
        return response

    def get(self, url, **kwargs):
        return self._record(self._client.get(url, **kwargs))

    def post(self, url, **kwargs):
        return self._record(self._client.post(url, **kwargs))

    def request(self, method, url, **kwargs):
        return self._record(self._client.request(method, url, **kwargs))


def _incomplete_finding(target, coverage, secrets):
    reasons = coverage.reasons
    per_module = "; ".join(
        "{0}: {1} attempted, {2} completed, {3} blocked, "
        "{4} failed".format(entry.module, entry.attempted,
                            entry.completed, entry.blocked, entry.failed)
        for entry in coverage.modules)
    return Finding(
        module="scan",
        title="Scan incomplete - coverage inconclusive",
        severity="info",
        confidence="confirmed",
        confidence_score=95,
        url=target,
        parameter="",
        evidence=redact(
            "{0} Per-module coverage: {1}.".format(
                coverage.summary_line(), per_module), secrets),
        description="Scan coverage was incomplete ({0}), so the "
                    "results are inconclusive for the parts that "
                    "could not be tested. This is not a clean "
                    "result.".format("; ".join(reasons)),
        remediation="Check that the target is reachable and not "
                    "blocking the scanner (WAF challenge, rate limit "
                    "or authentication wall), then run the scan "
                    "again. Scan the final destination URL directly "
                    "if the target redirects elsewhere.",
    )


def run_scan_with_coverage(config):
    """Run a full scan; return (findings, coverage).

    ``findings`` is a ``ScanFindings`` list carrying the same
    coverage record. Raises PermissionError before any network
    activity when ``config.permission`` is not set.
    """
    if not getattr(config, "permission", False):
        raise PermissionError(
            "Permission not confirmed. Only scan systems you own or are "
            "explicitly authorized to test."
        )
    target = str(getattr(config, "target", "") or "").strip()
    parts = urlparse(target)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(
            "Target must be a full http:// or https:// URL: {0!r}".format(target)
        )

    if hasattr(config, "validate_stored_urls"):
        config.validate_stored_urls()

    selected = list(config.modules) if config.modules else list(ALL_MODULE_NAMES)
    secrets = config.secrets() if hasattr(config, "secrets") else [
        getattr(config, "cookie", ""), getattr(config, "second_cookie", ""),
    ]
    coverage = ScanCoverage(
        modules=[ModuleCoverage(module=name) for name in selected])

    client = HttpClient(config)
    counting = _CountingClient(client)
    pages = crawl(counting, target, config.max_pages)
    coverage.pages_collected = len(pages)
    # An unreachable target must never read as a clean scan: when
    # the target page itself could not be fetched (status 0), say
    # the scan is incomplete and stop instead of running modules
    # against nothing and reporting no findings.
    if pages and all(int(getattr(p, "status", 0) or 0) == 0
                     for p in pages):
        detail = getattr(pages[0], "error", "") or "no response"
        coverage.baseline_status = 0
        coverage.baseline_reason = baseline_block_reason(pages[0])
        findings = ScanFindings([Finding(
            module="scan",
            title="Target unreachable - scan incomplete",
            severity="info",
            confidence="confirmed",
            confidence_score=95,
            url=target,
            parameter="",
            evidence=redact(
                "Baseline request to {0} failed: {1}".format(
                    target, detail), secrets),
            description="The target could not be reached, so no "
                        "analyzer results are available for it. "
                        "This is not a clean result.",
            remediation="Check the target URL, port and network "
                        "connection, then run the scan again.",
        )], coverage=coverage)
        return findings, coverage

    # Baseline = the target page itself (first collected page for
    # the target, else the first page). A 403/401/429/5xx or
    # WAF-challenge baseline means modules have no usable surface:
    # they still run (headers and discovered links may still yield
    # findings), but the scan is incomplete/inconclusive and must
    # never be reported as secure.
    baseline_page = None
    for page in pages:
        if (getattr(page, "url", "") or "").rstrip("/") == target.rstrip("/"):
            baseline_page = page
            break
    if baseline_page is None and pages:
        baseline_page = pages[0]
    if baseline_page is not None:
        coverage.baseline_status = int(
            getattr(baseline_page, "status", 0) or 0)
        coverage.baseline_reason = baseline_block_reason(baseline_page)
    else:
        coverage.baseline_reason = baseline_block_reason(None)

    baseline = soft_404_baseline(counting, target)
    ctx = ScanContext(client=counting, config=config, pages=pages,
                      baseline=baseline)

    # Imported here so --help and the permission gate work even before the
    # modules package is present, and so tests can substitute it.
    try:
        from . import modules as modules_package
        load_module = modules_package.load_module
    except Exception as exc:  # pragma: no cover - packaging error path
        for entry in coverage.modules:
            entry.error = "{0}: {1}".format(type(exc).__name__, exc)
        findings = ScanFindings(
            dedupe([_module_error(name, exc, secrets)
                    for name in selected]),
            coverage=coverage)
        return findings, coverage

    findings = []
    if not pages:
        # e.g. the target redirected off-host or the redirect was
        # blocked: modules still run, but the result must not read
        # as clean when nothing could be collected.
        findings.append(Finding(
            module="scan",
            title="Scan incomplete - target page not collected",
            severity="info",
            confidence="confirmed",
            confidence_score=95,
            url=target,
            parameter="",
            evidence="The crawler collected no page for {0} "
                     "(redirect off-host or blocked redirect)."
                     .format(target),
            description="No target page could be collected, so "
                        "analyzer coverage is incomplete. This is "
                        "not a clean result.",
            remediation="Scan the final destination URL directly, "
                        "then run the scan again.",
        ))
    for name in selected:
        if getattr(config, "verbose", False):
            print("[*] Running module: {0}".format(name))
        entry = coverage.module(name)
        counting.current = entry
        try:
            module = load_module(name)
            results = module.run(ctx)
        except Exception as exc:
            # One module must never take the whole scan down with it.
            entry.error = "{0}: {1}".format(type(exc).__name__, exc)
            findings.append(_module_error(name, exc, secrets))
            continue
        finally:
            counting.current = None
        for finding in results or []:
            if finding is not None:
                findings.append(finding)

    if not coverage.complete and pages:
        # Explicit incomplete/inconclusive result alongside any
        # findings: partial coverage must be visible in every
        # report format, and a no-findings partial scan must never
        # read as secure. (The no-pages case already carries its
        # specific incomplete finding above.)
        findings.append(_incomplete_finding(target, coverage, secrets))
    result = ScanFindings(dedupe(findings), coverage=coverage)
    return result, coverage


def run_scan(config):
    # type: (ScanConfig) -> List[Finding]
    """Run a full scan and return the findings list.

    The returned list carries a ``coverage`` attribute (see
    ``core.coverage.ScanCoverage``) recording per-module
    attempted/completed/blocked/failed counts. Raises
    PermissionError before any network activity when
    ``config.permission`` is not set.
    """
    findings, _coverage = run_scan_with_coverage(config)
    return findings
