"""Scan orchestration: permission gate, crawl, modules, dedupe."""

from urllib.parse import urlparse

from .core.context import ScanContext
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


def run_scan(config):
    # type: (ScanConfig) -> List[Finding]
    """Run a full scan.

    Raises PermissionError before any network activity when
    ``config.permission`` is not set.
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

    client = HttpClient(config)
    pages = crawl(client, target, config.max_pages)
    # An unreachable target must never read as a clean scan: when
    # the target page itself could not be fetched (status 0), say
    # the scan is incomplete and stop instead of running modules
    # against nothing and reporting no findings.
    if pages and all(int(getattr(p, "status", 0) or 0) == 0
                     for p in pages):
        detail = getattr(pages[0], "error", "") or "no response"
        return [Finding(
            module="scan",
            title="Target unreachable - scan incomplete",
            severity="info",
            confidence="confirmed",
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
        )]
    baseline = soft_404_baseline(client, target)
    ctx = ScanContext(client=client, config=config, pages=pages, baseline=baseline)

    # Imported here so --help and the permission gate work even before the
    # modules package is present, and so tests can substitute it.
    try:
        from . import modules as modules_package
        load_module = modules_package.load_module
    except Exception as exc:  # pragma: no cover - packaging error path
        return dedupe([_module_error(name, exc, secrets) for name in selected])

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
        try:
            module = load_module(name)
            results = module.run(ctx)
        except Exception as exc:
            # One module must never take the whole scan down with it.
            findings.append(_module_error(name, exc, secrets))
            continue
        for finding in results or []:
            if finding is not None:
                findings.append(finding)
    return dedupe(findings)
