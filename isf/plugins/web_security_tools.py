"""Advanced Web Security category (tools 42-51).

Ten professional analyzers from the ISF Advanced Web Security pack,
registered as individual main-menu tools under their own category
heading. Detection only, authorized testing only: every tool carries
the shared ISF authorization gate, and the pack runner additionally
refuses to send any request without permission.

The pack speaks HTTP through its own client, so this wrapper is
where the core safety contract is applied to it, exactly as
``safe_fetch`` applies it to core tools:

* the active scope (allowed hosts/paths, exclusions, request
  budget, rate limit) is checked before the scan and acquired for
  every single pack request;
* a private/loopback/non-public target is refused unless the
  operator passed ``--allow-private`` (``allow_private`` option),
  and every request URL is re-validated the same way;
* the ``ISF_COOKIE`` / ``ISF_SECOND_COOKIE`` environment fallback
  is CLI/menu only -- an API job (``from_api`` option) never
  inherits the operator's session cookie.
"""

from __future__ import annotations

import os
import threading
from contextlib import contextmanager
from typing import Optional
from urllib.parse import urlparse

from isf.core.report import ToolResult
from isf.core.utils import (SSRFBlockedError, _validate_fetch_url,
                            escape_markup, get_active_scope)
from isf.plugins import Plugin, ToolContext
from isf.web_security import VERSION as PACK_VERSION
from isf.web_security.core.config import ScanConfig
from isf.web_security.core.http_client import HttpClient, Response
from isf.web_security.runner import run_scan

CATEGORY = "Advanced Web Security"

_CONFIDENCE_SCORE = {"confirmed": 95, "likely": 70, "possible": 40}

# The per-request guard temporarily wraps HttpClient.request (the
# pack's only network path); serialise adv runs so the wrap can
# never interleave with another scan. CLI runs one tool at a time
# and API mode serialises jobs, so this never contends in practice.
_PACK_RUN_LOCK = threading.Lock()


def _normalize_target(raw: str) -> str:
    raw = (raw or "").strip()
    if raw and "://" not in raw:
        raw = "https://" + raw
    return raw


def _positive_int(value) -> Optional[int]:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return number if number > 0 else None


def _positive_float(value) -> float:
    try:
        number = float(value or 0.0)
    except (TypeError, ValueError):
        return 0.0
    return number if number > 0 else 0.0


@contextmanager
def _guarded_pack_requests(scope, allow_private: bool,
                           local_cap: Optional[int]):
    """Enforce scope + SSRF rules on every pack HTTP request.

    ScanConfig has no request-cap or per-request hook, so the
    pack client's ``request`` method is wrapped for the duration
    of the scan: scope budget/rate/paths are acquired first
    (mirroring ``safe_fetch``), then the URL is SSRF-validated,
    then the local ``--max-requests``/profile cap is counted.
    A refused request is never sent; the module sees the same
    status-0 error response the pack client returns for a network
    failure. Redirect hops inside the pack client cannot be
    re-checked without editing the pack, so the starting URL of
    every request is what is validated here.
    """
    original = HttpClient.request
    state = {"sent": 0}
    validated_hosts: set = set()

    def guarded(client, method, url, *args, **kwargs):
        url_text = str(url or "")
        if local_cap is not None and state["sent"] >= local_cap:
            return Response(
                url=url_text, status=0,
                error="Request budget reached ({} requests); the "
                      "request was not sent.".format(local_cap))
        if scope is not None:
            try:
                scope.acquire_url(url_text)
            except ValueError as exc:
                return Response(url=url_text, status=0, error=str(exc))
        host_key = urlparse(url_text).netloc.lower()
        if host_key not in validated_hosts:
            try:
                _validate_fetch_url(url_text,
                                    allow_private=allow_private)
            except SSRFBlockedError as exc:
                return Response(
                    url=url_text, status=0,
                    error="Blocked by SSRF protection: {}".format(exc))
            validated_hosts.add(host_key)
        state["sent"] += 1
        return original(client, method, url, *args, **kwargs)

    with _PACK_RUN_LOCK:
        HttpClient.request = guarded
        try:
            yield
        finally:
            HttpClient.request = original


def _preflight(ctx: ToolContext, urls, scope,
               allow_private: bool) -> bool:
    """Scope + SSRF check before any request; False = refused."""
    for url in urls:
        if not url:
            continue
        if scope is not None:
            reason = scope.check_url(url)
            if reason:
                ctx.console.print(
                    "[red][!] Scope blocked: {}. Nothing was "
                    "sent.[/red]".format(escape_markup(reason)))
                return False
        try:
            _validate_fetch_url(url, allow_private=allow_private)
        except SSRFBlockedError as exc:
            hint = ("" if allow_private else
                    " Re-run with --allow-private only for a "
                    "private target you own or may test.")
            ctx.console.print(
                "[red][!] Blocked by SSRF protection: {}{}[/red]"
                .format(escape_markup(str(exc)), hint))
            return False
    return True


def _run_module(ctx: ToolContext, module: str, slug: str,
                title: str) -> Optional[ToolResult]:
    raw = ctx.target or ctx.ask(
        "\n[?] Enter target URL (only sites you own or may test): ",
        key="target")
    target = _normalize_target(raw)
    if not target:
        ctx.console.print("[red][!] A target URL is required.[/red]")
        return None
    if not ctx.require_authorization(target):
        return None
    options = ctx.options or {}
    # API jobs never inherit the operator's environment cookie and
    # never get private-target access (api_mode also forces both).
    from_api = bool(options.get("from_api"))
    allow_private = bool(options.get("allow_private")) and not from_api
    scope = get_active_scope()
    stored_submit = _normalize_target(
        str(options.get("stored_submit_url") or ""))
    stored_view = _normalize_target(
        str(options.get("stored_view_url") or ""))
    if not _preflight(ctx, [target, stored_submit, stored_view],
                      scope, allow_private):
        return None
    cookie = options.get("cookie") or (
        "" if from_api else os.environ.get("ISF_COOKIE", ""))
    second = options.get("second_cookie") or (
        "" if from_api else os.environ.get("ISF_SECOND_COOKIE", ""))
    if ctx.interactive and module in ("idor", "csrf", "api"):
        if not cookie:
            cookie = ctx.ask(
                "[?] Session cookie (optional, Enter to skip): ",
                key="cookie")
        if module == "idor" and not second:
            second = ctx.ask(
                "[?] Second account cookie (optional, Enter to skip): ",
                key="second_cookie")
    # Scope/profile limits into the pack config: rate -> delay,
    # request budget -> max_pages ceiling + counting wrapper cap.
    delay = max(_positive_float(options.get("delay")),
                _positive_float(options.get("min_delay")))
    if scope is not None and scope.rate_limit_per_sec:
        delay = max(delay, 1.0 / float(scope.rate_limit_per_sec))
    local_cap = _positive_int(options.get("max_requests"))
    caps = [cap for cap in (
        local_cap,
        scope.max_requests if scope is not None else None)
        if cap is not None]
    max_pages = _positive_int(options.get("max_pages")) or 20
    if caps:
        max_pages = min(max_pages, min(caps))
    config = ScanConfig(
        target=target,
        modules=[module],
        cookie=str(cookie or ""),
        second_cookie=str(second or ""),
        timeout=float(ctx.timeout),
        delay=delay,
        max_pages=max_pages,
        insecure=bool(options.get("insecure")),
        allow_private=allow_private,
        permission=True,  # shared ISF authorization gate passed above
        oob_callback=str(options.get("oob_callback") or ""),
        stored_submit_url=stored_submit,
        stored_view_url=stored_view,
    )
    try:
        with _guarded_pack_requests(scope, allow_private, local_cap):
            findings = run_scan(config)
    except (ValueError, PermissionError) as exc:
        ctx.console.print(
            "[red][!] {}[/red]".format(escape_markup(str(exc))))
        return None
    rows = [{
        "severity": f.severity,
        "confidence": f.confidence,
        "finding": f.title,
        "parameter": f.parameter or "-",
        "url": f.url,
    } for f in findings]
    if not rows:
        rows = [{"label": "Result",
                 "value": "No findings for this analyzer on the target."}]
    incomplete = [f for f in findings
                  if f.module == "scan" and "incomplete" in f.title]
    if incomplete:
        summary = ("Scan incomplete: {} could not be scanned "
                   "({}). This is not a clean result.").format(
                       target, incomplete[0].title)
    else:
        summary = "{} finding(s) from {} on {}".format(
            len(findings), title, target)
    finding_dicts = [{
        "title": f.title,
        "severity": f.severity,
        "confidence": _CONFIDENCE_SCORE.get(f.confidence, 40),
        "evidence": f.evidence,
        "remediation": f.remediation,
        "status": "candidate" if f.confidence != "confirmed"
                  else "confirmed",
        "module": f.module,
        "url": f.url,
        "parameter": f.parameter,
        "description": f.description,
    } for f in findings]
    return ToolResult(slug, title, target, rows, summary,
                      {"module": module, "pack_version": PACK_VERSION},
                      finding_dicts)


def _make(module: str, slug: str, title: str):
    def run(ctx: ToolContext) -> Optional[ToolResult]:
        return _run_module(ctx, module, slug, title)
    run.__name__ = "run_" + slug.replace("-", "_")
    return run


_TOOLS = [
    ("sqli", "adv-sqli", "SQLi Analyzer",
     "Advanced SQL injection analysis: error, boolean and time-based "
     "(confirmed twice with a control request)."),
    ("xss", "adv-xss", "XSS Analyzer",
     "Reflected (context-aware), stored re-fetch and DOM "
     "source-to-sink XSS analysis."),
    ("csrf", "adv-csrf", "CSRF Checker",
     "Missing form tokens, SameSite cookie flags and state change "
     "over GET."),
    ("idor", "adv-idor", "IDOR/BOLA Checker",
     "Two-account comparison and unauthenticated access test on "
     "supplied IDs."),
    ("ssrf", "adv-ssrf", "SSRF Detector",
     "Error-leak and behaviour analysis with optional out-of-band "
     "callback URL."),
    ("ssti", "adv-ssti", "SSTI Detector",
     "Arithmetic canaries for common template engines with "
     "fingerprinting."),
    ("traversal", "adv-traversal", "Path Traversal",
     "Encoded, double-encoded and null-byte variants with harmless "
     "marker files."),
    ("smuggling", "adv-smuggling", "Smuggling Config",
     "Request smuggling configuration analysis: proxy chain, CL/TE "
     "leniency signals, HTTP/2 downgrade exposure."),
    ("misconfig", "adv-misconfig", "Misconfig Scanner",
     "Headers, cookies, CORS, HTTP methods, banners, exposed files "
     "and debug pages."),
    ("api", "adv-api", "API Security",
     "OpenAPI discovery, auth gaps, data exposure, GraphQL "
     "introspection, rate limiting, verbose errors."),
]

PLUGINS = [
    Plugin(slug, name, CATEGORY, description, _make(module, slug, name),
           ["-t/--target", "--allow-private", "--cookie",
            "--second-cookie", "--max-pages", "--delay", "--insecure",
            "--oob-callback", "--stored-submit-url",
            "--stored-view-url"],
           requires_authorization=True)
    for module, slug, name, description in _TOOLS
]
