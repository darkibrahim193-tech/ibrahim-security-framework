"""Server-side request forgery detection with a harmless canary.

Detection only, for authorized testing. The only values ever sent are
the operator-supplied out-of-band callback or a reserved .invalid
canary host that cannot resolve to any real service. Cloud metadata
endpoints and internal addresses are never probed.
"""

import re
from urllib.parse import urlsplit

from ..core.finding import Finding
from ..core.utils import (is_blocked_response, params_of, replace_param,
                          similarity)

NAME = "ssrf"
TITLE = "Server-Side Request Forgery (SSRF)"

MAX_PARAMS = 6
DEFAULT_CANARY = "http://canary.invalid/isf-canary"

_URL_PARAMS = {
    "url", "uri", "fetch", "redirect", "callback", "image", "file",
    "host", "target", "dest", "destination", "link", "src", "source",
    "endpoint", "webhook", "proxy", "load", "import", "preview",
    "remote", "download", "feed", "avatar", "picture",
}
_FETCH_PATH_WORDS = ("fetch", "proxy", "load", "import", "preview",
                     "webhook", "redirect", "download", "remote")

# A marker that only appears if the server actually fetched the canary;
# it is deliberately not part of the value we send, so simple echoing
# of the parameter cannot trigger it.
_FETCHED_MARKER_RE = re.compile(r"ISF-CANARY-OK|fetched\s*:\s*\S*canary",
                                re.IGNORECASE)
_ERROR_LEAK_RE = re.compile(
    r"internal-host|connection refused|upstream error|failed to fetch"
    r"|could not (resolve|connect|fetch)|name resolution|getaddrinfo"
    r"|errno|socket error|timed out connecting|connection reset by peer"
    r"|no route to host|network is unreachable|fetch failed",
    re.IGNORECASE)

_REMEDIATION = (
    "Do not fetch arbitrary user-supplied URLs. Use an allowlist of "
    "hosts/schemes, resolve and validate the destination before "
    "connecting, block private/link-local ranges, disable redirects "
    "to unvalidated locations, and return generic errors."
)


def _candidates(ctx):
    try:
        items = list(ctx.param_urls())
    except Exception:
        items = []
        for page in getattr(ctx, "pages", []) or []:
            for key, value in params_of(getattr(page, "url", "")):
                items.append((page.url, key, value))
    seen = set()
    scored = []
    for url, param, value in items:
        if not url or not param:
            continue
        parts = urlsplit(url)
        path = parts.path.lower()
        fetch_like = any(word in path for word in _FETCH_PATH_WORDS)
        if param.lower() not in _URL_PARAMS and not fetch_like:
            continue
        key = (parts.netloc, parts.path, param.lower())
        if key in seen:
            continue
        seen.add(key)
        score = 3
        if fetch_like:
            score -= 2
        if param.lower() in ("url", "uri", "fetch", "callback"):
            score -= 1
        scored.append((score, url, param, value))
    scored.sort(key=lambda item: item[0])
    return [(url, param, value)
            for _s, url, param, value in scored[:MAX_PARAMS]]


def _check(ctx, url, param, canary):
    client = ctx.client
    baseline = client.get(url)
    if getattr(baseline, "status", 0) == 0 \
            or is_blocked_response(baseline):
        return None
    resp = client.get(replace_param(url, param, canary))
    status = getattr(resp, "status", 0) or 0
    if status == 0:
        return None
    body = resp.body or ""
    base_body = baseline.body or ""
    blocked = is_blocked_response(resp)

    # 1. Canary actually fetched: the exact fetched marker (never
    #    part of the value sent) present on a successful
    #    application response and absent from the baseline. A
    #    weaker "fetched: ...canary" phrase, or any marker on a
    #    blocked/error page, is only a candidate: echo and WAF
    #    pages can produce both without any server-side fetch.
    marker = _FETCHED_MARKER_RE.search(body)
    if marker and "isf-canary-ok" not in canary.lower() \
            and not _FETCHED_MARKER_RE.search(base_body):
        exact = "isf-canary-ok" in body.lower()
        if exact and not blocked and 200 <= status < 300:
            confidence, score, severity = "confirmed", 93, "high"
            prefix = ""
        elif blocked or status >= 400:
            confidence, score, severity = "possible", 35, "medium"
            prefix = "POTENTIAL CANDIDATE: "
        else:
            confidence, score, severity = "probable", 68, "high"
            prefix = "POTENTIAL CANDIDATE: "
        return Finding(
            module=NAME,
            title="Server-side request forgery",
            severity=severity,
            confidence=confidence,
            confidence_score=score,
            url=url,
            parameter=param,
            evidence="%sSupplying the harmless canary via parameter "
                     "'%s' returned the fetched-canary marker %r "
                     "(HTTP %s, absent from the baseline)%s."
                     % (prefix, param, marker.group(0)[:80], status,
                        ", showing the server requested the supplied "
                        "URL" if confidence == "confirmed" else
                        "; a blocked/error or echo page can produce "
                        "this without a server-side fetch"),
            description="The server fetches arbitrary URLs supplied in "
                        "this parameter, which can be abused to reach "
                        "internal services.",
            remediation=_REMEDIATION,
        )

    # 2. Error leak: upstream/internal error naming our canary or a
    #    connection failure that the baseline did not produce.
    error = _ERROR_LEAK_RE.search(body)
    if error:
        canary_host = urlsplit(canary).netloc or canary
        mentions_canary = canary in body or (
            canary_host and canary_host in body)
        new_error = not _ERROR_LEAK_RE.search(base_body)
        if mentions_canary or new_error:
            if blocked or status in (401, 403, 429):
                # A WAF/block page naming the canary and a
                # connection error is the blocker talking, not
                # evidence the application fetched anything.
                confidence, score, severity = "possible", 35, "medium"
            else:
                confidence, score, severity = "probable", 68, "high"
            return Finding(
                module=NAME,
                title="Server-side request forgery",
                severity=severity,
                confidence=confidence,
                confidence_score=score,
                url=url,
                parameter=param,
                evidence="POTENTIAL CANDIDATE: supplying the harmless "
                         "canary via parameter '%s' produced an "
                         "upstream error (%r, HTTP %s)%s."
                         % (param, error.group(0)[:80], status,
                            " naming the canary value" if mentions_canary
                            else " absent from the baseline"),
                description="The server attempts to fetch URLs supplied "
                            "in this parameter and leaks internal "
                            "connection errors.",
                remediation=_REMEDIATION,
            )

    # 3. Behaviour change only: weak signal, reported as possible.
    #    A blocked probe is a coverage event, not a behaviour
    #    signal, so it produces no finding here.
    if blocked:
        return None
    base_status = getattr(baseline, "status", 0) or 0
    if status != base_status and (
            status >= 500 or similarity(body, base_body) < 0.50):
        return Finding(
            module=NAME,
            title="Possible server-side request forgery",
            severity="medium",
            confidence="possible",
            confidence_score=42,
            url=url,
            parameter=param,
            evidence="POTENTIAL CANDIDATE: replacing parameter '%s' "
                     "with the harmless canary "
                     "changed the response from HTTP %s to HTTP %s "
                     "(body similarity %.2f)."
                     % (param, base_status, status,
                        similarity(body, base_body)),
            description="The response behaviour changes when a URL value "
                        "is supplied in this parameter, which may "
                        "indicate server-side fetching.",
            remediation=_REMEDIATION,
        )
    return None


def run(ctx):
    canary = (getattr(ctx.config, "oob_callback", "") or "").strip() \
        or DEFAULT_CANARY
    findings = []
    for url, param, _value in _candidates(ctx):
        try:
            finding = _check(ctx, url, param, canary)
            if finding is not None:
                findings.append(finding)
        except Exception:
            continue
    return findings
