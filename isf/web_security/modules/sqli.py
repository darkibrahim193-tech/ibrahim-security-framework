"""SQL injection detection (error, boolean and time based).

Detection only, for authorized testing. Probes are appended to the
original parameter value and never modify data: a quote, a true/false
condition pair, and a short SLEEP canary confirmed twice against
control requests.

Confirmed findings require control/canary differential evidence on
responses that reached the application: a database error must be
absent from the baseline and from a benign control probe, boolean
pairs must repeat with matching non-blocked statuses, and the time
canary must beat its control twice. A WAF/block/error page that
merely contains database-error text is a POTENTIAL CANDIDATE at
most, never a confirmed finding.
"""

import html
import re
import time
from urllib.parse import urlsplit

from ..core.finding import Finding
from ..core.utils import (append_param, is_blocked_response, params_of,
                          response_block_reason, similarity)

NAME = "sqli"
TITLE = "SQL Injection"

MAX_PARAMS = 8
SLEEP_SECONDS = 2

_DB_ERRORS = [
    r"sql syntax error",
    r"syntax error near",
    r"you have an error in your sql",
    r"mysql_fetch|mysqli?_|mysql server",
    r"postgresql.*error|pg_query|psql:",
    r"sqlite3?\.|sqlite error|unrecognized token",
    r"ora-\d{4,5}",
    r"microsoft ole db|odbc.*driver|sql server.*error",
    r"unclosed quotation mark",
    r"quoted string not properly terminated",
    r"warning:.*\b(sql|mysql|pg_|oci_)",
    r"division by zero.*sql|invalid query",
]
_DB_ERROR_RE = re.compile("|".join(_DB_ERRORS), re.IGNORECASE)

# Parameters / paths most likely to reach a database query come first so
# the capped budget is spent where it matters.
_PRIORITY_PARAMS = {
    "q": 0, "query": 0, "search": 0, "keyword": 0, "id": 0,
    "user_id": 0, "userid": 0, "product_id": 0, "item": 1,
    "name": 1, "user": 1, "username": 1, "category": 1, "cat": 1,
    "title": 1, "page": 2, "sort": 2, "order": 2, "filter": 2,
}
_DEPRIORITY_PARAMS = {
    "url", "uri", "redirect", "callback", "file", "image", "host",
    "fetch", "src", "link", "target",
}

_REMEDIATION = (
    "Use parameterized queries / prepared statements for every database "
    "query and never build SQL by string concatenation. Apply least-"
    "privilege database accounts and return generic error pages."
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
        key = (parts.netloc, parts.path, param.lower())
        if key in seen:
            continue
        seen.add(key)
        low = param.lower()
        score = _PRIORITY_PARAMS.get(low, 3)
        if low in _DEPRIORITY_PARAMS:
            score = 9
        path = parts.path.lower()
        if any(word in path for word in ("search", "product", "user", "item", "query")):
            score -= 1
        if any(word in path for word in ("fetch", "proxy", "redirect", "render", "files")):
            score += 2
        scored.append((score, url, param, value))
    scored.sort(key=lambda item: item[0])
    return [(url, param, value) for _score, url, param, value in scored[:MAX_PARAMS]]


def _normalise(body, removals):
    text = body or ""
    for item in removals:
        if item:
            text = text.replace(item, " ")
            text = text.replace(html.escape(item, quote=True), " ")
    return text


def _elapsed(client, url):
    start = time.time()
    resp = client.get(url)
    wall = time.time() - start
    elapsed = getattr(resp, "elapsed", 0.0) or 0.0
    # Prefer the client's own timing; fall back to wall clock.
    return resp, (elapsed if elapsed > 0 else wall)


def _usable(resp):
    """Response reached the application (not a block/challenge page)."""
    status = int(getattr(resp, "status", 0) or 0)
    return status != 0 and not is_blocked_response(resp)


def _error_based(client, url, param, value, baseline):
    if not _usable(baseline):
        return None
    probe_url = append_param(url, param, "'")
    resp = client.get(probe_url)
    if getattr(resp, "status", 0) == 0:
        return None
    match = _DB_ERROR_RE.search(resp.body or "")
    if not match:
        return None
    if _DB_ERROR_RE.search(baseline.body or ""):
        return None  # error text already present without the probe
    status = int(getattr(resp, "status", 0) or 0)
    block_reason = response_block_reason(resp)
    if block_reason or status in (401, 403):
        # A WAF/block page quoting database-error text (often while
        # echoing the blocked probe) is not application evidence.
        return Finding(
            module=NAME,
            title="SQL injection (error-based)",
            severity="medium",
            confidence="possible",
            confidence_score=35,
            url=url,
            parameter=param,
            evidence="POTENTIAL CANDIDATE: the quote probe for "
                     "parameter '%s' was answered by a blocked page "
                     "(HTTP %s%s) containing database-error text %r. "
                     "The response did not reach the application, "
                     "so this is not confirmed."
                     % (param, status,
                        "; " + block_reason if block_reason else "",
                        match.group(0)[:120]),
            description="A blocking layer answered the probe; whether "
                        "the parameter reaches a SQL query could not "
                        "be verified from this response.",
            remediation=_REMEDIATION,
        )
    # Control differential: a benign suffix must not produce the
    # error. Without that, an error page that always mentions a
    # database (but was absent from this baseline) could mislead.
    control = client.get(append_param(url, param, "isfcontrol9z7"))
    if getattr(control, "status", 0) == 0 or not _usable(control):
        return Finding(
            module=NAME,
            title="SQL injection (error-based)",
            severity="high",
            confidence="probable",
            confidence_score=65,
            url=url,
            parameter=param,
            evidence="POTENTIAL CANDIDATE: appending a single quote "
                     "to parameter '%s' produced a database error "
                     "%r absent from the baseline, but the benign "
                     "control probe did not complete, so the "
                     "differential is unconfirmed."
                     % (param, match.group(0)[:120]),
            description="The application may build SQL queries from "
                        "user input without parameterization, leaking "
                        "database error messages.",
            remediation=_REMEDIATION,
        )
    if _DB_ERROR_RE.search(control.body or ""):
        return None  # benign control errors too: not probe-specific
    return Finding(
        module=NAME,
        title="SQL injection (error-based)",
        severity="high",
        confidence="confirmed",
        confidence_score=92,
        url=url,
        parameter=param,
        evidence="Appending a single quote to parameter '%s' produced a "
                 "database error: %r (absent from the baseline and "
                 "from the benign control probe)."
                 % (param, match.group(0)[:120]),
        description="The application appears to build SQL queries from "
                    "user input without parameterization, leaking database "
                    "error messages.",
        remediation=_REMEDIATION,
    )


def _boolean_pair(client, url, param, value, baseline):
    true_suffix = "' AND '1'='1"
    false_suffix = "' AND '1'='2"
    true_resp = client.get(append_param(url, param, true_suffix))
    false_resp = client.get(append_param(url, param, false_suffix))
    if not _usable(true_resp) or not _usable(false_resp):
        return None
    # A status split (e.g. the false probe alone hits a WAF 403)
    # is a blocking difference, not a boolean SQL difference.
    if int(true_resp.status or 0) != int(false_resp.status or 0):
        return None
    if int(true_resp.status or 0) >= 400:
        return None
    removals = [value, value + true_suffix, value + false_suffix,
                true_suffix, false_suffix]
    base = _normalise(baseline.body, removals)
    true_body = _normalise(true_resp.body, removals)
    false_body = _normalise(false_resp.body, removals)
    sim_true_base = similarity(true_body, base)
    sim_false_base = similarity(false_body, base)
    sim_true_false = similarity(true_body, false_body)
    # True condition should look like the original page, the false one
    # should clearly differ, and true/false must differ from each other
    # (this last check rejects pages that merely echo the input).
    if not (sim_true_base >= 0.80
            and sim_true_base - sim_false_base >= 0.15
            and sim_true_false <= 0.90):
        return None
    return sim_true_base, sim_false_base, sim_true_false


def _boolean_based(client, url, param, value, baseline):
    if not _usable(baseline) or int(baseline.status or 0) >= 400:
        return None
    first = _boolean_pair(client, url, param, value, baseline)
    if first is None:
        return None
    # Repeat once to confirm the difference is stable, not page noise.
    second = _boolean_pair(client, url, param, value, baseline)
    if second is None:
        return None
    return Finding(
        module=NAME,
        title="SQL injection (boolean-based)",
        severity="high",
        confidence="confirmed",
        confidence_score=90,
        url=url,
        parameter=param,
        evidence="True condition similarity to baseline %.2f vs false "
                 "condition %.2f (true/false similarity %.2f), reproduced "
                 "on a second pair of requests."
                 % (first[0], first[1], first[2]),
        description="The response changes with an injected true/false SQL "
                    "condition appended to the parameter value, indicating "
                    "the input reaches a SQL query.",
        remediation=_REMEDIATION,
    )


def _time_based(client, url, param, value):
    suffix = "' AND SLEEP(%d)-- " % SLEEP_SECONDS
    probe_url = append_param(url, param, suffix)
    timings = []
    for _round in range(2):
        control_resp, control_time = _elapsed(client, url)
        probe_resp, probe_time = _elapsed(client, probe_url)
        if not _usable(probe_resp) or not _usable(control_resp):
            return None
        if int(probe_resp.status or 0) != int(control_resp.status or 0):
            return None
        if int(probe_resp.status or 0) >= 400:
            return None
        timings.append((control_time, probe_time))
        # Each round must independently show the injected delay.
        if probe_time < SLEEP_SECONDS - 0.25:
            return None
        if probe_time - control_time < SLEEP_SECONDS - 0.5:
            return None
    return Finding(
        module=NAME,
        title="SQL injection (time-based)",
        severity="high",
        confidence="confirmed",
        confidence_score=93,
        url=url,
        parameter=param,
        evidence="SLEEP(%d) canary delayed responses to %.2fs and %.2fs "
                 "against control timings of %.2fs and %.2fs."
                 % (SLEEP_SECONDS, timings[0][1], timings[1][1],
                    timings[0][0], timings[1][0]),
        description="An injected SLEEP condition appended to the parameter "
                    "value reliably delays the response, indicating the "
                    "input reaches a SQL query.",
        remediation=_REMEDIATION,
    )


def run(ctx):
    findings = []
    client = ctx.client
    for url, param, value in _candidates(ctx):
        try:
            baseline = client.get(url)
            if getattr(baseline, "status", 0) == 0:
                continue
            finding = _error_based(client, url, param, value, baseline)
            if finding is None:
                finding = _boolean_based(client, url, param, value, baseline)
            if finding is None:
                # Time-based only when error/boolean were inconclusive.
                finding = _time_based(client, url, param, value)
            if finding is not None:
                findings.append(finding)
        except Exception:
            continue
    return findings
