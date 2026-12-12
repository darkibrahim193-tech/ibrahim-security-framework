"""Server-Side Template Injection (SSTI) detection.

Detection only: harmless arithmetic canaries (7*7, confirmed with 8*8)
are appended to parameter values on authorized targets. No template
code beyond simple multiplication is ever sent.

Confirmed requires both canaries evaluated on successful
application responses, with neither result present in the
baseline. A single evaluated canary is a probable POTENTIAL
CANDIDATE; numbers appearing on a WAF/block/error page confirm
nothing.
"""

import re

from ..core.finding import Finding
from ..core.utils import append_param, is_blocked_response

NAME = "ssti"
TITLE = "Server-Side Template Injection (SSTI)"

# (canary_7, canary_8, engine hint)
CANARIES = [
    ("{{7*7}}", "{{8*8}}", "Jinja2 / Twig / Nunjucks style {{ }} syntax"),
    ("${7*7}", "${8*8}", "Freemarker / Velocity / JSP EL style ${ } syntax"),
    ("#{7*7}", "#{8*8}", "Ruby / Thymeleaf / Spring EL style #{ } syntax"),
    ("<%= 7*7 %>", "<%= 8*8 %>", "ERB / EJS / JSP style <%= %> syntax"),
]

MAX_PARAMS = 20


def _contains_number(body, number):
    return re.search(r"(?<!\d)%s(?!\d)" % number, body or "") is not None


def _usable(resp):
    status = int(getattr(resp, "status", 0) or 0)
    return 200 <= status < 400 and not is_blocked_response(resp)


def _snippet(body, number):
    match = re.search(r"(?<!\d)%s(?!\d)" % number, body or "")
    if not match:
        return ""
    start = max(0, match.start() - 60)
    end = min(len(body), match.end() + 60)
    return body[start:end].replace("\n", " ").strip()[:160]


def run(ctx):
    findings = []
    seen = set()
    targets = []
    for url, param, _value in ctx.param_urls():
        key = (url, param)
        if key in seen:
            continue
        seen.add(key)
        targets.append((url, param))
        if len(targets) >= MAX_PARAMS:
            break

    for url, param in targets:
        baseline = ctx.client.get(url)
        if not _usable(baseline):
            continue  # blocked/error baseline: no usable surface
        baseline_body = baseline.body if baseline else ""
        if _contains_number(baseline_body, "49") \
                or _contains_number(baseline_body, "64"):
            continue  # results already on the page: no differential
        for canary7, canary8, hint in CANARIES:
            probe_url = append_param(url, param, canary7)
            resp = ctx.client.get(probe_url)
            if not resp or not resp.body or not _usable(resp):
                continue
            # Evaluated: result present, literal canary absent.
            if canary7 in resp.body:
                continue
            if not _contains_number(resp.body, "49"):
                continue
            # Confirm with a second, different arithmetic canary to cut
            # false positives (e.g. a page that always contains "49").
            confirm_url = append_param(url, param, canary8)
            confirm = ctx.client.get(confirm_url)
            confirmed = bool(
                confirm
                and confirm.body
                and _usable(confirm)
                and canary8 not in confirm.body
                and _contains_number(confirm.body, "64")
            )
            confidence = "confirmed" if confirmed else "probable"
            evidence = (
                "%sCanary %s evaluated to 49 (%s)%s"
                % (
                    "" if confirmed else "POTENTIAL CANDIDATE: ",
                    canary7,
                    _snippet(resp.body, "49"),
                    "; second canary %s evaluated to 64, neither "
                    "result present in the baseline" % canary8
                    if confirmed
                    else "; second canary did not confirm",
                )
            )
            findings.append(
                Finding(
                    module=NAME,
                    title="Server-Side Template Injection",
                    severity="high",
                    confidence=confidence,
                    confidence_score=93 if confirmed else 62,
                    url=url,
                    parameter=param,
                    evidence=evidence[:300],
                    description=(
                        "User input in parameter '%s' is evaluated by a "
                        "server-side template engine (%s). Arithmetic "
                        "canaries were rendered as their results instead "
                        "of being shown literally." % (param, hint)
                    ),
                    remediation=(
                        "Never pass user input as a template string. Render "
                        "fixed templates with user data supplied only as "
                        "escaped variables, and use a sandboxed template "
                        "engine configuration."
                    ),
                )
            )
            break  # one finding per parameter
    return findings
