"""Cross-site scripting detection (reflected, stored and DOM).

Detection only, for authorized testing. A unique inert marker carrying
quote/angle characters is reflected back and checked for unescaped
output; escaped reflection is not a finding. Stored checks run only
when submit/view URLs are explicitly supplied in the config, and the
stored value is the same harmless marker.

Confidence classes: Confirmed only for an unescaped marker in HTML
context on a successful application response with a clean baseline
(or the stored before/after differential); Probable for attribute/
script context reflection and same-block DOM source-to-sink;
Possible for a marker echoed by a blocked/error page, a non-HTML
response, or separated DOM source/sink; Informational for unsafe
JavaScript APIs alone, which are never confirmed XSS by themselves.
"""

import re
from urllib.parse import urlsplit

from ..core.finding import Finding
from ..core.utils import (is_blocked_response, params_of, replace_param,
                          response_block_reason, same_host)

NAME = "xss"
TITLE = "Cross-Site Scripting (XSS)"

MAX_PARAMS = 8
MARKER = "isfxss9z7"
# Marker plus the characters that must be encoded in HTML output.
PAYLOAD = MARKER + "\"'<>"
STORED_MARKER = "isfstored9z7"
STORED_PAYLOAD = STORED_MARKER + "\"'<b>"

_PRIORITY_PARAMS = {
    "q": 0, "query": 0, "search": 0, "keyword": 0, "name": 0,
    "comment": 0, "title": 1, "input": 1, "text": 1, "message": 1,
    "author": 1, "term": 1,
}
_DEPRIORITY_PARAMS = {
    "id", "user_id", "page", "url", "uri", "redirect", "callback",
    "file", "image", "host", "fetch",
}

_SOURCE_RE = re.compile(
    r"location\.(hash|search|href)|document\.(URL|documentURI|referrer)"
    r"|window\.name|location\.toString\(\)"
)
_SINK_RE = re.compile(
    r"\.innerHTML\s*=|\.outerHTML\s*=|document\.write(ln)?\s*\("
    r"|insertAdjacentHTML\s*\(|\beval\s*\(|setTimeout\s*\(\s*[^,)]*\+"
)
_SCRIPT_RE = re.compile(r"<script\b[^>]*>(.*?)</script\s*>",
                        re.IGNORECASE | re.DOTALL)

_REMEDIATION = (
    "Encode all user input for its output context (HTML, attribute, "
    "JavaScript) with a vetted encoder or templating auto-escaping, "
    "validate input server-side, and deploy a Content-Security-Policy "
    "as defence in depth."
)
_DOM_REMEDIATION = (
    "Avoid passing location/document data into innerHTML, document.write "
    "or eval. Use textContent for untrusted text, or sanitize with a "
    "vetted library such as DOMPurify before inserting HTML."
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
        if any(word in path for word in ("search", "comment", "render", "profile")):
            score -= 1
        if any(word in path for word in ("fetch", "proxy", "api", "files")):
            score += 2
        scored.append((score, url, param, value))
    scored.sort(key=lambda item: item[0])
    return [(url, param, value) for _s, url, param, value in scored[:MAX_PARAMS]]


def _context(body, index):
    """Classify where the payload landed: script, attribute or html."""
    before = body[:index]
    last_script = before.lower().rfind("<script")
    last_script_end = before.lower().rfind("</script")
    if last_script > last_script_end:
        return "script"
    last_open = before.rfind("<")
    last_close = before.rfind(">")
    if last_open > last_close:
        return "attribute"
    return "html"


def _content_type(resp):
    header = getattr(resp, "header", None)
    if callable(header):
        try:
            return str(header("Content-Type") or "").lower()
        except Exception:
            return ""
    for name, value in getattr(resp, "headers", None) or []:
        if str(name).lower() == "content-type":
            return str(value).lower()
    return ""


def _classify_reflection(resp, context, stored=False):
    """(confidence, score, severity, note) for a reflected marker.

    Confirmed requires a successful HTML response from the
    application with the marker unescaped in HTML context. A
    blocked/error page echoing the marker, a redirect, or a
    non-HTML body is only a POTENTIAL CANDIDATE; attribute and
    script contexts are probable because breakout depends on the
    exact quoting around the reflection.
    """
    status = int(getattr(resp, "status", 0) or 0)
    block_reason = response_block_reason(resp)
    if block_reason or status >= 400:
        return ("possible", 35, "medium",
                "echoed by a blocked/error page (HTTP {0}{1}), which "
                "did not prove application output encoding".format(
                    status, "; " + block_reason if block_reason else ""))
    if not 200 <= status < 300:
        return ("possible", 40, "medium",
                "reflected on a non-success response (HTTP {0})"
                .format(status))
    content_type = _content_type(resp)
    if content_type and "html" not in content_type:
        return ("possible", 40, "medium",
                "reflected in a non-HTML response ({0})".format(
                    content_type.split(";")[0]))
    if context == "html":
        return ("confirmed", 94 if stored else 92, "high", "")
    if context == "script":
        return ("probable", 75, "high",
                "script-context reflection; breakout depends on the "
                "surrounding JavaScript quoting")
    return ("probable", 72, "high",
            "attribute-context reflection; breakout depends on the "
            "surrounding attribute quoting")


def _reflected(ctx):
    findings = []
    client = ctx.client
    for url, param, _value in _candidates(ctx):
        try:
            baseline = client.get(url)
            if PAYLOAD in (getattr(baseline, "body", "") or ""):
                continue
            # Replace (not append) so the marker is the whole value and
            # endpoints that only echo unknown values still reflect it.
            resp = client.get(replace_param(url, param, PAYLOAD))
            body = getattr(resp, "body", "") or ""
            if getattr(resp, "status", 0) == 0 or PAYLOAD not in body:
                # Marker reflected only in escaped form, or not at all:
                # correctly encoded output, no finding.
                continue
            context = _context(body, body.index(PAYLOAD))
            confidence, score, severity, note = _classify_reflection(
                resp, context)
            prefix = "" if confidence == "confirmed" \
                else "POTENTIAL CANDIDATE: "
            findings.append(Finding(
                module=NAME,
                title="Reflected cross-site scripting",
                severity=severity,
                confidence=confidence,
                confidence_score=score,
                url=url,
                parameter=param,
                evidence="%sMarker %r was reflected unescaped in %s "
                         "context in the response for parameter '%s'%s."
                         % (prefix, PAYLOAD, context, param,
                            " (" + note + ")" if note else ""),
                description="User input is returned in the page without "
                            "context-appropriate encoding, allowing script "
                            "injection via a crafted link.",
                remediation=_REMEDIATION,
            ))
        except Exception:
            continue
    return findings


def _stored(ctx):
    config = ctx.config
    submit_url = getattr(config, "stored_submit_url", "") or ""
    view_url = getattr(config, "stored_view_url", "") or ""
    if not submit_url or not view_url:
        return []
    target = getattr(config, "target", "") or ""
    if target and not (same_host(submit_url, target)
                       and same_host(view_url, target)):
        return []
    param = getattr(config, "stored_param", "comment") or "comment"
    try:
        before = ctx.client.get(view_url)
        if STORED_PAYLOAD in (getattr(before, "body", "") or ""):
            return []  # marker already there; cannot attribute it
        ctx.client.post(submit_url, data={param: STORED_PAYLOAD})
        after = ctx.client.get(view_url)
        body = getattr(after, "body", "") or ""
        if getattr(after, "status", 0) == 0 or STORED_PAYLOAD not in body:
            return []
        context = _context(body, body.index(STORED_PAYLOAD))
        confidence, score, severity, note = _classify_reflection(
            after, context, stored=True)
        prefix = "" if confidence == "confirmed" \
            else "POTENTIAL CANDIDATE: "
        return [Finding(
            module=NAME,
            title="Stored cross-site scripting",
            severity=severity,
            confidence=confidence,
            confidence_score=score,
            url=view_url,
            parameter=param,
            evidence="%sHarmless marker submitted via field '%s' to %s "
                     "was later served unescaped in %s context at %s%s."
                     % (prefix, param, submit_url, context, view_url,
                        " (" + note + ")" if note else ""),
            description="Submitted content is stored and displayed to "
                        "visitors without context-appropriate encoding.",
            remediation=_REMEDIATION,
        )]
    except Exception:
        return []


def _snippet(text, match, width=90):
    start = max(0, match.start() - 30)
    end = min(len(text), match.end() + width)
    return " ".join(text[start:end].split())[:180]


def _dom(ctx):
    findings = []
    seen = set()
    informational = 0
    for page in getattr(ctx, "pages", []) or []:
        try:
            body = getattr(page, "body", "") or ""
            url = getattr(page, "url", "") or ""
            if not body or url in seen:
                continue
            # A blocked/error page's scripts are not the
            # application's DOM surface.
            if int(getattr(page, "status", 0) or 0) >= 400 \
                    or is_blocked_response(page):
                continue
            scripts = _SCRIPT_RE.findall(body)
            same_block = None
            for script in scripts:
                source = _SOURCE_RE.search(script)
                sink = _SINK_RE.search(script)
                if source and sink:
                    same_block = (script, source, sink)
                    break
            if same_block is not None:
                script, source, sink = same_block
                # Static source-to-sink in one block is probable,
                # never confirmed: no data flow was executed.
                seen.add(url)
                findings.append(Finding(
                    module=NAME,
                    title="DOM-based cross-site scripting",
                    severity="medium",
                    confidence="probable",
                    confidence_score=58,
                    url=url,
                    parameter="",
                    evidence="POTENTIAL CANDIDATE: source %r and sink "
                             "%r appear in one script block (data "
                             "flow not executed): %s"
                             % (source.group(0), sink.group(0).strip(),
                                _snippet(script, sink)),
                    description="Client-side code reads "
                                "attacker-controllable data "
                                "(URL/referrer) near a dangerous DOM "
                                "sink; verify the data flow manually.",
                    remediation=_DOM_REMEDIATION,
                ))
                continue
            source = _SOURCE_RE.search(body)
            sink = _SINK_RE.search(body)
            if source and sink:
                seen.add(url)
                findings.append(Finding(
                    module=NAME,
                    title="DOM-based cross-site scripting",
                    severity="medium",
                    confidence="possible",
                    confidence_score=42,
                    url=url,
                    parameter="",
                    evidence="POTENTIAL CANDIDATE: page contains "
                             "source %r and sink %r in separate "
                             "places: %s"
                             % (source.group(0), sink.group(0).strip(),
                                _snippet(body, sink)),
                    description="Client-side code contains an "
                                "attacker-controllable source and a "
                                "dangerous DOM sink; whether data "
                                "flows between them was not proven.",
                    remediation=_DOM_REMEDIATION,
                ))
            elif sink and informational < 3:
                # An unsafe JavaScript API alone is informational,
                # never confirmed XSS.
                seen.add(url)
                informational += 1
                findings.append(Finding(
                    module=NAME,
                    title="Unsafe JavaScript API usage",
                    severity="info",
                    confidence="informational",
                    confidence_score=20,
                    url=url,
                    parameter="",
                    evidence="Page uses sink %r with no "
                             "attacker-controllable source found: %s"
                             % (sink.group(0).strip(),
                                _snippet(body, sink)),
                    description="A dangerous DOM sink is present. On "
                                "its own this is not cross-site "
                                "scripting; it matters only if "
                                "untrusted data reaches it.",
                    remediation=_DOM_REMEDIATION,
                ))
        except Exception:
            continue
    return findings


def run(ctx):
    findings = []
    for check in (_reflected, _stored, _dom):
        try:
            findings.extend(check(ctx))
        except Exception:
            continue
    return findings
