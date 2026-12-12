"""CSRF posture checks: anti-CSRF tokens, cookie flags, GET actions.

Detection only, for authorized testing. This module never submits a
form or triggers a state change; it inspects forms, links and
Set-Cookie headers already collected by the crawler.

Passive inspection can never confirm CSRF (header-based tokens and
Origin checks are invisible here), so findings are probable or
possible POTENTIAL CANDIDATEs. Forms and cookies on blocked/error
pages, login/search forms, and forms posting to another origin are
not reported.
"""

import re
from urllib.parse import urlsplit

from ..core.finding import Finding
from ..core.utils import (extract_forms, extract_links,
                          is_blocked_response, params_of, same_host)

NAME = "csrf"
TITLE = "Cross-Site Request Forgery (CSRF)"

_TOKEN_NAME_RE = re.compile(
    r"(csrf|xsrf|authenticity|_token|token|nonce)", re.IGNORECASE)
_STATE_CHANGE_WORDS = (
    "transfer", "delete", "remove", "update", "change", "password",
    "withdraw", "pay", "send-money", "edit-account",
)

_FORM_REMEDIATION = (
    "Add an unpredictable per-session anti-CSRF token to every "
    "state-changing form and verify it server-side; also set session "
    "cookies with SameSite=Lax or Strict."
)
_COOKIE_REMEDIATION = (
    "Set session cookies with SameSite=Lax or Strict, Secure and "
    "HttpOnly so they are not sent on cross-site requests or exposed "
    "to scripts and plaintext transport."
)
_GET_REMEDIATION = (
    "Perform state changes only via POST (or another non-safe method) "
    "protected by an anti-CSRF token; GET requests must be safe and "
    "idempotent."
)


_AUTH_SEARCH_RE = re.compile(
    r"(login|log-in|signin|sign-in|auth|search|query)",
    re.IGNORECASE)
_SESSION_COOKIE_RE = re.compile(
    r"(session|auth|token|sid|jwt|remember)", re.IGNORECASE)


def _pages(ctx):
    """Collected application pages (not blocked/error pages)."""
    return [p for p in (getattr(ctx, "pages", []) or [])
            if getattr(p, "body", None)
            and int(getattr(p, "status", 0) or 0) < 400
            and not is_blocked_response(p)]


def _has_token(form):
    for name in form.get("inputs") or []:
        if _TOKEN_NAME_RE.search(name or ""):
            return True
    # Fall back to the raw form HTML for hidden token inputs the
    # extractor may not have listed.
    html = form.get("html") or ""
    for match in re.finditer(r"<input\b[^>]*>", html, re.IGNORECASE):
        tag = match.group(0)
        if _TOKEN_NAME_RE.search(tag) and re.search(
                r"type\s*=\s*[\"']?hidden", tag, re.IGNORECASE):
            return True
    return False


def _form_findings(ctx):
    findings = []
    seen = set()
    for page in _pages(ctx):
        try:
            forms = extract_forms(page.body, page.url)
        except Exception:
            continue
        for form in forms or []:
            try:
                method = (form.get("method") or "get").lower()
                action = form.get("action") or page.url
                if method not in ("post", "put", "patch", "delete"):
                    continue
                # A form posting to another origin is outside the
                # declared scope and not this site's CSRF surface.
                if not same_host(action, page.url):
                    continue
                haystack = " ".join(
                    [urlsplit(action).path]
                    + list(form.get("inputs") or []))
                if _AUTH_SEARCH_RE.search(haystack):
                    continue  # login/search form, not a state change
                key = (method, action)
                if key in seen:
                    continue
                seen.add(key)
                if _has_token(form):
                    continue  # token present: no finding for this form
                inputs = ", ".join(form.get("inputs") or []) or "(none)"
                state_changing = any(
                    word in haystack.lower()
                    for word in _STATE_CHANGE_WORDS)
                findings.append(Finding(
                    module=NAME,
                    title="State-changing form without anti-CSRF token",
                    severity="medium",
                    confidence="probable",
                    confidence_score=62 if state_changing else 52,
                    url=action,
                    parameter="",
                    evidence="POTENTIAL CANDIDATE: %s form at %s "
                             "(fields: %s) has no hidden csrf/token "
                             "input. Header-based tokens cannot be "
                             "seen passively."
                             % (method.upper(), page.url, inputs),
                    description="A state-changing form carries no "
                                "anti-CSRF token, so a cross-site page "
                                "may be able to submit it with the "
                                "victim's session.",
                    remediation=_FORM_REMEDIATION,
                ))
            except Exception:
                continue
    return findings


def _cookie_findings(ctx):
    findings = []
    seen = set()
    for page in _pages(ctx):
        headers = getattr(page, "headers", None) or []
        for name, value in headers:
            try:
                if (name or "").lower() != "set-cookie" or not value:
                    continue
                parts = [part.strip() for part in value.split(";")]
                cookie_name = parts[0].split("=", 1)[0].strip() if parts else ""
                if not cookie_name:
                    continue
                attrs = {}
                for part in parts[1:]:
                    if "=" in part:
                        key, val = part.split("=", 1)
                        attrs[key.strip().lower()] = val.strip()
                    elif part:
                        attrs[part.lower()] = ""
                samesite = attrs.get("samesite", "")
                if samesite.lower() in ("lax", "strict"):
                    continue  # SameSite present: no cookie finding
                flags = (samesite.lower(), "secure" in attrs,
                         "httponly" in attrs)
                key = (cookie_name.lower(), flags)
                if key in seen:
                    continue
                seen.add(key)
                # Evidence names the cookie and flags only, never its value.
                notes = []
                notes.append("SameSite=%s" % samesite if samesite
                             else "SameSite missing")
                notes.append("Secure present" if "secure" in attrs
                             else "Secure missing")
                notes.append("HttpOnly present" if "httponly" in attrs
                             else "HttpOnly missing")
                session_cookie = bool(
                    _SESSION_COOKIE_RE.search(cookie_name))
                findings.append(Finding(
                    module=NAME,
                    title="Cookie without SameSite protection",
                    severity="low" if session_cookie else "info",
                    confidence="probable" if session_cookie
                    else "informational",
                    confidence_score=65 if session_cookie else 25,
                    url=page.url,
                    parameter="",
                    evidence="%sSet-Cookie '%s' at %s: %s."
                             % ("POTENTIAL CANDIDATE: "
                                if session_cookie else "",
                                cookie_name, page.url,
                                "; ".join(notes)),
                    description="A cookie is set without an effective "
                                "SameSite attribute, so browsers may send "
                                "it on cross-site requests.",
                    remediation=_COOKIE_REMEDIATION,
                ))
            except Exception:
                continue
    return findings


def _is_state_change_path(url):
    path = urlsplit(url).path.lower()
    segments = [seg for seg in re.split(r"[^a-z0-9]+", path) if seg]
    return any(word in segments or word in path
               for word in _STATE_CHANGE_WORDS)


def _get_state_change_findings(ctx):
    findings = []
    seen = set()
    candidates = []
    for page in _pages(ctx):
        try:
            for link in extract_links(page.body, page.url) or []:
                candidates.append((link, page.url, "link"))
        except Exception:
            pass
        try:
            for form in extract_forms(page.body, page.url) or []:
                if (form.get("method") or "get").lower() == "get":
                    action = form.get("action") or page.url
                    if form.get("inputs"):
                        candidates.append((action, page.url, "GET form"))
        except Exception:
            pass
    for url, source_page, kind in candidates:
        try:
            if url in seen or not _is_state_change_path(url):
                continue
            if not same_host(url, source_page):
                continue  # outside the declared scope

            params = params_of(url)
            if kind == "link" and not params:
                continue  # plain navigation to e.g. a password page
            seen.add(url)
            param_names = ", ".join(k for k, _v in params) or "(form fields)"
            findings.append(Finding(
                module=NAME,
                title="State change possible over GET",
                severity="medium",
                confidence="possible",
                confidence_score=42,
                url=url,
                parameter="",
                evidence="POTENTIAL CANDIDATE: %s on %s targets %s "
                         "with parameter(s): %s."
                         % (kind.capitalize(), source_page, url, param_names),
                description="A state-changing action appears reachable "
                            "through a GET request with parameters, which "
                            "can be triggered cross-site by simply "
                            "loading a URL.",
                remediation=_GET_REMEDIATION,
            ))
        except Exception:
            continue
    return findings


def run(ctx):
    findings = []
    for check in (_form_findings, _cookie_findings,
                  _get_state_change_findings):
        try:
            findings.extend(check(ctx))
        except Exception:
            continue
    return findings
