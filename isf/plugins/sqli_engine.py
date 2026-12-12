"""ISF Option 24 engine: Web Input Discovery and SQL Injection
Assessment Engine (SQLi / XSS Checker, slug ``sqli-xss``).

This module is the modular, testable core behind
``isf.plugins.ethical_tools.probe_sqli_xss`` / ``run_sqli_xss``.
It keeps the original non-destructive approach and adds:

* Input discovery: GET query parameters (duplicates preserved),
  HTML forms (GET and POST, via the standard-library ``html.parser``),
  and JSON inputs (top-level keys, depth <= 2). Every input carries
  its source, so a report can tell a real parameter from the
  synthetic default parameter ``q``.
* SQLi assessment: database-error patterns, baseline comparison,
  boolean differential analysis (a true/false condition pair) and
  controlled response-time anomaly detection (timing is only ever
  *measured* — no SLEEP() / BENCHMARK() or other delay-inducing
  payload is ever sent).
* Scope and safety: same-host only, explicit authorization is
  enforced by the caller (``ToolContext.require_authorization``),
  conservative rate limiting, a request limit, fail-fast transport
  (no retries on 429 / 5xx) and a stop when the scope cannot be
  verified. Probing is GET / query-parameter only by default:
  discovered POST forms (and JSON inputs, which are probed with a
  POST) are submitted only when the operator explicitly opts in
  (``probe_post_forms`` / ``--probe-post-forms``), and even then
  state-changing forms (login, password, transfer/payment,
  delete/remove, logout, register, checkout) and
  hidden-field-heavy forms are skipped and reported, never
  submitted. Target authorization is not permission to submit
  every form on a page.
* Coverage: discovered / assessed / skipped / failed counts, a
  coverage percentage, and inconclusive results with reasons.
  Coverage is never reported as complete while inputs remain
  untested.

Safety limits (honest by design):

* Findings are always ``POTENTIAL CANDIDATE`` with a confidence
  score (0-100) and severity ``Medium`` at most. This scanner never
  exploits, extracts, modifies or deletes data, never bypasses
  authentication, and therefore can never report a "verified
  vulnerability" — only a candidate that needs manual verification.
* No JavaScript is executed, so inputs rendered only by JavaScript
  are not discovered; that coverage note is reported with the result.
* Only the Python standard library plus ``requests`` (already a
  project dependency) is used. No BeautifulSoup, no new dependency.
"""

from __future__ import annotations

import json
import re
import time
from html.parser import HTMLParser
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse

import requests

from isf.core.utils import (
    MAX_RESPONSE_BYTES,
    DNSResolutionError,
    RedirectBlockedError,
    SSRFBlockedError,
    get_session,
    normalize_url,
    safe_fetch,
    safe_post,
)

# ---------------------------------------------------------------------------
# Constants (re-exported by isf.plugins.ethical_tools for compatibility)
# ---------------------------------------------------------------------------

SQLI_ERROR_PATTERNS = [
    (r"you have an error in your sql syntax", "MySQL syntax error"),
    (r"warning: mysql", "MySQL warning"),
    (r"unclosed quotation mark after the character string", "MSSQL error"),
    (r"ORA-01756|ORA-00933|ORA-00936", "Oracle error"),
    (r"SQLite.*error|sqlite3\.OperationalError", "SQLite error"),
    (r"PG::SyntaxError|unterminated quoted string", "PostgreSQL error"),
    (r"supplied argument is not a valid MySQL", "MySQL error"),
    (r"Microsoft OLE DB Provider", "OLE DB error"),
    (r"java\.sql\.SQLException", "JDBC SQL error"),
    (r"SQLSTATE\[\d+\]|SQL syntax.*MySQL", "MySQL error"),
    (r"Warning: pg_|PostgreSQL.*ERROR", "PostgreSQL error"),
    (r"Microsoft SQL Server.*[Ee]rror|ODBC SQL Server Driver", "MSSQL error"),
]

XSS_TOKEN = "isfxss7d3"
XSS_PAYLOAD = XSS_TOKEN + "<script>alert(1)</script>"
SQLI_PROBES = ["'", "1' OR '1'='1"]
# Boolean differential pair: appended to the original value. The
# "true" condition must behave like the baseline; the "false"
# condition must behave differently. Neither extracts data.
BOOLEAN_TRUE_PROBE = "' AND '1'='1"
BOOLEAN_FALSE_PROBE = "' AND '1'='2"
MAX_TEST_PARAMS = 4
DEFAULT_MAX_REQUESTS = 60
DEFAULT_MIN_DELAY = 0.3
# A probe is a timing anomaly only when it is much slower than the
# baseline (3x, and at least 2 seconds slower). One slow response is
# reported as inconclusive, never as a finding on its own.
TIMING_RATIO = 3.0
TIMING_MIN_EXTRA_MS = 2000.0
MAX_JSON_DEPTH = 2

# Payload fragments that must never appear in any probe we send.
FORBIDDEN_PAYLOAD_FRAGMENTS = (
    "sleep(", "benchmark(", "pg_sleep", "waitfor delay", "union select",
    "drop table", "delete from", "insert into", "update ", "into outfile",
    "load_file", "--", "/*",
)

# Input types that are discovered but never probed.
_SKIPPED_INPUT_TYPES = {"submit", "button", "reset", "image", "file"}

# ---------------------------------------------------------------------------
# Form safety classification (H-4)
#
# Authorization to test a target is not permission to submit every
# form on the page. POST forms are probed only on explicit opt-in,
# and state-changing / hidden-field-heavy forms are never submitted
# at all. A clearly search/filter form is the safe shape that the
# opt-in exists for.
# ---------------------------------------------------------------------------

# Keywords that always mark a form as state-changing, wherever they
# appear in the action or a field name (separators removed before
# matching, so "delete_account" and "sign-in" match). A search
# shape never rescues these, and a password-type field always
# counts.
_HARD_STATE_CHANGING_KEYWORDS = (
    "login", "logout", "signin", "signup", "register", "password",
    "passwd", "transfer", "payment", "checkout", "delete",
)
# Softer state-changing keywords: skipped unless the form is
# clearly a search/filter form (e.g. a "sort_order" filter field).
_SOFT_STATE_CHANGING_KEYWORDS = (
    "remove", "purchase", "withdraw", "deposit", "refund",
    "cancel", "unsubscribe", "update", "create", "order",
)
_SEARCH_FIELD_NAMES = {
    "q", "query", "search", "keyword", "keywords", "filter",
    "term", "searchterm", "searchquery",
}


def _normalise_keyword_text(text: Any) -> str:
    """Lowercase alphanumerics only, for keyword matching."""
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def _is_search_filter_form(action: str, fields: list[dict[str, Any]]) -> bool:
    """True when a form is clearly a search/filter form."""
    parsed = urlparse(action or "")
    action_text = _normalise_keyword_text(parsed.path + " " + parsed.query)
    if any(word in action_text for word in ("search", "filter", "find", "query")):
        return True
    for field in fields or []:
        name = _normalise_keyword_text(field.get("name", ""))
        if name in _SEARCH_FIELD_NAMES or "search" in name or "filter" in name:
            return True
    return False


def form_skip_reason(action: str, fields: list[dict[str, Any]],
                     method: str = "POST") -> Optional[str]:
    """Why a discovered form must never be submitted, or None (pure).

    ``fields`` are the form's field dicts (``name`` / ``type`` /
    ``value``). State-changing forms (login, password,
    transfer/payment, delete/remove, logout, register, checkout
    keywords in the action or field names, or a password-type
    field) and — for POST — hidden-field-heavy forms (3+ hidden
    fields, or hidden fields outnumbering visible fields) are
    skipped. A clearly search/filter form is not skipped for a
    soft keyword alone; hard keywords and password fields are
    never rescued by a search shape.
    """
    fields = list(fields or [])
    parsed = urlparse(action or "")
    haystacks = [_normalise_keyword_text(parsed.path + " " + parsed.query)]
    haystacks.extend(_normalise_keyword_text(f.get("name", "")) for f in fields)
    if any(str(f.get("type", "")).lower() == "password" for f in fields):
        return ("state-changing form skipped: it contains a password "
                "field, so it is never submitted")
    for keyword in _HARD_STATE_CHANGING_KEYWORDS:
        if any(keyword in text for text in haystacks):
            return ("state-changing form skipped: {!r} in the form "
                    "action or a field name, so it is never "
                    "submitted".format(keyword))
    if (method or "POST").upper() == "POST":
        hidden = sum(1 for f in fields
                     if str(f.get("type", "")).lower() == "hidden")
        visible = sum(1 for f in fields
                      if str(f.get("type", "")).lower() not in
                      ("hidden", "submit", "button", "reset", "image", "file"))
        if hidden >= 3 or (hidden >= 2 and hidden > visible):
            return ("hidden-field-heavy form skipped: {} hidden "
                    "field(s), so it is never submitted".format(hidden))
    if not _is_search_filter_form(action, fields):
        for keyword in _SOFT_STATE_CHANGING_KEYWORDS:
            if any(keyword in text for text in haystacks):
                return ("state-changing form skipped: {!r} in the form "
                        "action or a field name, so it is never "
                        "submitted".format(keyword))
    return None


def _endpoint_of(action: Any) -> str:
    """Scheme://host/path endpoint identity for an action URL."""
    parsed = urlparse(str(action or ""))
    if parsed.scheme and parsed.netloc:
        return "{}://{}{}".format(parsed.scheme, parsed.netloc, parsed.path or "/")
    return str(action or "")


def _input_key(item: dict[str, Any]) -> tuple:
    """Coverage identity of one input: endpoint + parameter.

    The same parameter name on different endpoints (or from a
    different source / form) is a different input, so coverage,
    completion and failure tracking never collide on the bare
    parameter name.
    """
    return (item.get("method", ""), _endpoint_of(item.get("action", "")),
            item.get("name", ""), item.get("source", ""),
            item.get("form_index"))


def _sleep_func(seconds: float) -> None:
    """Sleep helper (a module attribute so tests can patch it)."""
    time.sleep(seconds)


# ---------------------------------------------------------------------------
# Pure helpers: detection, similarity, confidence
# ---------------------------------------------------------------------------

def detect_sqli_errors(body: Any) -> list[str]:
    """Return the DB error descriptions found in a response body (pure)."""
    found: list[str] = []
    text = body or ""
    if not isinstance(text, str):
        text = str(text)
    for pattern, label in SQLI_ERROR_PATTERNS:
        if re.search(pattern, text, re.IGNORECASE) and label not in found:
            found.append(label)
    return found


def reflection_context(body: Any, token: str = XSS_TOKEN,
                       payload: str = XSS_PAYLOAD) -> dict[str, Any]:
    """Analyse how ``token`` is reflected in ``body`` (pure).

    Returns ``{"reflected", "context", "payload_reflected"}``.
    ``reflected`` is True only when the marker is reflected
    *unescaped in an executable context*: the exact payload
    (token + ``<script>alert(1)</script>``) appears verbatim, or
    the token is immediately followed (whitespace only) by that
    same unescaped script element. This mirrors the Advanced Web
    Security pack XSS discipline: an escaped reflection
    (``token&lt;script&gt;...``) is correctly encoded output, and
    a page's own ``<script>`` tag that merely sits near an escaped
    or plain-text token echo is not a reflection of our payload.
    ``context`` is ``"html"`` when the token sits in element text,
    ``"tag_attribute"`` when it sits inside a tag/attribute,
    ``"script"`` inside a script block, and ``"not_reflected"``
    when the token is absent.
    """
    text = body or ""
    if not isinstance(text, str):
        text = str(text)
    if token not in text:
        return {"reflected": False, "context": "not_reflected",
                "payload_reflected": False}
    # The executable part of the payload, unescaped, directly after
    # the token canary. Attributes on the reflected script tag are
    # tolerated; a different script body (the page's own code) is
    # not our payload and never counts.
    pattern = re.compile(
        re.escape(token) + r"\s*<script\b[^>]*>\s*alert\(1\)\s*</script\s*>",
        re.IGNORECASE)
    match = pattern.search(text)
    if match is None:
        return {"reflected": False, "context": "escaped_or_unrelated",
                "payload_reflected": False}
    prefix = text[:match.start()]
    lowered = prefix.lower()
    if lowered.rfind("<script") > lowered.rfind("</script"):
        context = "script"
    elif prefix.rfind("<") > prefix.rfind(">"):
        context = "tag_attribute"
    else:
        context = "html"
    return {"reflected": True, "context": context,
            "payload_reflected": bool(payload and payload in text)}


def reflection_found(body: Any, token: str = XSS_TOKEN,
                     payload: str = XSS_PAYLOAD) -> bool:
    """True only for an unescaped executable reflection of the payload.

    An escaped payload, a plain-text token echo, or the page's own
    ``<script>`` tag near the token does not count.
    """
    return bool(reflection_context(body, token, payload)["reflected"])


def _responses_similar(
    status_a: Optional[int], body_a: str, status_b: Optional[int], body_b: str
) -> bool:
    """True when two responses look the same (status + length).

    Length within 10% counts as similar. This is deliberately coarse:
    it only supports the boolean differential, it never decides a
    finding on its own.
    """
    if status_a != status_b:
        return False
    len_a, len_b = len(body_a or ""), len(body_b or "")
    longest = max(len_a, len_b, 1)
    return abs(len_a - len_b) / longest <= 0.10


def _confidence_for(method: str) -> int:
    """Confidence (0-100) for one detection method."""
    return {
        "db_error": 70,
        "boolean_differential": 55,
        "reflected_token": 65,
    }.get(method, 0)


def _check_payload_safe(payload: str) -> None:
    """Refuse to build a probe containing a forbidden fragment."""
    lowered = (payload or "").lower()
    for fragment in FORBIDDEN_PAYLOAD_FRAGMENTS:
        if fragment in lowered:
            raise ValueError(
                "Refusing to send a probe containing {!r}.".format(fragment)
            )


# ---------------------------------------------------------------------------
# Input discovery (pure functions, no network access)
# ---------------------------------------------------------------------------

def parse_query_params(url: str) -> list[tuple[str, str]]:
    """Parse a URL query string, preserving duplicate parameters."""
    parsed = urlparse(url or "")
    return parse_qsl(parsed.query, keep_blank_values=True)


def _set_query_param(base_url: str, param: str, value: str) -> str:
    """Return ``base_url`` with ``param`` set to ``value``.

    Other parameters are kept, including duplicates of other names;
    every occurrence of ``param`` itself is replaced by the probe
    value so the probe is unambiguous.
    """
    parsed = urlparse(base_url)
    query = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
             if k != param]
    query.append((param, value))
    return parsed._replace(query=urlencode(query)).geturl()


class _FormParser(HTMLParser):
    """Collect HTML forms and their named fields (stdlib only)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: Optional[dict[str, Any]] = None
        self._current_field: Optional[str] = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, Optional[str]]]) -> None:
        data = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current = {
                "action": data.get("action", ""),
                "method": (data.get("method") or "GET").upper(),
                "enctype": data.get("enctype") or "",
                "fields": [],
            }
            self.forms.append(self._current)
        elif self._current is not None and tag == "input":
            name = data.get("name", "").strip()
            if not name:
                return
            self._current["fields"].append({
                "name": name,
                "type": (data.get("type") or "text").lower(),
                "value": data.get("value", ""),
            })
        elif self._current is not None and tag in ("textarea", "select"):
            name = data.get("name", "").strip()
            if name:
                self._current["fields"].append({
                    "name": name, "type": tag, "value": "",
                })
                self._current_field = name

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None
        if tag in ("textarea", "select"):
            self._current_field = None


def discover_forms(html: str, base_url: str):
    # Returns (inputs, skipped, coverage_notes).
    """Discover HTML forms in ``html``.

    Returns ``(inputs, skipped, coverage_notes)``. ``inputs`` are
    discovered-input dicts; ``skipped`` records inputs/forms that
    were found but not tested, with a reason; ``coverage_notes`` record
    human-readable discovery limits.
    """
    inputs: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    coverage_notes: list[str] = []
    if not html or "<form" not in html.lower():
        return inputs, skipped, coverage_notes
    parser = _FormParser()
    try:
        parser.feed(html)
    except Exception:
        coverage_notes.append("Form discovery failed: the page HTML could not be parsed.")
        return inputs, skipped, coverage_notes
    target_host = (urlparse(base_url).hostname or "").lower()
    for index, form in enumerate(parser.forms):
        action = urljoin(base_url, form["action"] or base_url)
        action_host = (urlparse(action).hostname or "").lower()
        method = form["method"] if form["method"] in ("GET", "POST") else "GET"
        if form["method"] not in ("GET", "POST"):
            skipped.append({
                "name": "(form {})".format(index + 1), "source": "form",
                "reason": "unsupported form method {!r}".format(form["method"]),
            })
            coverage_notes.append(
                "Form {} uses method {!r}, which is not tested.".format(index + 1, form["method"]))
            continue
        if action_host != target_host:
            skipped.append({
                "name": "(form {})".format(index + 1), "source": "form",
                "reason": "out of scope: form action host {!r} "
                            "is not the target host".format(action_host),
            })
            coverage_notes.append(
                "Form {} posts to another host ({}), "
                "so it was not tested.".format(index + 1, action_host))
            continue
        if method == "POST" and form["enctype"] and form["enctype"] not in (
                "application/x-www-form-urlencoded", ""):
            skipped.append({
                "name": "(form {})".format(index + 1), "source": "form",
                "reason": "unsupported form encoding {!r}".format(form["enctype"]),
            })
            coverage_notes.append(
                "Form {} uses encoding {!r}, "
                "which is not tested.".format(index + 1, form["enctype"]))
            continue
        seen: dict[str, int] = {}
        for field in form["fields"]:
            name = field["name"]
            seen[name] = seen.get(name, 0) + 1
            if field["type"] == "hidden":
                # Hidden fields ride along with a form submission
                # but are never probed directly.
                skipped.append({
                    "name": name, "source": "form",
                    "reason": "hidden field is not probed directly",
                })
                continue
            if field["type"] in _SKIPPED_INPUT_TYPES:
                skipped.append({
                    "name": name, "source": "form",
                    "reason": "unsupported input type {!r}".format(field["type"]),
                })
                continue
            inputs.append({
                "name": name,
                "source": "form-post" if method == "POST" else "form-get",
                "method": method,
                "action": action,
                "content_type": ("application/x-www-form-urlencoded"
                                 if method == "POST" else None),
                "value": field["value"],
                "occurrences": seen[name],
                "form_index": index,
                # All fields of the form, so a probe sends the whole
                # form with only the target field replaced.
                "fields": [{"name": f["name"], "value": f["value"],
                            "type": f["type"]}
                           for f in form["fields"]],
            })
    return inputs, skipped, coverage_notes


def discover_json_inputs(data: Any, prefix: str = "", depth: int = 0):
    # Returns (inputs, coverage_notes).
    """Discover probeable keys in a decoded JSON value.

    Only scalar top-level / depth-2 keys become inputs. Deeper keys
    are reported in the coverage notes, not silently probed.
    """
    inputs: list[dict[str, Any]] = []
    coverage_notes: list[str] = []
    if isinstance(data, dict):
        for key, value in data.items():
            path = "{}.{}".format(prefix, key) if prefix else str(key)
            if isinstance(value, dict):
                if depth + 1 > MAX_JSON_DEPTH:
                    coverage_notes.append(
                        "JSON key {!r} is nested deeper than {} levels and was not tested.".format(path, MAX_JSON_DEPTH))
                    continue
                nested, nested_limits = discover_json_inputs(value, path, depth + 1)
                inputs.extend(nested)
                coverage_notes.extend(nested_limits)
            elif isinstance(value, list):
                coverage_notes.append(
                    "JSON key {!r} is a list and was not tested.".format(path))
            elif isinstance(value, (str, int, float, bool)) or value is None:
                inputs.append({
                    "name": path, "source": "json", "method": "POST",
                    "action": "", "content_type": "application/json",
                    "value": "" if value is None else str(value),
                    "occurrences": 1, "form_index": None,
                })
    elif isinstance(data, list):
        coverage_notes.append("A top-level JSON list has no named keys and was not tested.")
    return inputs, coverage_notes


def discover_inputs(
    url: str, html: str = "", content_type: str = ""
) -> dict[str, Any]:
    """Discover all inputs for ``url`` from its query string and,
    when ``html`` is given, from the HTML forms on the page.

    Returns ``{"inputs", "skipped", "coverage_notes", "forms_found",
    "json_keys", "duplicate_params"}``. Inputs are ordered: URL
    query parameters first, then form fields, then JSON keys. A URL
    with no inputs at all gets one synthetic ``q`` input with
    source ``"default"`` — it is labelled as invented, never
    presented as a real parameter.
    """
    inputs: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    coverage_notes: list[str] = []
    query_pairs = parse_query_params(url)
    counts: dict[str, int] = {}
    duplicate_params: list[str] = []
    for name, value in query_pairs:
        counts[name] = counts.get(name, 0) + 1
        if counts[name] == 2:
            duplicate_params.append(name)
        if counts[name] == 1:
            inputs.append({
                "name": name, "source": "url-query", "method": "GET",
                "action": url, "content_type": None, "value": value,
                "occurrences": 1, "form_index": None,
            })
        else:
            for item in inputs:
                if item["name"] == name and item["source"] == "url-query":
                    item["occurrences"] = counts[name]
    if duplicate_params:
        coverage_notes.append(
            "Duplicate query parameters found ({}); each name was "
            "tested once with all occurrences replaced by the probe "
            "value.".format(", ".join(duplicate_params)))
    forms_found = 0
    if html:
        form_inputs, form_skipped, form_limits = discover_forms(html, url)
        forms_found = _count_forms(html)
        inputs.extend(form_inputs)
        skipped.extend(form_skipped)
        coverage_notes.extend(form_limits)
    json_keys: list[str] = []
    if "application/json" in (content_type or "").lower() and html:
        try:
            decoded = json.loads(html)
        except ValueError:
            coverage_notes.append("The response said application/json but the body was not valid JSON.")
            decoded = None
        if decoded is not None:
            json_inputs, json_limits = discover_json_inputs(decoded)
            for item in json_inputs:
                item["action"] = url
                json_keys.append(item["name"])
            inputs.extend(json_inputs)
            coverage_notes.extend(json_limits)
    if not inputs:
        inputs.append({
            "name": "q", "source": "default", "method": "GET",
            "action": url, "content_type": None, "value": "test",
            "occurrences": 1, "form_index": None,
        })
        coverage_notes.append(
            "The URL had no query parameters, forms or JSON inputs, "
            "so only the synthetic default parameter \"q\" was tested. "
            "It is not a real parameter of the target.")
    coverage_notes.append(
        "Inputs rendered only by JavaScript are not discovered "
        "(no browser is used).")
    return {
        "inputs": inputs,
        "skipped": skipped,
        "coverage_notes": coverage_notes,
        "forms_found": forms_found,
        "json_keys": json_keys,
        "duplicate_params": duplicate_params,
    }


def _count_forms(html: str) -> int:
    """Count <form> tags in HTML (used for the discovery summary)."""
    return len(re.findall(r"<form[\s>]", html or "", re.IGNORECASE))


# ---------------------------------------------------------------------------
# Transport: classified fetch failures, rate limiting, request limit
# ---------------------------------------------------------------------------

def _is_timeout_error(exc: BaseException) -> bool:
    """True when ``exc`` (or anything in its cause chain) is a timeout.

    Covers ``requests`` timeouts, ``urllib3`` ReadTimeoutError
    (wrapped in a ConnectionError), builtin ``TimeoutError`` /
    ``socket.timeout``, and the "read timed out" message text.
    """
    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, requests.exceptions.Timeout):
            return True
        if isinstance(current, TimeoutError):
            return True
        if type(current).__name__ in ("ReadTimeoutError", "ConnectTimeoutError",
                                      "TimeoutError"):
            return True
        current = getattr(current, "__cause__", None) or getattr(
            current, "__context__", None)
    message = str(exc).lower()
    return "read timed out" in message or "timed out" in message


def classify_fetch_error(exc: BaseException) -> tuple[str, str]:
    """Classify a fetch exception as (reason, detail).

    Reasons: ``dns`` (DNS_RESOLUTION_FAILED), ``blocked``
    (SSRF_POLICY_BLOCKED), ``redirect_blocked`` (REDIRECT_BLOCKED),
    ``tls`` (TLS_FAILED), ``timeout`` (TIMEOUT), ``connection``
    (CONNECTION_FAILED) or ``error``. A DNS failure is never
    reported as an SSRF block. The reason is never swallowed —
    every failed check carries it.
    """
    if isinstance(exc, DNSResolutionError):
        return "dns", "DNS resolution failed: {}".format(exc)
    if isinstance(exc, RedirectBlockedError):
        return "redirect_blocked", "Redirect blocked: {}".format(exc)
    if isinstance(exc, SSRFBlockedError):
        return "blocked", "Blocked by SSRF protection: {}".format(exc)
    if isinstance(exc, requests.exceptions.SSLError):
        return "tls", "TLS failed: {}".format(exc)
    # B7: urllib3 wraps a ReadTimeoutError inside a ConnectionError,
    # so a timeout must be detected by unwrapping the __cause__ /
    # __context__ chain (and by the message) before the plain
    # ConnectionError branch below can claim it as "connection".
    if _is_timeout_error(exc):
        return "timeout", "Request timed out: {}".format(exc)
    if isinstance(exc, requests.exceptions.ConnectionError):
        message = str(exc)
        if "getaddrinfo" in message or "Name or service not known" in message:
            return "dns", "Could not resolve the host: {}".format(exc)
        return "connection", "Connection failed: {}".format(exc)
    if isinstance(exc, requests.RequestException):
        return "connection", "Request failed: {}".format(exc)
    return "error", "{}: {}".format(type(exc).__name__, exc)


def _elapsed_ms(response: Any, measured_ms: float) -> float:
    """Elapsed time for a response in ms (server timing preferred)."""
    try:
        elapsed = getattr(response, "elapsed", None)
        if elapsed is not None:
            seconds = elapsed.total_seconds()
            if seconds and seconds > 0:
                return round(seconds * 1000.0, 1)
    except Exception:
        pass
    return round(measured_ms, 1)


def _default_get(session: Any, url: str, timeout: int, allow_private: bool) -> Any:
    """Default GET transport: SSRF-guarded ``safe_fetch``."""
    return safe_fetch(session, url, timeout=timeout, allow_private=allow_private)


def _default_post(
    session: Any, url: str, data: Any, json_body: Any, timeout: int, allow_private: bool
) -> Any:
    """Default POST transport: pinned, SSRF-guarded ``safe_post``.

    Redirects are not followed for POSTs (a redirect to another host
    must never be followed blindly). The body is capped at 1 MB.
    """
    return safe_post(
        session, url, data=data, json_body=json_body, timeout=timeout,
        max_bytes=MAX_RESPONSE_BYTES, allow_private=allow_private)


class _Assessor:
    """Stateful per-scan assessor: counting, rate limiting, coverage."""

    def __init__(
        self,
        session: Any,
        timeout: int,
        allow_private: bool,
        max_requests: int,
        min_delay: float,
        get_fn: Optional[Callable[..., Any]],
        post_fn: Optional[Callable[..., Any]],
    ) -> None:
        self.session = session
        self.timeout = timeout
        self.allow_private = allow_private
        self.max_requests = max(1, int(max_requests))
        self.min_delay = max(0.0, float(min_delay))
        self.get_fn = get_fn or _default_get
        self.post_fn = post_fn or _default_post
        self.requests_made = 0
        self.request_limit_hit = False
        self._last_request_at: Optional[float] = None

    def _wait_rate_limit(self) -> None:
        """Enforce the minimum delay between requests."""
        if self.min_delay <= 0 or self._last_request_at is None:
            return
        waited = time.monotonic() - self._last_request_at
        remaining = self.min_delay - waited
        if remaining > 0:
            _sleep_func(remaining)

    def request(
        self, method: str, url: str, data: Any = None, json_body: Any = None
    ) -> dict[str, Any]:
        """Send one request. Returns a result dict, never raises.

        ``{"status", "body", "elapsed_ms", "error_reason",
        "error_detail", "response", "limited"}`` — ``limited`` is True
        when the request limit was already reached and nothing was sent.
        """
        if self.requests_made >= self.max_requests:
            self.request_limit_hit = True
            return {
                "status": None, "body": "", "elapsed_ms": 0.0,
                "error_reason": "request_limit",
                "error_detail": "Request limit ({}) reached.".format(self.max_requests),
                "response": None, "limited": True,
            }
        self._wait_rate_limit()
        self.requests_made += 1
        self._last_request_at = time.monotonic()
        started = time.monotonic()
        try:
            if method == "POST":
                response = self.post_fn(
                    self.session, url, data, json_body, self.timeout, self.allow_private)
            else:
                response = self.get_fn(
                    self.session, url, self.timeout, self.allow_private)
        except Exception as exc:  # classified, never swallowed silently
            # KeyboardInterrupt / SystemExit are BaseExceptions and
            # deliberately propagate: Ctrl-C is not a probe failure.
            reason, detail = classify_fetch_error(exc)
            return {
                "status": None, "body": "", "elapsed_ms": round((time.monotonic() - started) * 1000.0, 1),
                "error_reason": reason, "error_detail": detail,
                "response": None, "limited": False,
            }
        measured_ms = (time.monotonic() - started) * 1000.0
        if response is None:
            return {
                "status": None, "body": "", "elapsed_ms": round(measured_ms, 1),
                "error_reason": "no_response",
                "error_detail": "The transport returned no response.",
                "response": None, "limited": False,
            }
        try:
            body = response.text or ""
        except Exception:
            body = ""
        try:
            status = int(response.status_code)
        except Exception:
            status = None
        return {
            "status": status, "body": body,
            "elapsed_ms": _elapsed_ms(response, measured_ms),
            "error_reason": "", "error_detail": "",
            "response": response, "limited": False,
        }


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------

def _set_json_value(data: Any, path: str, value: Any) -> Any:
    """Return a copy of a JSON value with dotted ``path`` set to ``value``."""
    import copy

    copied = copy.deepcopy(data)
    parts = path.split(".")
    node = copied
    for part in parts[:-1]:
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            return copied
    if isinstance(node, dict):
        node[parts[-1]] = value
    return copied


def _build_probe_request(
    target_input: dict[str, Any], probe: str, baseline_json: Any = None
) -> tuple[str, str, Any, Any]:
    """Build one probe request for an input.

    Returns ``(method, url, data, json_body)``. GET inputs become a
    URL with the parameter replaced; POST form inputs become form
    data; JSON inputs become a JSON body.
    """
    source = target_input["source"]
    name = target_input["name"]
    action = target_input["action"]
    if source == "json":
        body = _set_json_value(baseline_json if baseline_json is not None else {}, name, probe)
        return "POST", action, None, body
    if target_input["method"] == "POST":
        data = {}
        for field in target_input.get("fields") or []:
            data[field["name"]] = field["value"]
        data[name] = probe
        return "POST", action, data, None
    return "GET", _set_query_param(action, name, probe), None, None


def assess_url(
    url: str,
    session: Any = None,
    mode: str = "both",
    timeout: int = 10,
    allow_private: bool = False,
    max_params: int = MAX_TEST_PARAMS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    min_delay: float = 0.0,
    get_fn: Optional[Callable[..., Any]] = None,
    post_fn: Optional[Callable[..., Any]] = None,
    probe_post_forms: bool = False,
) -> dict[str, Any]:
    """Assess one URL for SQLi / XSS candidates. Returns a result dict.

    ``mode`` is ``"sqli"``, ``"xss"`` or ``"both"``. Only
    non-destructive probes are sent (see the module docstring).
    Findings are always ``POTENTIAL CANDIDATE`` — never verified.

    Probing is GET / query-parameter only by default. Discovered
    POST forms and JSON inputs are submitted only when
    ``probe_post_forms`` is explicitly True, and even then
    state-changing and hidden-field-heavy forms are skipped and
    reported in ``skipped_inputs`` / ``skipped_forms``.

    The result always carries the legacy keys (``params``,
    ``params_from_url``, ``params_skipped``, ``param_source``,
    ``injection_points``, ``probes_attempted`` / ``probes_completed`` /
    ``probes_failed``, ``failed_probes``, ``complete``, ``verdict``,
    ``findings``, ``baseline_status``, ``error``) plus the new
    discovery, coverage, scope, timing and coverage-note keys.
    """
    mode = (mode or "both").strip().lower()
    # B4: accept the menu digits (1/2/3) here too, not only in the
    # interactive branch — a CLI "--mode 1" must mean sqli, not both.
    mode = {"1": "sqli", "2": "xss", "3": "both"}.get(mode, mode)
    if mode not in ("sqli", "xss", "both"):
        mode = "both"
    try:
        max_params = int(max_params)
    except (TypeError, ValueError):
        max_params = MAX_TEST_PARAMS
    max_params = max(1, min(20, max_params))
    result: dict[str, Any] = {
        "url": url, "mode": mode, "params": [], "findings": [],
        "baseline_status": None, "error": "",
        "param_source": "url", "params_from_url": [],
        "params_skipped": [], "injection_points": [],
        "probes_attempted": 0, "probes_completed": 0,
        "probes_failed": 0, "failed_probes": [],
        "complete": False, "verdict": "scan_incomplete",
        "discovered_inputs": [], "assessed_inputs": [],
        "skipped_inputs": [], "failed_checks": [],
        "coverage": {"discovered": 0, "assessed": 0, "skipped": 0,
                     "failed": 0, "coverage_percent": 0,
                     "verified": 0, "total": 0,
                     "verified_coverage_percent": 0,
                     "complete": False, "coverage_complete": False},
        "inconclusive_reasons": [], "coverage_notes": [],
        "scope": {"host": "", "verified": False, "final_url": "",
                  "redirect_chain": [], "out_of_scope_skipped": 0},
        "timing": {"baseline_ms": None, "anomalies": []},
        "authorization_status": "authorized",
        "requests_made": 0, "requests_limit": max(1, int(max_requests)),
        "rate_limit_delay": min_delay,
        "forms_found": 0, "json_keys": [], "duplicate_params": [],
        "probe_post_forms": bool(probe_post_forms),
        "skipped_forms": [],
    }
    target = normalize_url(url)
    if not target:
        result["error"] = "No URL given."
        result["coverage_notes"] = ["No URL was given, so nothing was tested."]
        return result
    parsed = urlparse(target)
    host = (parsed.hostname or "").lower()
    if not host:
        result["error"] = "Scope could not be verified: the URL has no host."
        result["coverage_notes"] = ["Testing stopped: the target host could not be verified."]
        return result
    result["scope"]["host"] = host
    result["scope"]["verified"] = True
    result["_max_params"] = max_params
    result["params_from_url"] = [k for k, _ in parse_qsl(parsed.query, keep_blank_values=True)]

    own_session = session is None
    if own_session:
        session = get_session(timeout=timeout, retries=0)
    assessor = _Assessor(session, timeout, allow_private, max_requests,
                         min_delay, get_fn, post_fn)
    try:
        return _assess_with_session(result, target, host, mode, assessor,
                                    bool(probe_post_forms))
    finally:
        result["requests_made"] = assessor.requests_made
        result.pop("_max_params", None)
        if own_session:
            try:
                session.close()
            except Exception:
                pass


def _assess_with_session(
    result: dict[str, Any], target: str, host: str, mode: str,
    assessor: _Assessor, probe_post_forms: bool = False
) -> dict[str, Any]:
    """Run the baseline, discovery and probes for one target."""
    # --- Baseline GET -------------------------------------------------
    baseline = assessor.request("GET", target)
    if baseline["limited"]:
        result["error"] = "Request limit reached before the baseline request."
        result["coverage_notes"] = ["Request limit reached before any request was sent."]
        return result
    if baseline["error_reason"]:
        result["error"] = "Could not fetch the target ({}).".format(baseline["error_detail"])
        result["failed_checks"].append({
            "parameter": "", "test": "baseline", "probe": "",
            "reason": baseline["error_reason"], "detail": baseline["error_detail"],
        })
        result["coverage_notes"] = [
            "The baseline request failed ({}), so no parameters were probed.".format(baseline["error_reason"])]
        return result
    result["baseline_status"] = baseline["status"]
    result["timing"]["baseline_ms"] = baseline["elapsed_ms"]
    baseline_body = baseline["body"]
    baseline_errors = detect_sqli_errors(baseline_body)
    response = baseline["response"]
    final_url = ""
    redirect_chain: list[dict[str, Any]] = []
    content_type = ""
    if response is not None:
        final_url = getattr(response, "url", target) or target
        redirect_chain = list(getattr(response, "isf_redirect_chain", []) or [])
        try:
            content_type = (response.headers or {}).get("Content-Type", "") or ""
            if not content_type:
                content_type = (response.headers or {}).get("content-type", "") or ""
        except Exception:
            content_type = ""
    result["scope"]["final_url"] = final_url
    result["scope"]["redirect_chain"] = redirect_chain
    final_host = (urlparse(final_url).hostname or "").lower() if final_url else host
    if final_host and final_host != host:
        result["scope"]["verified"] = False
        result["error"] = (
            "Target redirected outside the authorized scope "
            "(host {!r}); testing stopped.".format(final_host))
        result["coverage_notes"] = [
            "The target redirected to another host ({}), which is "
            "outside the authorized scope, so no probes were sent.".format(final_host)]
        result["failed_checks"].append({
            "parameter": "", "test": "scope", "probe": "",
            "reason": "redirect_out_of_scope",
            "detail": "Final host {} is not the target host {}.".format(final_host, host),
        })
        return result
    if baseline["status"] is not None and baseline["status"] >= 400:
        result["inconclusive_reasons"].append(
            "Baseline returned HTTP {} — the page may not behave normally.".format(baseline["status"]))
    if not baseline_body:
        result["inconclusive_reasons"].append(
            "Baseline response body was empty, so error and reflection checks had nothing to compare against.")
    # The chain records one entry per hop including the final
    # response, so the number of redirects is len(chain) - 1.
    if len(redirect_chain) > 1:
        result["coverage_notes"].append(
            "The target redirected {} time(s) before the final response.".format(len(redirect_chain) - 1))

    # Baseline bodies for POST / JSON inputs (one per action).
    baseline_by_action: dict[tuple, dict[str, Any]] = {}
    baseline_json_by_action: dict[str, Any] = {}
    if "application/json" in content_type.lower():
        try:
            baseline_json_by_action[target] = json.loads(baseline_body)
        except ValueError:
            baseline_json_by_action[target] = {}

    # --- Discovery ----------------------------------------------------
    # Inputs live on the final page after any in-scope redirect, so
    # discovery (and the probes built from it) use the final URL as
    # the base — probing the redirecting URL would lose the payload.
    base_url = final_url or target
    if target in baseline_json_by_action:
        baseline_json_by_action[base_url] = baseline_json_by_action[target]
    discovery = discover_inputs(base_url, html=baseline_body, content_type=content_type)
    discovered = discovery["inputs"]
    result["discovered_inputs"] = discovered
    result["forms_found"] = discovery["forms_found"]
    result["json_keys"] = discovery["json_keys"]
    result["duplicate_params"] = discovery["duplicate_params"]
    result["coverage_notes"].extend(discovery["coverage_notes"])
    skipped_inputs: list[dict[str, Any]] = list(discovery["skipped"])
    # Parameter source follows what was actually discovered (on the
    # final page after any redirect), not just the original URL.
    sources = {item["source"] for item in discovered}
    if "url-query" in sources:
        result["param_source"] = "url"
    elif "form-get" in sources or "form-post" in sources:
        result["param_source"] = "form"
    elif "json" in sources:
        result["param_source"] = "json"
    else:
        result["param_source"] = "default"

    # --- Gate: which discovered inputs may be submitted at all -------
    # H-4: default probing is GET / query-parameter only. POST form
    # and JSON inputs need the explicit probe_post_forms opt-in, and
    # state-changing / hidden-field-heavy forms are never submitted
    # even with the opt-in. Every gated input is reported skipped
    # with its reason, so coverage stays honest.
    eligible: list[dict[str, Any]] = []
    skipped_forms: dict[tuple, dict[str, Any]] = {}

    def _gate(item: dict[str, Any], reason: str) -> None:
        skipped_inputs.append({
            "name": item["name"], "source": item["source"],
            "method": item["method"],
            "endpoint": _endpoint_of(item["action"]),
            "reason": reason,
        })
        if item["source"] in ("form-post", "form-get"):
            form_key = (item["method"], item["action"], item["form_index"])
            entry = skipped_forms.setdefault(form_key, {
                "method": item["method"], "action": item["action"],
                "endpoint": _endpoint_of(item["action"]),
                "form_index": item["form_index"],
                "fields": [], "reason": reason,
            })
            if item["name"] not in entry["fields"]:
                entry["fields"].append(item["name"])

    for item in discovered:
        if item["source"] == "form-post":
            reason = form_skip_reason(item["action"], item.get("fields") or [],
                                      method="POST")
            if reason is not None:
                _gate(item, reason)
            elif not probe_post_forms:
                _gate(item, "POST form probing is opt-in only "
                            "(--probe-post-forms); the form was not submitted")
            else:
                eligible.append(item)
        elif item["source"] == "form-get":
            # A discovered GET form can still be a state-changing
            # action (e.g. /delete?id=...); never auto-submit it.
            reason = form_skip_reason(item["action"], item.get("fields") or [],
                                      method="GET")
            if reason is not None:
                _gate(item, reason)
            else:
                eligible.append(item)
        elif item["source"] == "json":
            key_text = _normalise_keyword_text(item["name"])
            hard = next((kw for kw in _HARD_STATE_CHANGING_KEYWORDS
                         if kw in key_text), None)
            if hard is not None:
                _gate(item, "state-changing JSON input skipped: {!r} in "
                            "the key name, so it is never submitted".format(hard))
            elif not probe_post_forms:
                _gate(item, "JSON input probing sends a POST and is opt-in "
                            "only (--probe-post-forms); it was not submitted")
            else:
                eligible.append(item)
        else:
            eligible.append(item)
    result["skipped_forms"] = list(skipped_forms.values())
    for entry in result["skipped_forms"]:
        result["coverage_notes"].append(
            "{} form at {} was skipped: {}.".format(
                entry["method"], entry["endpoint"], entry["reason"]))
    if not probe_post_forms and any(
            item["method"] == "POST" for item in discovered):
        result["coverage_notes"].append(
            "POST inputs were not probed: probing is GET / "
            "query-parameter only unless --probe-post-forms is given.")

    # --- Cap: which eligible inputs are tested ------------------------
    tested = eligible[:_max_params_for(result)]
    over_cap = eligible[len(tested):]
    for item in over_cap:
        skipped_inputs.append({
            "name": item["name"], "source": item["source"],
            "method": item["method"],
            "endpoint": _endpoint_of(item["action"]),
            "reason": "over max-params limit ({})".format(_max_params_for(result)),
        })
    result["params"] = [item["name"] for item in tested]
    result["params_skipped"] = [item["name"] for item in over_cap
                                if item["source"] == "url-query"]
    result["skipped_inputs"] = skipped_inputs

    points: dict[tuple, int] = {}
    probes_attempted = 0
    probes_completed = 0
    failed_probes: list[dict[str, str]] = []
    failed_checks: list[dict[str, Any]] = list(result["failed_checks"])
    assessed_names: list[str] = []
    assessed_keys: list[tuple] = []
    inconclusive = list(result["inconclusive_reasons"])
    # B2/B3: per-input verified tracking. An input is "verified"
    # only when at least one probe completed with HTTP 2xx and no
    # check for that input failed.
    # Keyed by endpoint + parameter (see _input_key), never by the
    # bare parameter name: the same name on two endpoints is two
    # inputs and must not share completion/failure state.
    input_completed: set[tuple] = set()
    input_failed: set[tuple] = set()
    # Inputs skipped at discovery (submit/file, out-of-scope forms)
    # are not in ``discovered``; they still count against coverage.
    discovery_skipped_count = len(discovery["skipped"])

    def _reference_for(target_input: dict[str, Any]) -> tuple[str, int | None, list[str], Any]:
        """Baseline (body, status, errors, json) for one input."""
        if target_input["source"] == "json":
            ref = baseline_json_by_action.get(target_input["action"], {})
            return baseline_body, baseline["status"], baseline_errors, ref
        if target_input["method"] == "POST":
            # Only reachable for an opted-in, non-state-changing
            # form: gated forms never reach the probe loop, so no
            # baseline POST is ever sent to them either.
            key = (target_input["method"], target_input["action"],
                   target_input.get("form_index"))
            if key not in baseline_by_action:
                fields = {}
                for field in target_input.get("fields") or []:
                    fields[field["name"]] = field["value"]
                if not fields:
                    fields[target_input["name"]] = target_input["value"]
                ref = assessor.request("POST", target_input["action"], data=fields)
                baseline_by_action[key] = ref
                if ref["error_reason"]:
                    failed_checks.append({
                        "parameter": target_input["name"], "test": "baseline",
                        "endpoint": _endpoint_of(target_input["action"]),
                        "probe": "", "reason": ref["error_reason"], "detail": ref["error_detail"],
                    })
            if baseline_by_action[key]["error_reason"]:
                input_failed.add(_input_key(target_input))
            ref = baseline_by_action[key]
            if ref["error_reason"]:
                return "", None, [], None
            return ref["body"], ref["status"], detect_sqli_errors(ref["body"]), None
        return baseline_body, baseline["status"], baseline_errors, None

    def _do_probe(target_input: dict[str, Any], test: str, probe: str,
                  append_to_original: bool = False) -> Optional[dict[str, Any]]:
        """Send one probe, tracking attempts, failures and timing.

        With ``append_to_original`` the probe suffix is appended to
        the input's original value (boolean differential pair): a
        blind endpoint such as ``WHERE name='<value>'`` only keeps
        its baseline row when the original value is preserved, e.g.
        ``apple' AND '1'='1``. Replacing the value would lose the
        row for both conditions and miss the injection.
        """
        nonlocal probes_attempted, probes_completed
        _check_payload_safe(probe)
        effective_probe = probe
        if append_to_original:
            original = target_input.get("value")
            effective_probe = "{}{}".format(
                "" if original is None else original, probe)
        method, probe_url, data, json_body = _build_probe_request(
            target_input, effective_probe,
            baseline_json_by_action.get(target_input["action"]))
        probes_attempted += 1
        point_key = _input_key(target_input) + (test,)
        points[point_key] = points.get(point_key, 0) + 1
        fetched = assessor.request(method, probe_url, data=data, json_body=json_body)
        if fetched["limited"]:
            input_failed.add(_input_key(target_input))
            failed_probes.append({"parameter": target_input["name"], "test": test, "probe": probe,
                                  "endpoint": _endpoint_of(target_input["action"])})
            failed_checks.append({
                "parameter": target_input["name"], "test": test, "probe": probe,
                "endpoint": _endpoint_of(target_input["action"]),
                "reason": "request_limit", "detail": fetched["error_detail"],
            })
            return None
        if fetched["error_reason"]:
            input_failed.add(_input_key(target_input))
            failed_probes.append({"parameter": target_input["name"], "test": test, "probe": probe,
                                  "endpoint": _endpoint_of(target_input["action"])})
            failed_checks.append({
                "parameter": target_input["name"], "test": test, "probe": probe,
                "endpoint": _endpoint_of(target_input["action"]),
                "reason": fetched["error_reason"], "detail": fetched["error_detail"],
            })
            return None
        # B2: an HTTP error (403/404/500) or redirect (3xx) response
        # is a FAILED probe, not a completed one. A blocked probe
        # tested nothing, so it must not count towards coverage or
        # towards a "complete" scan.
        if fetched["status"] is not None and fetched["status"] >= 400:
            input_failed.add(_input_key(target_input))
            failed_probes.append({"parameter": target_input["name"], "test": test, "probe": probe,
                                  "endpoint": _endpoint_of(target_input["action"])})
            failed_checks.append({
                "parameter": target_input["name"], "test": test, "probe": probe,
                "endpoint": _endpoint_of(target_input["action"]),
                "reason": "http_{}".format(fetched["status"]),
                "detail": "Probe returned HTTP {}.".format(fetched["status"]),
            })
            return None
        if fetched["status"] is not None and 300 <= fetched["status"] < 400:
            input_failed.add(_input_key(target_input))
            failed_probes.append({"parameter": target_input["name"], "test": test, "probe": probe,
                                  "endpoint": _endpoint_of(target_input["action"])})
            failed_checks.append({
                "parameter": target_input["name"], "test": test, "probe": probe,
                "endpoint": _endpoint_of(target_input["action"]),
                "reason": "redirect",
                "detail": "Probe returned HTTP {} (redirect not followed).".format(fetched["status"]),
            })
            return None
        probes_completed += 1
        input_completed.add(_input_key(target_input))
        baseline_ms = result["timing"]["baseline_ms"] or 0.0
        if (baseline_ms and fetched["elapsed_ms"] > max(baseline_ms * TIMING_RATIO, baseline_ms + TIMING_MIN_EXTRA_MS)):
            result["timing"]["anomalies"].append({
                "parameter": target_input["name"], "test": test, "probe": probe,
                "endpoint": _endpoint_of(target_input["action"]),
                "elapsed_ms": fetched["elapsed_ms"], "baseline_ms": baseline_ms,
            })
            if not any("slower than the baseline" in item for item in inconclusive):
                inconclusive.append(
                    "A probe for {!r} was much slower than the baseline "
                    "({} ms vs {} ms). Timing alone is not evidence of a "
                    "vulnerability.".format(target_input["name"], fetched["elapsed_ms"], baseline_ms))
        return fetched

    # --- Probes -------------------------------------------------------
    for target_input in tested:
        if assessor.request_limit_hit:
            skipped_inputs.append({
                "name": target_input["name"], "source": target_input["source"],
                "reason": "request limit reached",
            })
            continue
        ref_body, ref_status, ref_errors, _ref_json = _reference_for(target_input)
        if assessor.request_limit_hit:
            skipped_inputs.append({
                "name": target_input["name"], "source": target_input["source"],
                "reason": "request limit reached",
            })
            continue
        if target_input["method"] == "POST" and ref_status is None and target_input["source"].startswith("form"):
            skipped_inputs.append({
                "name": target_input["name"], "source": target_input["source"],
                "reason": "baseline POST failed",
            })
            continue
        assessed_names.append(target_input["name"])
        assessed_keys.append(_input_key(target_input))
        input_had_probe = False
        if mode in ("sqli", "both"):
            sqli_found = False
            for probe in SQLI_PROBES:
                if assessor.request_limit_hit:
                    break
                fetched = _do_probe(target_input, "SQLi", probe)
                input_had_probe = True
                if fetched is None:
                    continue
                errors = [e for e in detect_sqli_errors(fetched["body"]) if e not in ref_errors]
                if errors:
                    result["findings"].append({
                        "parameter": target_input["name"], "test": "SQLi",
                        "result": "POTENTIAL CANDIDATE",
                        "evidence": "DB error after probe {!r}: {}".format(probe, ", ".join(errors)),
                        "method": "db_error", "detection_method": "db_error",
                        "confidence": _confidence_for("db_error"),
                        "severity": "Medium", "input_source": target_input["source"],
                        "endpoint": _endpoint_of(target_input["action"]),
                        "title": "Possible SQL injection in parameter {!r}".format(
                            target_input["name"]),
                        "status": "potential_candidate", "cwe": "CWE-89",
                        "remediation": "Use parameterised queries and "
                                       "suppress database error details.",
                    })
                    sqli_found = True
                    break
            if not sqli_found and not assessor.request_limit_hit:
                # Boolean differential: true condition must look like
                # the baseline, false must look different.
                true_fetched = _do_probe(target_input, "SQLi", BOOLEAN_TRUE_PROBE,
                                         append_to_original=True)
                false_fetched = None
                if true_fetched is not None:
                    false_fetched = _do_probe(target_input, "SQLi", BOOLEAN_FALSE_PROBE,
                                              append_to_original=True)
                if true_fetched is not None and false_fetched is not None:
                    true_like = _responses_similar(
                        true_fetched["status"], true_fetched["body"], ref_status, ref_body)
                    false_like = _responses_similar(
                        false_fetched["status"], false_fetched["body"], ref_status, ref_body)
                    pair_differs = not _responses_similar(
                        true_fetched["status"], true_fetched["body"],
                        false_fetched["status"], false_fetched["body"])
                    if true_like and not false_like and pair_differs:
                        result["findings"].append({
                            "parameter": target_input["name"], "test": "SQLi",
                            "result": "POTENTIAL CANDIDATE",
                            "evidence": "Boolean differential: the true condition "
                                          "{!r} behaved like the baseline, the false "
                                          "condition {!r} did not.".format(
                                              BOOLEAN_TRUE_PROBE, BOOLEAN_FALSE_PROBE),
                            "method": "boolean_differential",
                            "detection_method": "boolean_differential",
                            "confidence": _confidence_for("boolean_differential"),
                            "severity": "Medium", "input_source": target_input["source"],
                            "endpoint": _endpoint_of(target_input["action"]),
                            "title": "Possible SQL injection in parameter {!r}".format(
                                target_input["name"]),
                            "status": "potential_candidate", "cwe": "CWE-89",
                            "remediation": "Use parameterised queries and "
                                           "suppress database error details.",
                        })
                    elif pair_differs and not (true_like and false_like):
                        # The true/false pair behaving the same as each
                        # other is a clean result (parameterised query:
                        # both appended values simply match no row),
                        # whether or not they match the baseline. Only
                        # an inconsistent pattern (pair differs, but not
                        # in the true-like-baseline shape) is
                        # inconclusive.
                        inconclusive.append(
                            "Boolean differential for {!r} was inconclusive "
                            "(true/false responses did not differ as expected).".format(target_input["name"]))
        if mode in ("xss", "both"):
            if assessor.request_limit_hit:
                skipped_inputs.append({
                    "name": target_input["name"], "source": target_input["source"],
                    "reason": "request limit reached",
                })
                continue
            fetched = _do_probe(target_input, "XSS", XSS_PAYLOAD)
            input_had_probe = True
            if fetched is not None:
                context = reflection_context(fetched["body"])
                if context["reflected"] and XSS_PAYLOAD in (ref_body or ""):
                    # The payload was already on the baseline page,
                    # so the reflection cannot be attributed to
                    # this input (control/canary discipline).
                    inconclusive.append(
                        "The XSS marker was already present in the "
                        "baseline response for {!r}, so reflection "
                        "could not be attributed to the input.".format(
                            target_input["name"]))
                elif context["reflected"]:
                    result["findings"].append({
                        "parameter": target_input["name"], "test": "XSS",
                        "result": "POTENTIAL CANDIDATE",
                        "evidence": "Token '{}' was reflected unescaped in an executable "
                                      "script context in the response "
                                      "(reflection context: {}).".format(XSS_TOKEN, context["context"]),
                        "method": "reflected_token", "detection_method": "reflected_token",
                        "confidence": _confidence_for("reflected_token"),
                        "severity": "Medium", "input_source": target_input["source"],
                        "endpoint": _endpoint_of(target_input["action"]),
                        "reflection_context": context["context"],
                        "title": "Possible reflected XSS in parameter {!r}".format(
                            target_input["name"]),
                        "status": "potential_candidate", "cwe": "CWE-79",
                        "remediation": "Context-encode reflected input and "
                                       "serve a Content-Security-Policy.",
                    })
        if not input_had_probe:
            skipped_inputs.append({
                "name": target_input["name"], "source": target_input["source"],
                "reason": "no probe was sent for this input",
            })

    # --- Coverage -----------------------------------------------------
    result["injection_points"] = [
        {"parameter": param, "test": test, "probes": count,
         "method": method, "endpoint": endpoint, "source": source}
        for (method, endpoint, param, source, _form_index, test), count
        in points.items()
    ]
    result["probes_attempted"] = probes_attempted
    result["probes_completed"] = probes_completed
    result["probes_failed"] = len(failed_probes)
    result["failed_probes"] = failed_probes
    result["failed_checks"] = failed_checks
    result["skipped_inputs"] = skipped_inputs
    # One entry per assessed input (endpoint + parameter), so the
    # same name assessed on two endpoints appears twice and the
    # list length matches the assessed coverage count.
    result["assessed_inputs"] = sorted(assessed_names)
    result["inconclusive_reasons"] = inconclusive
    result["scope"]["out_of_scope_skipped"] = sum(
        1 for item in skipped_inputs if "out of scope" in item.get("reason", ""))
    discovered_count = len(discovered)
    assessed_count = len(set(assessed_keys))
    # B3: coverage % is VERIFIED coverage, not "attempted" coverage.
    # Verified = assessed, at least one probe completed with HTTP
    # 2xx, and no check for that input failed. The denominator is
    # every input known about: discovered inputs plus inputs skipped
    # at discovery (submit/file, out-of-scope forms), which are not
    # in ``discovered``. Over-cap / request-limit skips are already
    # in ``discovered``, so they are not counted twice.
    verified_count = len([
        key for key in set(assessed_keys)
        if key in input_completed and key not in input_failed
    ])
    total_inputs = discovered_count + discovery_skipped_count
    coverage_percent = round(
        100.0 * verified_count / total_inputs, 1) if total_inputs else 0.0
    # B2: any failed check (transport, HTTP error, redirect, baseline
    # failure, request limit) means the scan is NOT complete.
    complete = (not failed_probes and not failed_checks
                and not assessor.request_limit_hit
                and bool(assessed_keys))
    coverage_complete = (complete and not skipped_inputs
                         and verified_count == total_inputs)
    result["complete"] = complete
    result["coverage"] = {
        "discovered": discovered_count,
        "assessed": assessed_count,
        "skipped": len(skipped_inputs),
        "failed": len(failed_checks),
        "coverage_percent": coverage_percent,
        "verified": verified_count,
        "total": total_inputs,
        "verified_coverage_percent": coverage_percent,
        "complete": complete,
        "coverage_complete": coverage_complete,
    }
    if assessor.request_limit_hit:
        result["coverage_notes"].append(
            "Request limit ({}) reached; some inputs were not tested.".format(assessor.max_requests))
    if skipped_inputs:
        result["coverage_notes"].append(
            "{} input(s) were skipped; coverage is not complete.".format(len(skipped_inputs)))
    if failed_checks:
        result["coverage_notes"].append(
            "{} check(s) failed; coverage is not complete.".format(len(failed_checks)))
    baseline_bad = (result["baseline_status"] is not None
                    and result["baseline_status"] >= 400)
    nothing_assessed = bool(discovered) and not assessed_keys
    if nothing_assessed and not result["findings"]:
        inconclusive.append(
            "No discovered input was probed (see the skipped inputs "
            "and their reasons), so the scan is incomplete.")
        result["inconclusive_reasons"] = inconclusive
    if (failed_probes or assessor.request_limit_hit or failed_checks
            or baseline_bad or nothing_assessed):
        result["verdict"] = "scan_incomplete"
    elif result["findings"]:
        result["verdict"] = "potential_candidate"
    elif inconclusive:
        result["verdict"] = "inconclusive"
    else:
        result["verdict"] = "no_candidates"
    return result


# The max-params value is threaded through the result dict so the
# helper above stays a plain function; assess_url stores it there.
def _max_params_for(result: dict[str, Any]) -> int:
    """Return the max-params limit stored on the result dict."""
    return int(result.get("_max_params", MAX_TEST_PARAMS))
