"""ISF Phase 2 engine: Advanced Web Security checks.

This module is the engine behind the Phase 2 additions to two existing
tools — it registers no tool of its own (``PLUGINS`` is empty), so it
adds no menu number of its own (the menu is 01-60 + Exit 61, with
tools 42-51 from the separate Advanced Web Security pack):

* ``vuln-scan`` gains API Security analysis, CSRF analysis and the
  two-account IDOR/BOLA check (``--advanced-web``, ``--idor-url``,
  ``--account-a`` / ``--account-b``).
* ``sqli-xss`` gains SSTI detection and advanced XSS analysis
  (``--advanced-web``).

Safety contract (every check family):

* Authorization is enforced by the caller through the shared
  ``require_authorization`` gate (menu prompt / CLI ``--authorize``)
  before any function here is called.
* Every request goes through ``safe_fetch`` — SSRF validation,
  connection pinning, redirect control, capped bodies. Requests are
  GET only, same-origin only (scheme/host/port), rate-limited and
  capped per family.
* Probes are non-destructive: SSTI uses a harmless arithmetic
  expression, XSS uses a unique marker with context characters (no
  script tag, no cookie/session access), CSRF analysis is passive
  (no state-changing request is ever submitted), and IDOR/BOLA only
  compares responses for object URLs and two test accounts the user
  supplies — it never enumerates IDs or guesses credentials.
* Findings use the unified schema and stay POTENTIAL CANDIDATE (or
  configuration / informational) with evidence and confidence. A
  missing header or a weak signal alone is never presented as a
  confirmed vulnerability.
* Secrets never reach evidence or logs: account headers supplied by
  the user are used for the request only, and evidence carries key
  names, statuses, sizes and hashes — never credential values or
  response bodies.
"""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import secrets
import time
from html.parser import HTMLParser
from typing import Any, Callable, Optional
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse

import requests

from isf.core.report import make_finding
from isf.core.utils import (
    SSRFBlockedError,
    describe_fetch_error,
    get_session,
    normalize_url,
    safe_fetch,
)
from isf.plugins.sqli_engine import detect_sqli_errors

#: This engine registers no menu tool of its own (Phase 2 design rule:
#: it adds no menu number; the menu is 01-60 + Exit 61).
PLUGINS: list = []

#: Origin sent on API/CORS probes so a reflected-origin policy shows up.
CORS_TEST_ORIGIN = "https://isf-cors-test.example"

#: Curated API paths probed with GET only. Small on purpose: these are
#: the well-known documentation / data / debug locations, not a
#: directory brute-force list.
API_PROBE_PATHS = (
    "/api",
    "/api/v1",
    "/api/docs",
    "/api/openapi.json",
    "/openapi.json",
    "/swagger.json",
    "/api/swagger.json",
    "/api/users",
    "/api/admin",
    "/api/config",
    "/api/debug",
    "/graphql",
    "/.well-known/openid-configuration",
    "/api/health",
)

#: Paths whose unauthenticated 200 JSON response is itself a signal.
_SENSITIVE_API_PATHS = ("/api/users", "/api/admin", "/api/config", "/api/debug")
#: Paths that are public by design; a 200 there is information only.
_PUBLIC_API_PATHS = ("/.well-known/openid-configuration", "/api/health")

MAX_IDOR_URLS = 10
MAX_ADVANCED_PARAMS = 4
MAX_FORMS_REPORTED = 20
MAX_EXTERNAL_SCRIPTS = 3

_SENSITIVE_KEYS = {
    "password", "passwd", "pwd", "secret", "token", "access_token",
    "refresh_token", "api_key", "apikey", "private_key", "ssn",
    "social_security", "credit_card", "card_number", "cvv", "email",
    "phone", "address", "date_of_birth", "dob", "salary", "is_admin",
    "is_staff", "is_superuser", "role", "permissions", "session",
    "session_id", "auth_token", "otp", "pin",
}

_VERBOSE_ERROR_PATTERNS = (
    (r"traceback \(most recent call last\)", "Python traceback"),
    (r"stack trace", "stack trace text"),
    (r"jinja2\.exceptions|templatesyntaxerror|templatenotfound",
     "template engine error"),
    (r"freemarker\.core|freemarker template error", "FreeMarker error"),
    (r"twig[_\\]error", "Twig error"),
    (r"fatal error:.*on line \d+", "PHP fatal error with file/line"),
    (r"warning:.*on line \d+", "PHP warning with file/line"),
    (r"at java\.|java\.lang\.\w+exception", "Java exception"),
    (r"system\.\w+exception", ".NET exception"),
    (r"/var/www/|/home/\w+/|c:\\\\inetpub", "server file path"),
    (r"debug\s*[:=]\s*true", "debug mode flag"),
    (r"django\.core\.exceptions|werkzeug\.exceptions", "framework exception"),
)

_REDACT_PATTERNS = (
    (re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}"),
     r"\1 <redacted>"),
    (re.compile(r"(?i)\b(authorization|cookie|set-cookie|x-api-key|api[-_ ]?key|"
                r"access[-_ ]?token|refresh[-_ ]?token|password|passwd|secret)"
                r"(\s*[:=]\s*)[^\s,;\"']+"),
     r"\1\2<redacted>"),
    (re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\."
                r"[A-Za-z0-9_\-]{4,}\b"), "<redacted-jwt>"),
    (re.compile(r"(?i)\"(password|passwd|secret|token|api_key|access_token)\""
                r"(\s*:\s*)\"[^\"]*\""), r'"\1"\2"<redacted>"'),
)


def redact_text(text: Any, limit: int = 240) -> str:
    """Redact credential-looking values from evidence text (pure)."""
    value = "" if text is None else str(text)
    for pattern, replacement in _REDACT_PATTERNS:
        value = pattern.sub(replacement, value)
    value = " ".join(value.split())
    return value[:limit]


def validate_http_url(raw: Any) -> str:
    """Normalise and validate a target URL or raise ``ValueError``.

    Rejects empty input, non-HTTP schemes, missing hosts and embedded
    credentials before any authorization prompt or network request.
    The SSRF guard in ``safe_fetch`` still validates DNS and pins the
    connection on every request.
    """
    url = normalize_url(raw if isinstance(raw, str) else "")
    if not url:
        raise ValueError("No URL given.")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise ValueError("Only http:// and https:// targets are supported.")
    if not parsed.hostname:
        raise ValueError("The URL has no host: {!r}.".format(raw))
    if parsed.username or parsed.password:
        raise ValueError(
            "URLs with embedded credentials are refused; use the "
            "account header options for authenticated checks.")
    if any(ch in url for ch in " \t\r\n\\"):
        raise ValueError("The URL contains spaces or control characters.")
    return url


def _origin(url: str) -> tuple[str, str, int]:
    parsed = urlparse(url or "")
    try:
        port = parsed.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if parsed.scheme.lower() == "https" else 80
    return (parsed.scheme.lower(),
            (parsed.hostname or "").lower(), port)


def _same_host(url_a: str, url_b: str) -> bool:
    """Same origin: scheme, host and effective port must all match.

    A different port is a different service, so account headers and
    other credentials must never be sent there; an https -> http
    downgrade is likewise a different origin.
    """
    return _origin(url_a) == _origin(url_b)


def parse_header_spec(spec: Any) -> dict[str, str]:
    """Parse one ``Name: value`` account header spec (pure).

    Raises ``ValueError`` on a malformed spec. The value is returned
    for request use only; callers must never log or report it.
    """
    text = str(spec or "").strip()
    name, sep, value = text.partition(":")
    name = name.strip()
    value = value.strip()
    if not sep or not re.fullmatch(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+", name):
        raise ValueError(
            "Account header must look like 'Cookie: name=value' or "
            "'Authorization: Bearer <token>'.")
    if not value or any(ch in value for ch in "\r\n"):
        raise ValueError("Account header {!r} has no usable value.".format(name))
    return {name: value}


def merge_header_specs(specs: Any) -> dict[str, str]:
    """Merge a list of header specs into one dict (pure)."""
    merged: dict[str, str] = {}
    if isinstance(specs, str):
        specs = [specs]
    for spec in specs or []:
        if str(spec).strip():
            merged.update(parse_header_spec(spec))
    return merged


def _sleep(seconds: float) -> None:
    time.sleep(seconds)


class _Fetcher:
    """Rate-limited, capped GET transport over ``safe_fetch``.

    ``get_fn`` is injectable for offline tests; its signature is
    ``get_fn(session, url, timeout, allow_private, headers)`` and it
    must return a response-like object or raise like ``safe_fetch``.
    """

    def __init__(self, session=None, timeout: int = 10,
                 allow_private: bool = False, get_fn: Optional[Callable] = None,
                 max_requests: int = 40, min_delay: float = 0.0):
        self._own_session = session is None
        self.session = session if session is not None else get_session()
        self.timeout = max(1, int(timeout or 10))
        self.allow_private = bool(allow_private)
        self.get_fn = get_fn
        self.max_requests = max(1, int(max_requests))
        self.min_delay = max(0.0, float(min_delay or 0.0))
        self.requests_made = 0
        self._last_request_at: Optional[float] = None

    def close(self) -> None:
        if self._own_session:
            try:
                self.session.close()
            except Exception:
                pass

    def get(self, url: str, headers: Optional[dict] = None) -> dict[str, Any]:
        """GET one URL; never raises for transport problems."""
        result: dict[str, Any] = {
            "url": url, "status": None, "headers": {}, "set_cookies": [],
            "text": "", "final_url": url, "error": "", "blocked": False,
            "skipped": False,
        }
        if self.requests_made >= self.max_requests:
            result["skipped"] = True
            result["error"] = "request limit reached"
            return result
        if self._last_request_at is not None and self.min_delay:
            wait = self.min_delay - (time.monotonic() - self._last_request_at)
            if wait > 0:
                _sleep(wait)
        self._last_request_at = time.monotonic()
        self.requests_made += 1
        try:
            if self.get_fn is not None:
                response = self.get_fn(self.session, url, self.timeout,
                                       self.allow_private, headers)
            else:
                response = safe_fetch(
                    self.session, url, timeout=self.timeout,
                    allow_private=self.allow_private, headers=headers)
        except SSRFBlockedError as exc:
            result["blocked"] = True
            result["error"] = describe_fetch_error(exc)
            return result
        except requests.RequestException as exc:
            result["error"] = redact_text(
                "Request failed: {}".format(exc), limit=200)
            return result
        except Exception as exc:  # a check must never crash the tool
            result["error"] = redact_text(
                "Request failed: {}: {}".format(type(exc).__name__, exc),
                limit=200)
            return result
        result["status"] = getattr(response, "status_code", None)
        result["final_url"] = getattr(response, "url", url) or url
        raw_headers = getattr(response, "headers", None) or {}
        try:
            items = list(raw_headers.items())
        except Exception:
            items = []
        result["headers"] = {str(k).lower(): str(v) for k, v in items}
        result["set_cookies"] = _set_cookie_values(response, result["headers"])
        try:
            result["text"] = response.text or ""
        except Exception:
            result["text"] = ""
        return result


def _split_set_cookie(value: str) -> list[str]:
    """Split a combined Set-Cookie header into individual cookies."""
    parts = re.split(r",\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)", value or "")
    return [part.strip() for part in parts if part.strip()]


def _set_cookie_values(response: Any, lowered_headers: dict) -> list[str]:
    headers = getattr(response, "headers", None)
    for source in (headers, getattr(getattr(response, "raw", None),
                                    "headers", None)):
        get_list = getattr(source, "getlist", None) or getattr(
            source, "get_list", None)
        if callable(get_list):
            try:
                values = get_list("Set-Cookie")
            except Exception:
                values = None
            if values:
                return [str(v) for v in values]
    combined = lowered_headers.get("set-cookie", "")
    return _split_set_cookie(combined) if combined else []


def _family_result(family: str, target: str) -> dict[str, Any]:
    return {
        "family": family, "target": target, "status": "ok", "error": "",
        "findings": [], "rows": [], "checks": {}, "notes": [],
        "requests_made": 0,
    }


def _row(result: dict, label: str, value: Any) -> None:
    result["rows"].append({"label": label, "value": str(value)})


def _parse_json(text: str) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None


def _sensitive_key_paths(data: Any, prefix: str = "", depth: int = 0,
                         budget: Optional[list] = None) -> list[str]:
    """Collect sensitive JSON key paths (names only, never values)."""
    if budget is None:
        budget = [400]
    found: list[str] = []
    if depth > 6 or budget[0] <= 0:
        return found
    if isinstance(data, dict):
        for key, value in data.items():
            budget[0] -= 1
            if budget[0] <= 0:
                break
            path = "{}.{}".format(prefix, key) if prefix else str(key)
            if str(key).lower() in _SENSITIVE_KEYS:
                found.append(path)
            found.extend(_sensitive_key_paths(value, path, depth + 1, budget))
    elif isinstance(data, list):
        for item in data[:10]:
            found.extend(_sensitive_key_paths(item, prefix, depth + 1, budget))
    return found


def _verbose_error_labels(text: str) -> list[str]:
    labels = []
    body = text or ""
    for pattern, label in _VERBOSE_ERROR_PATTERNS:
        if re.search(pattern, body, re.IGNORECASE) and label not in labels:
            labels.append(label)
    for label in detect_sqli_errors(body):
        labels.append("database error ({})".format(label))
    return labels


def _body_similarity(text_a: str, text_b: str) -> float:
    """0-1 similarity of two bodies, whitespace-normalised, capped."""
    norm_a = " ".join((text_a or "").split())[:20000]
    norm_b = " ".join((text_b or "").split())[:20000]
    if not norm_a and not norm_b:
        return 1.0
    if not norm_a or not norm_b:
        return 0.0
    return difflib.SequenceMatcher(None, norm_a, norm_b).ratio()


# ---------------------------------------------------------------------------
# 1. API Security analysis
# ---------------------------------------------------------------------------

def _cors_verdict(allow_origin: str, allow_credentials: str,
                  origin: str) -> tuple[str, str]:
    """Judge a CORS response with the same rules as cors-check (pure)."""
    acao = (allow_origin or "").strip()
    acac = (allow_credentials or "").strip().lower()
    if not acao:
        return "SAFE", "no Access-Control-Allow-Origin header"
    if acao.lower() == "null" and acac == "true":
        return "VULNERABLE", "'null' origin reflected with credentials"
    if acao.lower() == origin.lower() and acac == "true":
        return "VULNERABLE", "test origin reflected with credentials"
    if acao == "*" and acac == "true":
        return "RISKY", "wildcard origin with credentials allowed"
    if acao.lower() == origin.lower():
        return "RISKY", "test origin reflected without credentials"
    if acao == "*":
        return "RISKY", "wildcard origin without credentials"
    if acao.lower() == "null":
        return "RISKY", "'null' origin allowed"
    return "SAFE", "test origin is not allowed"


def analyze_api(url: str, session=None, timeout: int = 10,
                allow_private: bool = False, get_fn: Optional[Callable] = None,
                min_delay: float = 0.0, max_requests: int = 40) -> dict[str, Any]:
    """API Security analysis for one authorized target (GET only).

    Fetches the target, then a small curated list of well-known API
    paths on the same origin. A soft-404 baseline (a path that should
    not exist) keeps SPA fallbacks and catch-all 200 pages from being
    reported as exposed endpoints. Findings are candidates /
    configuration findings with evidence.
    """
    try:
        target = validate_http_url(url)
    except ValueError as exc:
        result = _family_result("api", str(url or ""))
        result.update(status="error", error=str(exc))
        return result
    result = _family_result("api", target)
    parsed = urlparse(target)
    origin = "{}://{}".format(parsed.scheme, parsed.netloc)
    fetcher = _Fetcher(session=session, timeout=timeout,
                       allow_private=allow_private, get_fn=get_fn,
                       max_requests=max_requests, min_delay=min_delay)
    probe_headers = {"Origin": CORS_TEST_ORIGIN,
                     "Accept": "application/json, text/html;q=0.5"}
    try:
        base = fetcher.get(target, headers=probe_headers)
        if base["blocked"]:
            result.update(status="blocked", error=base["error"])
            return result
        if base["status"] is None:
            result.update(status="error",
                          error=base["error"] or "Target unreachable.")
            return result
        baseline = fetcher.get(
            origin + "/isf-api-baseline-not-found-7f3a", headers=probe_headers)

        endpoints: list[dict[str, Any]] = []
        auth_gated: list[str] = []
        rate_headers_seen: set[str] = set()
        cors_checked: list[tuple[str, str, str]] = []
        missing_xcto: list[str] = []
        sensitive_uncached: list[str] = []
        verbose_seen: dict[str, list[str]] = {}
        stopped_for_429 = False

        def inspect(path_label: str, response: dict, is_base: bool = False):
            headers = response["headers"]
            for name in headers:
                if name.startswith(("x-ratelimit", "ratelimit")) \
                        or name == "retry-after":
                    rate_headers_seen.add(name)
            labels = _verbose_error_labels(response["text"])
            if labels:
                verbose_seen[path_label] = labels
            content_type = headers.get("content-type", "")
            data = _parse_json(response["text"]) \
                if response["text"].strip()[:1] in ("{", "[") else None
            is_json = "json" in content_type or data is not None
            if is_json and response["status"] and 200 <= response["status"] < 300:
                if "x-content-type-options" not in headers:
                    missing_xcto.append(path_label)
                sensitive = _sensitive_key_paths(data) if data is not None else []
                cache = headers.get("cache-control", "").lower()
                if sensitive and "no-store" not in cache and "private" not in cache:
                    sensitive_uncached.append(path_label)
            else:
                sensitive = _sensitive_key_paths(data) if data is not None else []
            acao = headers.get("access-control-allow-origin", "")
            if acao:
                verdict, reason = _cors_verdict(
                    acao, headers.get("access-control-allow-credentials", ""),
                    CORS_TEST_ORIGIN)
                cors_checked.append((path_label, verdict, reason))
            return data, is_json, sensitive

        base_data, base_is_json, base_sensitive = inspect(
            parsed.path or "/", base, is_base=True)
        if base_sensitive and base["status"] and base["status"] < 300:
            result["findings"].append(make_finding(
                "API response exposes sensitive fields without authentication",
                severity="high", confidence=70,
                evidence="GET {} returned HTTP {} with sensitive JSON "
                         "field(s): {} (values not recorded).".format(
                             target, base["status"],
                             ", ".join(base_sensitive[:8])),
                remediation="Require authentication and authorization on "
                            "this endpoint and return only the fields "
                            "the caller needs.",
                cwe="CWE-200", status="potential_candidate",
                family="api", endpoint=target))

        for path in API_PROBE_PATHS:
            if stopped_for_429:
                break
            if path == (parsed.path or "/"):
                continue
            response = fetcher.get(origin + path, headers=probe_headers)
            if response["skipped"]:
                result["notes"].append(
                    "API path probing stopped at the request limit.")
                break
            if response["blocked"]:
                result["notes"].append(
                    "API path {} was blocked by SSRF protection.".format(path))
                continue
            if response["status"] is None:
                continue
            if response["status"] == 429:
                stopped_for_429 = True
                result["notes"].append(
                    "Target returned HTTP 429 at {}; API probing stopped "
                    "to respect the rate limit.".format(path))
                rate_headers_seen.add("http-429")
                continue
            data, is_json, sensitive = inspect(path, response)
            status = response["status"]
            if status in (401, 403):
                auth_gated.append(path)
                endpoints.append({"path": path, "status": status,
                                  "note": "authentication required"})
                continue
            if not (200 <= status < 300):
                continue
            # Soft-404 / SPA fallback guard: a 200 that matches the
            # known-nonexistent baseline is not an exposed endpoint.
            if baseline["status"] == status and _body_similarity(
                    response["text"], baseline["text"]) >= 0.92:
                endpoints.append({"path": path, "status": status,
                                  "note": "matches soft-404 baseline"})
                continue
            text_lower = response["text"].lower()
            is_docs = ("openapi" in text_lower or "swagger" in text_lower) \
                and path not in _PUBLIC_API_PATHS
            endpoints.append({"path": path, "status": status,
                              "note": "JSON" if is_json else "responds"})
            if path in _PUBLIC_API_PATHS:
                continue
            if is_docs:
                result["findings"].append(make_finding(
                    "API documentation / schema exposed",
                    severity="medium", confidence=85,
                    evidence="GET {}{} returned HTTP {} containing an "
                             "OpenAPI/Swagger schema.".format(
                                 origin, path, status),
                    remediation="Restrict API documentation to "
                                "authenticated users in production, or "
                                "confirm it is intentionally public.",
                    cwe="CWE-200", status="configuration",
                    family="api", endpoint=origin + path))
            elif sensitive:
                result["findings"].append(make_finding(
                    "Unauthenticated API endpoint exposes sensitive fields",
                    severity="high", confidence=70,
                    evidence="GET {}{} returned HTTP {} without "
                             "authentication, with sensitive JSON "
                             "field(s): {} (values not recorded).".format(
                                 origin, path, status,
                                 ", ".join(sensitive[:8])),
                    remediation="Require authentication and per-object "
                                "authorization; minimise returned fields.",
                    cwe="CWE-200", status="potential_candidate",
                    family="api", endpoint=origin + path))
            elif path in _SENSITIVE_API_PATHS and is_json:
                result["findings"].append(make_finding(
                    "Sensitive API path responds without authentication",
                    severity="medium", confidence=55,
                    evidence="GET {}{} returned HTTP {} JSON without "
                             "authentication (no sensitive field names "
                             "were seen in the sampled response).".format(
                                 origin, path, status),
                    remediation="Confirm this endpoint is meant to be "
                                "public; otherwise require authentication.",
                    cwe="CWE-862", status="potential_candidate",
                    family="api", endpoint=origin + path))
            elif path == "/graphql" and is_json:
                result["findings"].append(make_finding(
                    "GraphQL endpoint reachable",
                    severity="info", confidence=80,
                    evidence="GET {}/graphql returned HTTP {} JSON. "
                             "Introspection was not attempted.".format(
                                 origin, status),
                    remediation="Confirm GraphQL introspection and "
                                "field-level authorization match your "
                                "production policy.",
                    cwe=None, status="informational",
                    family="api", endpoint=origin + path))

        for path_label, verdict, reason in cors_checked:
            if verdict in ("VULNERABLE", "RISKY"):
                result["findings"].append(make_finding(
                    "API CORS policy ({})".format(verdict),
                    severity="high" if verdict == "VULNERABLE" else "medium",
                    confidence=90 if verdict == "VULNERABLE" else 70,
                    evidence="Origin {} on {}: {}.".format(
                        CORS_TEST_ORIGIN, path_label, reason),
                    remediation="Reflect only trusted origins and never "
                                "combine wildcard or 'null' origins "
                                "with credentials.",
                    cwe="CWE-942",
                    status="potential_candidate" if verdict == "VULNERABLE"
                           else "configuration",
                    family="api", endpoint=path_label))
        if missing_xcto:
            result["findings"].append(make_finding(
                "API JSON responses missing X-Content-Type-Options",
                severity="low", confidence=90,
                evidence="JSON response(s) without the header: {}.".format(
                    ", ".join(sorted(set(missing_xcto))[:6])),
                remediation="Send 'X-Content-Type-Options: nosniff' on "
                            "API responses.",
                cwe=None, status="configuration", family="api"))
        if sensitive_uncached:
            result["findings"].append(make_finding(
                "Sensitive API response may be cached",
                severity="low", confidence=75,
                evidence="Response(s) with sensitive fields and no "
                         "Cache-Control no-store/private: {}.".format(
                             ", ".join(sorted(set(sensitive_uncached))[:6])),
                remediation="Send 'Cache-Control: no-store' on "
                            "responses containing sensitive data.",
                cwe="CWE-525", status="configuration", family="api"))
        for path_label, labels in verbose_seen.items():
            result["findings"].append(make_finding(
                "Verbose error / debug detail in API response",
                severity="medium", confidence=65,
                evidence="{} response contains: {} (body not "
                         "recorded).".format(path_label, ", ".join(labels)),
                remediation="Return generic error messages to clients "
                            "and log detail server-side only.",
                cwe="CWE-209", status="potential_candidate",
                family="api", endpoint=path_label))

        result["checks"] = {
            "base_status": base["status"],
            "base_is_json": base_is_json,
            "endpoints": endpoints,
            "auth_gated_paths": auth_gated,
            "rate_limit_signals": sorted(rate_headers_seen),
            "cors_responses_checked": len(cors_checked),
            "stopped_for_rate_limit": stopped_for_429,
        }
        _row(result, "API base", "{} -> HTTP {}{}".format(
            target, base["status"], " (JSON)" if base_is_json else ""))
        exposed = [e for e in endpoints
                   if e["note"] not in ("authentication required",
                                        "matches soft-404 baseline")]
        _row(result, "API paths responding",
             ", ".join("{} ({})".format(e["path"], e["status"])
                       for e in exposed) or "None of the curated paths")
        _row(result, "API paths requiring auth",
             ", ".join(auth_gated) or "None observed")
        _row(result, "API rate-limit signals",
             ", ".join(sorted(rate_headers_seen))
             or "No rate-limit headers observed (signal only; "
                "absence alone proves nothing)")
        return result
    finally:
        result["requests_made"] = fetcher.requests_made
        fetcher.close()


# ---------------------------------------------------------------------------
# 2. IDOR / BOLA (two user-supplied authorized test accounts only)
# ---------------------------------------------------------------------------

def _response_fingerprint(response: dict) -> dict[str, Any]:
    data = _parse_json(response["text"]) \
        if response["text"].strip()[:1] in ("{", "[") else None
    return {
        "status": response["status"],
        "size": len(response["text"].encode("utf-8", "ignore")),
        "sha256_prefix": hashlib.sha256(
            response["text"].encode("utf-8", "ignore")).hexdigest()[:12],
        "sensitive_keys": _sensitive_key_paths(data) if data is not None else [],
        "json_keys": sorted(data.keys())[:20] if isinstance(data, dict) else [],
    }


def check_idor(object_urls: Any, account_a_headers: Any,
               account_b_headers: Any, base_url: Optional[str] = None,
               session=None, timeout: int = 10, allow_private: bool = False,
               get_fn: Optional[Callable] = None, min_delay: float = 0.0,
               max_requests: int = 30) -> dict[str, Any]:
    """IDOR/BOLA comparison with two authorized test accounts.

    ``object_urls`` are object URLs the user supplies (objects owned
    by account A). Each is fetched as account A, as account B and
    without authentication. A candidate is reported only when account
    B (or an unauthenticated request) receives a response closely
    matching account A's. IDs are never enumerated and credentials
    are never guessed; account headers are used for requests only
    and never appear in the result.
    """
    result = _family_result("idor", str(base_url or ""))
    try:
        headers_a = merge_header_specs(account_a_headers) \
            if not isinstance(account_a_headers, dict) else dict(account_a_headers)
        headers_b = merge_header_specs(account_b_headers) \
            if not isinstance(account_b_headers, dict) else dict(account_b_headers)
    except ValueError as exc:
        result.update(status="error", error=str(exc))
        return result
    if not headers_a or not headers_b:
        result.update(status="error", error=(
            "IDOR/BOLA needs two authorized test accounts: supply both "
            "--account-a and --account-b headers."))
        return result
    if headers_a == headers_b:
        result.update(status="error", error=(
            "Account A and account B headers are identical; two "
            "different test accounts are required."))
        return result
    if isinstance(object_urls, str):
        object_urls = [u.strip() for u in object_urls.split(",") if u.strip()]
    urls: list[str] = []
    for raw in object_urls or []:
        try:
            urls.append(validate_http_url(str(raw).strip()))
        except ValueError as exc:
            result.update(status="error", error=str(exc))
            return result
    if not urls:
        result.update(status="error", error=(
            "IDOR/BOLA needs at least one object URL owned by account "
            "A (--idor-url)."))
        return result
    if len(urls) > MAX_IDOR_URLS:
        result["notes"].append(
            "Only the first {} object URLs were checked.".format(MAX_IDOR_URLS))
        urls = urls[:MAX_IDOR_URLS]
    host_url = base_url or urls[0]
    for url in urls:
        if not _same_host(url, host_url):
            # Checked before the fetcher exists, so no account
            # header is ever sent cross-origin or to another port.
            result.update(status="error", error=(
                "Object URL {} is not on the target origin "
                "(scheme/host/port); cross-origin IDOR checks are "
                "refused and no account header was sent.".format(url)))
            return result
    result["target"] = host_url
    fetcher = _Fetcher(session=session, timeout=timeout,
                       allow_private=allow_private, get_fn=get_fn,
                       max_requests=max_requests, min_delay=min_delay)
    comparisons: list[dict[str, Any]] = []
    try:
        for url in urls:
            as_a = fetcher.get(url, headers=dict(headers_a))
            as_b = fetcher.get(url, headers=dict(headers_b))
            as_anon = fetcher.get(url)
            fp_a = _response_fingerprint(as_a)
            fp_b = _response_fingerprint(as_b)
            fp_anon = _response_fingerprint(as_anon)
            sim_b = _body_similarity(as_a["text"], as_b["text"]) \
                if as_a["status"] and as_b["status"] else 0.0
            sim_anon = _body_similarity(as_a["text"], as_anon["text"]) \
                if as_a["status"] and as_anon["status"] else 0.0
            entry = {
                "url": url, "account_a": fp_a, "account_b": fp_b,
                "unauthenticated": fp_anon,
                "similarity_b": round(sim_b, 3),
                "similarity_unauthenticated": round(sim_anon, 3),
                "verdict": "inconclusive",
            }
            a_ok = as_a["status"] is not None and 200 <= as_a["status"] < 300
            b_ok = as_b["status"] is not None and 200 <= as_b["status"] < 300
            anon_ok = as_anon["status"] is not None \
                and 200 <= as_anon["status"] < 300
            if not a_ok:
                entry["verdict"] = "inconclusive_account_a_no_access"
                _row(result, "IDOR {}".format(url),
                     "Account A got HTTP {} - cannot compare; check "
                     "the object URL belongs to account A.".format(
                         as_a["status"]))
            elif anon_ok and sim_anon >= 0.85:
                entry["verdict"] = "candidate_unauthenticated_access"
                result["findings"].append(make_finding(
                    "Object accessible without authentication (IDOR/BOLA candidate)",
                    severity="high", confidence=85,
                    evidence="{} as account A: HTTP {} ({} bytes); "
                             "unauthenticated: HTTP {} ({} bytes), "
                             "body similarity {:.0%}; sensitive field "
                             "name(s): {} (values not recorded).".format(
                                 url, fp_a["status"], fp_a["size"],
                                 fp_anon["status"], fp_anon["size"],
                                 sim_anon,
                                 ", ".join(fp_a["sensitive_keys"][:8])
                                 or "none seen"),
                    remediation="Enforce authentication and per-object "
                                "ownership checks on this endpoint.",
                    cwe="CWE-862", status="potential_candidate",
                    family="idor", endpoint=url))
                _row(result, "IDOR {}".format(url),
                     "POTENTIAL CANDIDATE - unauthenticated response "
                     "matches account A ({:.0%} similar).".format(sim_anon))
            elif b_ok and sim_b >= 0.85:
                entry["verdict"] = "candidate_cross_account_access"
                result["findings"].append(make_finding(
                    "Cross-account object access (IDOR/BOLA candidate)",
                    severity="high", confidence=70,
                    evidence="{} as account A: HTTP {} ({} bytes); as "
                             "account B: HTTP {} ({} bytes), body "
                             "similarity {:.0%}; sensitive field "
                             "name(s): {} (values not recorded).".format(
                                 url, fp_a["status"], fp_a["size"],
                                 fp_b["status"], fp_b["size"], sim_b,
                                 ", ".join(fp_a["sensitive_keys"][:8])
                                 or "none seen"),
                    remediation="Enforce per-object ownership / "
                                "authorization checks so one account "
                                "cannot read another account's objects.",
                    cwe="CWE-639", status="potential_candidate",
                    family="idor", endpoint=url))
                _row(result, "IDOR {}".format(url),
                     "POTENTIAL CANDIDATE - account B response matches "
                     "account A ({:.0%} similar).".format(sim_b))
            elif as_b["status"] in (401, 403, 404) and not anon_ok:
                entry["verdict"] = "protected"
                _row(result, "IDOR {}".format(url),
                     "Protected - account B got HTTP {}, "
                     "unauthenticated got HTTP {}.".format(
                         as_b["status"], as_anon["status"]))
            else:
                entry["verdict"] = "no_candidate"
                _row(result, "IDOR {}".format(url),
                     "No candidate - A HTTP {}, B HTTP {} ({:.0%} "
                     "similar), unauthenticated HTTP {}.".format(
                         as_a["status"], as_b["status"], sim_b,
                         as_anon["status"]))
            comparisons.append(entry)
        result["checks"] = {"comparisons": comparisons,
                            "object_urls_checked": len(comparisons)}
        return result
    finally:
        result["requests_made"] = fetcher.requests_made
        fetcher.close()


# ---------------------------------------------------------------------------
# 3. SSTI detection (safe arithmetic probes only)
# ---------------------------------------------------------------------------

#: (family label, template) — ``{a}``/``{b}`` are replaced with the
#: probe operands. Arithmetic only: no attribute access, no function
#: calls, no file or command payloads of any kind.
SSTI_PROBES = (
    ("Jinja2/Twig/Nunjucks style", "{{{{{a}*{b}}}}}"),
    ("FreeMarker/EL style", "${{{a}*{b}}}"),
    ("Ruby/Thymeleaf style", "#{{{a}*{b}}}"),
    ("ERB/EJS style", "<%= {a}*{b} %>"),
    ("Thymeleaf inline style", "[[${{{a}*{b}}}]]"),
    ("Smarty style", "{{{a}*{b}}}"),
)

_SSTI_ERROR_PATTERNS = (
    r"jinja2\.exceptions", r"templatesyntaxerror", r"templatenotfound",
    r"freemarker\.core", r"twig[_\\]error", r"smarty.*error",
    r"velocity.*exception", r"thymeleaf.*exception",
    r"undefined variable.*template", r"template.*parse error",
)


def _query_params(url: str) -> list[tuple[str, str]]:
    return parse_qsl(urlparse(url).query, keep_blank_values=True)


def _set_param(url: str, param: str, value: str) -> str:
    parsed = urlparse(url)
    query = [(k, v) for k, v in parse_qsl(parsed.query, keep_blank_values=True)
             if k != param]
    query.append((param, value))
    return parsed._replace(query=urlencode(query)).geturl()


def _probe_params(url: str, max_params: int) -> tuple[list[str], str]:
    names: list[str] = []
    for name, _value in _query_params(url):
        if name not in names:
            names.append(name)
    if names:
        return names[:max_params], "url"
    return ["q"], "default"


def check_ssti(url: str, session=None, timeout: int = 10,
               allow_private: bool = False, get_fn: Optional[Callable] = None,
               min_delay: float = 0.0, max_requests: int = 40,
               max_params: int = MAX_ADVANCED_PARAMS) -> dict[str, Any]:
    """SSTI detection with safe arithmetic probes (GET only).

    For each parameter a plain-text control (``a*b`` as literal text)
    and one arithmetic expression per template syntax family are
    sent. A candidate needs the computed product in the probe
    response and absent from both the baseline and the control, so a
    page that merely echoes input or already contains the number is
    not flagged.
    """
    try:
        target = validate_http_url(url)
    except ValueError as exc:
        result = _family_result("ssti", str(url or ""))
        result.update(status="error", error=str(exc))
        return result
    result = _family_result("ssti", target)
    params, param_source = _probe_params(
        target, max(1, min(MAX_ADVANCED_PARAMS, int(max_params or 4))))
    # Unusual operands make an accidental product match unlikely.
    operand_a = 700 + secrets.randbelow(200)
    operand_b = 600 + secrets.randbelow(200)
    product = str(operand_a * operand_b)
    fetcher = _Fetcher(session=session, timeout=timeout,
                       allow_private=allow_private, get_fn=get_fn,
                       max_requests=max_requests, min_delay=min_delay)
    tested: list[dict[str, Any]] = []
    try:
        baseline = fetcher.get(target)
        if baseline["blocked"]:
            result.update(status="blocked", error=baseline["error"])
            return result
        if baseline["status"] is None:
            result.update(status="error",
                          error=baseline["error"] or "Target unreachable.")
            return result
        baseline_has_product = product in baseline["text"]
        for param in params:
            entry = {"parameter": param, "candidate": False,
                     "syntax_family": None, "probes_sent": 0}
            control = fetcher.get(_set_param(
                target, param, "{}*{}".format(operand_a, operand_b)))
            entry["probes_sent"] += 1
            control_has_product = product in control["text"]
            for family, template in SSTI_PROBES:
                expression = template.format(a=operand_a, b=operand_b)
                response = fetcher.get(_set_param(target, param, expression))
                entry["probes_sent"] += 1
                if response["skipped"]:
                    result["notes"].append(
                        "SSTI probing stopped at the request limit.")
                    break
                evaluated = (
                    response["status"] is not None
                    and 200 <= response["status"] < 400
                    and product in response["text"]
                    and expression not in response["text"]
                    and not baseline_has_product
                    and not control_has_product)
                if evaluated:
                    entry["candidate"] = True
                    entry["syntax_family"] = family
                    result["findings"].append(make_finding(
                        "Server-side template injection candidate ({})".format(
                            family),
                        severity="high", confidence=75,
                        evidence="Parameter '{}' evaluated the harmless "
                                 "arithmetic probe {} to {}; the product "
                                 "was absent from the baseline and the "
                                 "plain-text control response.".format(
                                     param, expression, product),
                        remediation="Never render user input as a "
                                    "template; pass it as data with "
                                    "auto-escaping and use a sandboxed "
                                    "template configuration.",
                        cwe="CWE-1336", status="potential_candidate",
                        family="ssti", parameter=param))
                    break
                error_signal = any(
                    re.search(pattern, response["text"], re.IGNORECASE)
                    for pattern in _SSTI_ERROR_PATTERNS)
                if error_signal and not entry.get("error_signal"):
                    entry["error_signal"] = family
            if not entry["candidate"] and entry.get("error_signal"):
                result["findings"].append(make_finding(
                    "Template error signal on parameter '{}'".format(param),
                    severity="low", confidence=40,
                    evidence="A {} arithmetic probe produced a template "
                             "engine error response; evaluation was "
                             "not confirmed.".format(entry["error_signal"]),
                    remediation="Review how this parameter reaches the "
                                "template layer and return generic "
                                "errors to clients.",
                    cwe="CWE-1336", status="potential_candidate",
                    family="ssti", parameter=param))
            tested.append(entry)
            _row(result, "SSTI parameter '{}'".format(param),
                 "POTENTIAL CANDIDATE ({})".format(entry["syntax_family"])
                 if entry["candidate"] else
                 "No arithmetic evaluation observed ({} probes)".format(
                     entry["probes_sent"]))
        result["checks"] = {
            "parameters": tested, "parameter_source": param_source,
            "baseline_status": baseline["status"],
        }
        if param_source == "default":
            result["notes"].append(
                "URL had no query parameters, so the default parameter "
                "'q' was tested.")
        return result
    finally:
        result["requests_made"] = fetcher.requests_made
        fetcher.close()


# ---------------------------------------------------------------------------
# 4. CSRF analysis (passive: fetched pages only, nothing submitted)
# ---------------------------------------------------------------------------

_CSRF_TOKEN_RE = re.compile(
    r"(csrf|xsrf|_token|authenticity_token|requestverificationtoken|"
    r"anti.?forgery|nonce)", re.IGNORECASE)
_STATE_CHANGING_RE = re.compile(
    r"(delete|remove|update|edit|change|transfer|approve|reject|"
    r"password|email|settings|profile|admin|create|add|save|submit|"
    r"checkout|payment|order)", re.IGNORECASE)
_AUTH_FORM_RE = re.compile(r"(login|signin|sign-in|search|register|signup)",
                           re.IGNORECASE)
_SESSION_COOKIE_RE = re.compile(r"(session|auth|token|sid|jwt|remember)",
                                re.IGNORECASE)


class _CsrfFormParser(HTMLParser):
    """Collect forms with field names/types (values are not kept)."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.forms: list[dict[str, Any]] = []
        self._current: Optional[dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: list) -> None:
        data = {k.lower(): (v or "") for k, v in attrs}
        if tag == "form":
            self._current = {
                "action": data.get("action", ""),
                "method": (data.get("method") or "GET").upper(),
                "id": data.get("id", ""), "name": data.get("name", ""),
                "fields": [],
            }
            self.forms.append(self._current)
        elif self._current is not None and tag in ("input", "textarea",
                                                   "select", "button"):
            name = data.get("name", "").strip()
            if name:
                self._current["fields"].append({
                    "name": name,
                    "type": (data.get("type") or "text").lower(),
                })

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def parse_forms(html: str, base_url: str) -> list[dict[str, Any]]:
    """Parse forms from HTML (pure). Field values are never kept."""
    parser = _CsrfFormParser()
    try:
        parser.feed(html or "")
    except Exception:
        return []
    forms = []
    for form in parser.forms:
        action = urljoin(base_url, form["action"] or base_url)
        forms.append({
            "action": action,
            "method": form["method"] if form["method"] in ("GET", "POST")
                      else "GET",
            "id": form["id"], "name": form["name"],
            "fields": form["fields"],
            "has_token": any(_CSRF_TOKEN_RE.search(f["name"])
                             for f in form["fields"]),
            "same_host": _same_host(action, base_url),
        })
    return forms


def parse_cookie_attributes(set_cookie: str) -> dict[str, Any]:
    """Parse one Set-Cookie value into name + security attributes."""
    parts = [part.strip() for part in (set_cookie or "").split(";")]
    name = parts[0].split("=", 1)[0].strip() if parts else ""
    attributes: dict[str, Any] = {"name": name, "samesite": None,
                                  "secure": False, "httponly": False}
    for part in parts[1:]:
        lowered = part.lower()
        if lowered.startswith("samesite="):
            attributes["samesite"] = part.split("=", 1)[1].strip().capitalize()
        elif lowered == "secure":
            attributes["secure"] = True
        elif lowered == "httponly":
            attributes["httponly"] = True
    return attributes


def analyze_csrf(url: str, session=None, timeout: int = 10,
                 allow_private: bool = False, get_fn: Optional[Callable] = None,
                 min_delay: float = 0.0, max_requests: int = 5) -> dict[str, Any]:
    """Passive CSRF analysis of one fetched page (GET only).

    Inspects forms (token field presence, method, state-changing
    signals) and Set-Cookie attributes (SameSite / Secure /
    HttpOnly). No form is submitted and no state-changing request
    is sent; Origin/Referer enforcement therefore cannot be proven
    here and is reported as not actively tested.
    """
    try:
        target = validate_http_url(url)
    except ValueError as exc:
        result = _family_result("csrf", str(url or ""))
        result.update(status="error", error=str(exc))
        return result
    result = _family_result("csrf", target)
    fetcher = _Fetcher(session=session, timeout=timeout,
                       allow_private=allow_private, get_fn=get_fn,
                       max_requests=max_requests, min_delay=min_delay)
    try:
        page = fetcher.get(target)
        if page["blocked"]:
            result.update(status="blocked", error=page["error"])
            return result
        if page["status"] is None:
            result.update(status="error",
                          error=page["error"] or "Target unreachable.")
            return result
        forms = parse_forms(page["text"], page["final_url"] or target)
        cookies = [parse_cookie_attributes(value)
                   for value in page["set_cookies"]]
        form_summaries = []
        for index, form in enumerate(forms[:MAX_FORMS_REPORTED], start=1):
            action_path = urlparse(form["action"]).path or "/"
            field_names = [f["name"] for f in form["fields"]]
            haystack = " ".join([action_path, form["id"], form["name"]]
                                + field_names)
            state_changing = bool(_STATE_CHANGING_RE.search(haystack)) or \
                any(f["type"] == "password" for f in form["fields"])
            auth_or_search = bool(_AUTH_FORM_RE.search(haystack))
            form_summaries.append({
                "index": index, "method": form["method"],
                "action": form["action"], "has_token": form["has_token"],
                "fields": field_names, "same_host": form["same_host"],
            })
            if not form["same_host"]:
                continue
            if form["method"] == "POST" and not form["has_token"] \
                    and not auth_or_search:
                result["findings"].append(make_finding(
                    "POST form without a CSRF token field",
                    severity="medium" if state_changing else "low",
                    confidence=60 if state_changing else 45,
                    evidence="Form {} POSTs to {} with field(s) {} and "
                             "no token-like field (csrf/xsrf/_token/"
                             "nonce). Header-based tokens cannot be "
                             "seen passively, so verify manually.".format(
                                 index, action_path,
                                 ", ".join(field_names[:8]) or "none"),
                    remediation="Add a per-session anti-CSRF token to "
                                "state-changing forms and validate it "
                                "server-side; keep SameSite cookies as "
                                "defence in depth.",
                    cwe="CWE-352", status="potential_candidate",
                    family="csrf", endpoint=form["action"]))
            if form["method"] == "GET" and state_changing \
                    and not auth_or_search:
                result["findings"].append(make_finding(
                    "State-changing action exposed as a GET form",
                    severity="medium", confidence=55,
                    evidence="Form {} uses GET to {} with field(s) {}; "
                             "GET actions can be triggered cross-site "
                             "by a simple link or image.".format(
                                 index, action_path,
                                 ", ".join(field_names[:8]) or "none"),
                    remediation="Use POST (with a CSRF token) for "
                                "state-changing actions; GET must be "
                                "safe and idempotent.",
                    cwe="CWE-352", status="potential_candidate",
                    family="csrf", endpoint=form["action"]))
        for cookie in cookies:
            if not _SESSION_COOKIE_RE.search(cookie["name"] or ""):
                continue
            if cookie["samesite"] is None:
                result["findings"].append(make_finding(
                    "Session cookie without SameSite attribute",
                    severity="low", confidence=85,
                    evidence="Cookie '{}' was set without SameSite "
                             "(Secure={}, HttpOnly={}); browsers apply "
                             "their own default, which may not match "
                             "your policy.".format(
                                 cookie["name"], cookie["secure"],
                                 cookie["httponly"]),
                    remediation="Set SameSite=Lax or Strict on session "
                                "cookies (None only with Secure and a "
                                "cross-site need).",
                    cwe="CWE-1275", status="configuration", family="csrf"))
            elif cookie["samesite"] == "None" and not cookie["secure"]:
                result["findings"].append(make_finding(
                    "Session cookie SameSite=None without Secure",
                    severity="medium", confidence=90,
                    evidence="Cookie '{}' uses SameSite=None without "
                             "the Secure attribute.".format(cookie["name"]),
                    remediation="Pair SameSite=None with Secure, or use "
                                "SameSite=Lax/Strict.",
                    cwe="CWE-1275", status="configuration", family="csrf"))
        result["checks"] = {
            "page_status": page["status"], "forms": form_summaries,
            "cookies": cookies,
            "origin_referer_enforcement": "not_actively_tested",
        }
        _row(result, "CSRF forms inspected",
             "{} form(s); {} with a token field".format(
                 len(forms), sum(1 for f in forms if f["has_token"])))
        _row(result, "CSRF cookies",
             "; ".join("{} (SameSite={}, Secure={}, HttpOnly={})".format(
                 c["name"], c["samesite"] or "not set", c["secure"],
                 c["httponly"]) for c in cookies) or "No cookies set")
        _row(result, "CSRF Origin/Referer checks",
             "Not actively tested - no state-changing request was sent")
        return result
    finally:
        result["requests_made"] = fetcher.requests_made
        fetcher.close()


# ---------------------------------------------------------------------------
# 5. Advanced XSS analysis (marker reflection contexts + DOM signals)
# ---------------------------------------------------------------------------

_DOM_SOURCES = (
    "location.hash", "location.search", "location.href", "document.url",
    "document.documenturi", "document.referrer", "window.name",
    "postmessage", "document.cookie",
)
_DOM_SINKS = (
    "innerhtml", "outerhtml", "document.write", "insertadjacenthtml",
    "eval(", "dangerouslysetinnerhtml", "v-html", "[innerhtml]",
    "document.writeln",
)
_SCRIPT_BLOCK_RE = re.compile(r"<script\b[^>]*>(.*?)</script\s*>",
                              re.IGNORECASE | re.DOTALL)
_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*\bsrc\s*=\s*[\"']([^\"']+)[\"']", re.IGNORECASE)


def reflection_contexts(body: str, marker: str) -> list[dict[str, Any]]:
    """Classify every reflection of ``marker`` in ``body`` (pure).

    Contexts: ``script``, ``attribute_quoted``, ``attribute_unquoted``,
    ``url_attribute``, ``html_text``, ``comment``. ``unencoded_specials``
    records whether the probe's quote/angle characters survived
    unencoded next to the marker.
    """
    text = body or ""
    contexts: list[dict[str, Any]] = []
    script_spans = [(m.start(1), m.end(1))
                    for m in _SCRIPT_BLOCK_RE.finditer(text)]
    comment_spans = [(m.start(), m.end())
                     for m in re.finditer(r"<!--.*?-->", text, re.DOTALL)]
    for match in re.finditer(re.escape(marker), text):
        start, end = match.start(), match.end()
        tail = text[end:end + 8]
        unencoded = any(ch in tail for ch in "\"'<>")
        encoded = bool(re.match(r"(&quot;|&#0*34;|&apos;|&#0*39;|&lt;|"
                                r"&#0*60;|&gt;|&#0*62;)", tail))
        if any(s <= start < e for s, e in script_spans):
            context = "script"
        elif any(s <= start < e for s, e in comment_spans):
            context = "comment"
        else:
            prefix = text[:start]
            last_lt, last_gt = prefix.rfind("<"), prefix.rfind(">")
            if last_lt > last_gt:
                tag_text = prefix[last_lt:]
                attr = re.search(
                    r"([a-zA-Z-]+)\s*=\s*([\"']?)[^\"'>]*$", tag_text)
                if attr and attr.group(1).lower() in (
                        "href", "src", "action", "formaction", "xlink:href"):
                    context = "url_attribute"
                elif attr and attr.group(2):
                    context = "attribute_quoted"
                else:
                    context = "attribute_unquoted"
            else:
                context = "html_text"
        contexts.append({
            "context": context, "unencoded_specials": unencoded,
            "encoded_specials": encoded and not unencoded,
        })
    return contexts


def dom_signals(html: str) -> dict[str, Any]:
    """Static DOM source/sink signals in inline scripts (pure)."""
    sources: set[str] = set()
    sinks: set[str] = set()
    cooccurring = False
    for block in _SCRIPT_BLOCK_RE.findall(html or ""):
        lowered = block.lower()
        block_sources = {s for s in _DOM_SOURCES if s in lowered}
        block_sinks = {s for s in _DOM_SINKS if s in lowered}
        sources |= block_sources
        sinks |= block_sinks
        if block_sources and block_sinks:
            cooccurring = True
    return {"sources": sorted(sources), "sinks": sorted(sinks),
            "source_and_sink_same_script": cooccurring}


_CONTEXT_RISK = {
    "script": ("high", 70),
    "html_text": ("medium", 65),
    "attribute_unquoted": ("medium", 65),
    "attribute_quoted": ("medium", 60),
    "url_attribute": ("medium", 55),
    "comment": ("low", 35),
}


def analyze_xss_advanced(url: str, session=None, timeout: int = 10,
                         allow_private: bool = False,
                         get_fn: Optional[Callable] = None,
                         min_delay: float = 0.0, max_requests: int = 30,
                         max_params: int = MAX_ADVANCED_PARAMS
                         ) -> dict[str, Any]:
    """Advanced XSS analysis: reflection contexts + DOM signals.

    Sends one harmless unique marker with context characters
    (``\"'<>``) per parameter — no script tag and nothing that reads
    cookies or session data. Stored XSS is reported as not tested:
    this check never submits content for storage.
    """
    try:
        target = validate_http_url(url)
    except ValueError as exc:
        result = _family_result("xss-advanced", str(url or ""))
        result.update(status="error", error=str(exc))
        return result
    result = _family_result("xss-advanced", target)
    params, param_source = _probe_params(
        target, max(1, min(MAX_ADVANCED_PARAMS, int(max_params or 4))))
    marker = "isfx{}marker".format(secrets.token_hex(4))
    probe_value = marker + "\"'<>"
    fetcher = _Fetcher(session=session, timeout=timeout,
                       allow_private=allow_private, get_fn=get_fn,
                       max_requests=max_requests, min_delay=min_delay)
    tested: list[dict[str, Any]] = []
    try:
        baseline = fetcher.get(target)
        if baseline["blocked"]:
            result.update(status="blocked", error=baseline["error"])
            return result
        if baseline["status"] is None:
            result.update(status="error",
                          error=baseline["error"] or "Target unreachable.")
            return result
        for param in params:
            response = fetcher.get(_set_param(target, param, probe_value))
            contexts = reflection_contexts(response["text"], marker) \
                if response["status"] is not None else []
            risky = [c for c in contexts if c["unencoded_specials"]
                     and c["context"] != "comment"]
            entry = {"parameter": param, "reflections": contexts,
                     "candidate": bool(risky)}
            if risky:
                worst = max(risky, key=lambda c: _CONTEXT_RISK[c["context"]][1])
                severity, confidence = _CONTEXT_RISK[worst["context"]]
                result["findings"].append(make_finding(
                    "Reflected XSS candidate ({} context)".format(
                        worst["context"].replace("_", " ")),
                    severity=severity, confidence=confidence,
                    evidence="Parameter '{}' reflected the harmless "
                             "marker with unencoded context characters "
                             "in {} context ({} reflection(s) total). "
                             "No script payload was sent.".format(
                                 param, worst["context"].replace("_", " "),
                                 len(contexts)),
                    remediation="Encode user input for the exact output "
                                "context (HTML, attribute, JavaScript "
                                "or URL) and deploy a Content-Security-"
                                "Policy as defence in depth.",
                    cwe="CWE-79", status="potential_candidate",
                    family="xss-advanced", parameter=param))
            tested.append(entry)
            if contexts and not risky:
                note = "marker reflected with encoding ({} context)".format(
                    contexts[0]["context"].replace("_", " "))
            elif risky:
                note = "POTENTIAL CANDIDATE ({} context)".format(
                    risky[0]["context"].replace("_", " "))
            else:
                note = "marker not reflected"
            _row(result, "XSS parameter '{}'".format(param), note)

        signals = dom_signals(baseline["text"])
        external_checked = []
        for src in _SCRIPT_SRC_RE.findall(baseline["text"]):
            if len(external_checked) >= MAX_EXTERNAL_SCRIPTS:
                break
            script_url = urljoin(target, src)
            if not _same_host(script_url, target):
                continue
            script = fetcher.get(script_url)
            if script["status"] is None:
                continue
            external_checked.append(script_url)
            ext = dom_signals("<script>{}</script>".format(script["text"]))
            signals["sources"] = sorted(set(signals["sources"])
                                         | set(ext["sources"]))
            signals["sinks"] = sorted(set(signals["sinks"])
                                       | set(ext["sinks"]))
            signals["source_and_sink_same_script"] = \
                signals["source_and_sink_same_script"] \
                or ext["source_and_sink_same_script"]
        if signals["source_and_sink_same_script"]:
            result["findings"].append(make_finding(
                "DOM XSS signal: source and sink in the same script",
                severity="medium", confidence=45,
                evidence="Static analysis found DOM source(s) {} and "
                         "sink(s) {} in the same script. Data flow "
                         "between them was not proven.".format(
                             ", ".join(signals["sources"]),
                             ", ".join(signals["sinks"])),
                remediation="Avoid passing URL/document data into HTML "
                            "sinks; use textContent or a sanitizer "
                            "such as DOMPurify.",
                cwe="CWE-79", status="potential_candidate",
                family="xss-advanced"))
        _row(result, "DOM sources / sinks",
             "sources: {}; sinks: {}{}".format(
                 ", ".join(signals["sources"]) or "none",
                 ", ".join(signals["sinks"]) or "none",
                 " (same script)" if signals["source_and_sink_same_script"]
                 else ""))
        _row(result, "Stored XSS",
             "Not tested in this run - no content was submitted for "
             "storage")
        result["checks"] = {
            "parameters": tested, "parameter_source": param_source,
            "dom": signals, "external_scripts_checked": external_checked,
            "stored_xss": "not_tested",
            "baseline_status": baseline["status"],
        }
        if param_source == "default":
            result["notes"].append(
                "URL had no query parameters, so the default parameter "
                "'q' was tested.")
        return result
    finally:
        result["requests_made"] = fetcher.requests_made
        fetcher.close()


def merge_advanced_results(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Merge family results into rows/findings/extra for a ToolResult."""
    rows: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    extra: dict[str, Any] = {}
    total_requests = 0
    for result in results:
        family = result.get("family", "advanced")
        extra[family] = {
            "status": result.get("status"), "error": result.get("error"),
            "checks": result.get("checks", {}),
            "notes": result.get("notes", []),
            "requests_made": result.get("requests_made", 0),
            "candidates": len(result.get("findings", [])),
        }
        total_requests += int(result.get("requests_made", 0) or 0)
        if result.get("status") != "ok":
            rows.append({
                "label": "Advanced {} check".format(family),
                "value": "{}: {}".format(result.get("status"),
                                         redact_text(result.get("error"))),
            })
        rows.extend(result.get("rows", []))
        for finding in result.get("findings", []):
            findings.append(finding)
            rows.append({
                "label": "Finding: {}".format(finding.get("family", family)),
                "value": "POTENTIAL CANDIDATE - {} (severity {}, "
                         "confidence {}). Evidence: {}".format(
                             finding.get("title", ""),
                             finding.get("severity", ""),
                             finding.get("confidence", ""),
                             redact_text(finding.get("evidence", ""),
                                         limit=300))
                if finding.get("status") == "potential_candidate" else
                "{} - {} (severity {}, confidence {}). Evidence: {}".format(
                    str(finding.get("status", "")).replace("_", " ").upper(),
                    finding.get("title", ""), finding.get("severity", ""),
                    finding.get("confidence", ""),
                    redact_text(finding.get("evidence", ""), limit=300)),
            })
        for note in result.get("notes", []):
            rows.append({"label": "Advanced note", "value": note})
    return {"rows": rows, "findings": findings, "extra": extra,
            "requests_made": total_requests}
