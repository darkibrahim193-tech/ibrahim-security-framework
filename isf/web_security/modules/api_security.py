"""API security checks.

OpenAPI discovery, GraphQL introspection (one standard query),
unauthenticated API access, sensitive field exposure, rate-limit
signals and verbose API errors. Request count is capped; evidence
reports field names only, never secret values.
"""

import json
import re
from urllib.parse import urlsplit

from ..core.finding import Finding
from ..core.utils import same_host

NAME = "api"
TITLE = "API Security"

OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/api-docs", "/v3/api-docs"]
GRAPHQL_PATHS = ["/graphql"]
SENSITIVE_FIELDS = {
    "password", "password_hash", "passwd", "secret", "token",
    "access_token", "refresh_token", "api_key", "apikey",
    "private_key", "ssn", "credit_card",
}
PERSONAL_FIELDS = {"email", "phone", "address", "date_of_birth"}
ERROR_PATTERNS = re.compile(
    r"traceback|stack trace|SQL syntax|SQLException|ORA-\d+|"
    r"NullPointerException|at [\w.$]+\([\w.]+:\d+\)|"
    r"File \"[^\"]+\", line \d+",
    re.I,
)
INTROSPECTION_QUERY = "{__schema{queryType{name} types{name}}}"
MAX_ENDPOINTS = 10


def _headers_of(obj):
    result = {}
    headers = getattr(obj, "headers", None) or []
    items = list(headers.items()) if isinstance(headers, dict) else list(headers)
    for item in items:
        try:
            key, value = item[0], item[1]
        except (TypeError, IndexError):
            continue
        result.setdefault(str(key).lower(), []).append(str(value))
    return result


def _origin(url):
    parts = urlsplit(url)
    return "%s://%s" % (parts.scheme, parts.netloc)


def _parse_json(body):
    try:
        return json.loads(body or "")
    except (ValueError, TypeError):
        return None


def _collect_fields(data, found, depth=0):
    if depth > 6:
        return
    if isinstance(data, dict):
        for key, value in data.items():
            lowered = str(key).lower()
            if lowered in SENSITIVE_FIELDS or lowered in PERSONAL_FIELDS:
                found.add(lowered)
            _collect_fields(value, found, depth + 1)
    elif isinstance(data, list):
        for item in data[:20]:
            _collect_fields(item, found, depth + 1)


def run(ctx):
    findings = []
    target = ctx.config.target
    origin = _origin(target)
    api_responses = []  # (url, resp, parsed_json)

    # --- OpenAPI discovery ---
    discovered_paths = []
    for path in OPENAPI_PATHS:
        url = origin + path
        resp = ctx.client.get(url, cookie="", unauthenticated=True)
        if not resp or resp.status != 200 or not resp.body:
            continue
        data = _parse_json(resp.body)
        if not isinstance(data, dict):
            continue
        if not ("openapi" in data or "swagger" in data or "paths" in data):
            continue
        paths = data.get("paths") or {}
        if isinstance(paths, dict):
            discovered_paths.extend(sorted(paths.keys()))
        findings.append(Finding(
            module=NAME,
            title="Exposed OpenAPI Documentation",
            severity="medium",
            confidence="confirmed",
            url=url,
            parameter="",
            evidence=(
                "GET %s returned an OpenAPI document with %d path(s)"
                % (path, len(paths) if isinstance(paths, dict) else 0)
            ),
            description=(
                "API documentation is publicly accessible and maps the "
                "full API surface for attackers."
            ),
            remediation=(
                "Require authentication for API documentation or "
                "disable it in production."
            ),
        ))
        break  # one document is enough

    # --- GraphQL introspection (single standard query) ---
    for path in GRAPHQL_PATHS:
        url = origin + path
        resp = ctx.client.post(
            url, json_body={"query": INTROSPECTION_QUERY}, cookie="", unauthenticated=True
        )
        if resp and resp.status == 200 and resp.body and "__schema" in resp.body:
            findings.append(Finding(
                module=NAME,
                title="GraphQL Introspection Enabled",
                severity="medium",
                confidence="confirmed",
                url=url,
                parameter="",
                evidence="Introspection query returned __schema data",
                description=(
                    "GraphQL introspection is enabled, exposing the "
                    "full schema (types, fields and mutations)."
                ),
                remediation=(
                    "Disable introspection in production and require "
                    "authentication for the GraphQL endpoint."
                ),
            ))
        get_resp = ctx.client.get(url, cookie="", unauthenticated=True)
        if (
            get_resp and get_resp.status == 200 and get_resp.body
            and re.search(r"graphiql|graphql playground", get_resp.body, re.I)
        ):
            findings.append(Finding(
                module=NAME,
                title="GraphQL IDE Exposed",
                severity="low",
                confidence="confirmed",
                url=url,
                parameter="",
                evidence="GET %s returned a GraphQL IDE page" % path,
                description=(
                    "A GraphQL IDE (GraphiQL/Playground) is publicly "
                    "accessible."
                ),
                remediation=(
                    "Disable the GraphQL IDE in production or protect "
                    "it with authentication."
                ),
            ))

    # --- Candidate API endpoints: crawled pages + OpenAPI paths ---
    candidates = []
    for page in list(getattr(ctx, "pages", []) or []):
        page_url = getattr(page, "url", "")
        if not same_host(page_url, target):
            continue
        if "/api/" in page_url and page_url not in candidates:
            # Strip query for a stable endpoint check.
            clean = page_url.split("?", 1)[0]
            if clean not in candidates:
                candidates.append(clean)
    for path in discovered_paths:
        concrete = re.sub(r"\{[^}]+\}", "1", str(path))
        if "://" in concrete or concrete.startswith("//"):
            url = concrete if not concrete.startswith("//") else \
                urlsplit(target).scheme + ":" + concrete
            if not same_host(url, target):
                continue
        else:
            if not concrete.startswith("/"):
                concrete = "/" + concrete
            url = origin + concrete
        if url not in candidates:
            candidates.append(url)
    candidates = candidates[:MAX_ENDPOINTS]

    for url in candidates:
        resp = ctx.client.get(url, cookie="", unauthenticated=True)
        if not resp or not resp.status:
            continue
        data = _parse_json(resp.body)
        api_responses.append((url, resp, data))

        # Verbose errors.
        if resp.status >= 500 and resp.body and ERROR_PATTERNS.search(resp.body):
            findings.append(Finding(
                module=NAME,
                title="Verbose API Error Disclosure",
                severity="medium",
                confidence="confirmed",
                url=url,
                parameter="",
                evidence=(
                    "HTTP %d with stack/SQL error details: %s"
                    % (resp.status, resp.body.replace("\n", " ").strip()[:160])
                ),
                description=(
                    "The API returns verbose internal errors (stack "
                    "trace / SQL details) to unauthenticated clients."
                ),
                remediation=(
                    "Return generic error messages to clients and log "
                    "detailed errors server-side only."
                ),
            ))
            continue

        if resp.status != 200 or data is None:
            continue
        if isinstance(data, (dict, list)) and len(data) == 0:
            continue

        fields = set()
        _collect_fields(data, fields)
        sensitive = sorted(fields & SENSITIVE_FIELDS)
        personal = sorted(fields & PERSONAL_FIELDS)

        findings.append(Finding(
            module=NAME,
            title="Unauthenticated API Access",
            severity="high" if sensitive else "medium",
            confidence="likely",
            url=url,
            parameter="",
            evidence=(
                "GET without credentials returned 200 with JSON data"
                + ("; fields include: %s" % ", ".join(sorted(fields))
                   if fields else "")
            ),
            description=(
                "The API endpoint returns data without authentication. "
                "Confirm this data is intended to be public."
            ),
            remediation=(
                "Require authentication and per-object authorization "
                "on API endpoints that return non-public data."
            ),
        ))
        if sensitive or personal:
            findings.append(Finding(
                module=NAME,
                title="Sensitive Data Exposure in API Response",
                severity="high" if sensitive else "medium",
                confidence="confirmed",
                url=url,
                parameter="",
                evidence=(
                    "JSON response contains field(s): %s (values not stored)"
                    % ", ".join(sensitive + personal)
                ),
                description=(
                    "The API response exposes sensitive fields (%s) "
                    "that should never leave the server."
                    % ", ".join(sensitive + personal)
                ),
                remediation=(
                    "Remove password hashes, tokens and other secrets "
                    "from API responses; return only fields the client "
                    "needs."
                ),
            ))

    # --- Rate-limit signals (absence on API responses) ---
    ok_responses = [(u, r) for (u, r, _d) in api_responses if r.status == 200]
    if ok_responses:
        has_rate_headers = False
        for _url, resp in ok_responses:
            headers = _headers_of(resp)
            if any(
                name.startswith("x-ratelimit") or name == "retry-after"
                or name.startswith("ratelimit")
                for name in headers
            ):
                has_rate_headers = True
                break
        if not has_rate_headers:
            findings.append(Finding(
                module=NAME,
                title="No Rate-Limit Signals on API",
                severity="info",
                confidence="possible",
                url=ok_responses[0][0],
                parameter="",
                evidence=(
                    "%d API response(s) carried no X-RateLimit or "
                    "Retry-After headers" % len(ok_responses)
                ),
                description=(
                    "Configuration signal: API responses show no "
                    "rate-limit headers, which can indicate missing "
                    "throttling on the API."
                ),
                remediation=(
                    "Apply rate limiting to API endpoints and advertise "
                    "limits with X-RateLimit / Retry-After headers."
                ),
            ))
    return findings
