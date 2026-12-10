"""Security misconfiguration checks.

Missing security headers, cookie flags, CORS policy, risky HTTP
methods (OPTIONS only), server banner disclosure, exposed sensitive
files and debug pages. Exposed-file/debug checks are soft-404 aware
and evidence never stores secret values.
"""

import re
from urllib.parse import urljoin, urlsplit

from ..core.finding import Finding
from ..core.utils import same_host, similarity

NAME = "misconfig"
TITLE = "Security Misconfiguration"

SECURITY_HEADERS = [
    ("strict-transport-security", "Strict-Transport-Security", "medium",
     "Add Strict-Transport-Security (for example max-age=31536000; "
     "includeSubDomains) on HTTPS responses."),
    ("content-security-policy", "Content-Security-Policy", "medium",
     "Add a Content-Security-Policy that restricts script and resource "
     "sources to trusted origins."),
    ("x-content-type-options", "X-Content-Type-Options", "low",
     "Add X-Content-Type-Options: nosniff."),
    ("x-frame-options", "X-Frame-Options", "low",
     "Add X-Frame-Options: DENY or SAMEORIGIN (or CSP frame-ancestors) "
     "to prevent clickjacking."),
    ("referrer-policy", "Referrer-Policy", "low",
     "Add Referrer-Policy: strict-origin-when-cross-origin or stricter."),
]

# path -> (title, severity, content marker regex)
EXPOSED_FILES = [
    ("/.env", "Exposed .env File", "high",
     re.compile(r"(?m)^[A-Z][A-Z0-9_]*\s*=")),
    ("/.git/config", "Exposed Git Configuration", "high",
     re.compile(r"\[core\]|repositoryformatversion")),
    ("/.git/HEAD", "Exposed Git Repository", "high",
     re.compile(r"ref:\s*refs/")),
    ("/backup.zip", "Exposed Backup Archive", "medium",
     re.compile(r"^PK\x03\x04")),
    ("/backup.sql", "Exposed Database Backup", "high",
     re.compile(r"CREATE TABLE|INSERT INTO", re.I)),
    ("/database.sql", "Exposed Database Backup", "high",
     re.compile(r"CREATE TABLE|INSERT INTO", re.I)),
    ("/.svn/entries", "Exposed SVN Metadata", "medium",
     re.compile(r"svn|dir\s*$", re.I | re.M)),
    ("/wp-config.php.bak", "Exposed Configuration Backup", "high",
     re.compile(r"DB_PASSWORD|DB_NAME|<\?php")),
    ("/.DS_Store", "Exposed .DS_Store File", "low",
     re.compile(r"Bud1")),
]

DEBUG_PAGES = [
    ("/debug", re.compile(r"debug console|stack trace|traceback", re.I)),
    ("/actuator", re.compile(r"_links|actuator|health", re.I)),
    ("/actuator/env", re.compile(r"propertySources|systemEnvironment", re.I)),
    ("/phpinfo.php", re.compile(r"phpinfo\(\)|PHP Version", re.I)),
    ("/server-status", re.compile(r"Apache Server Status|Server uptime", re.I)),
]

RISKY_METHODS = {"TRACE": "medium", "PUT": "medium", "DELETE": "low"}
CORS_ORIGIN = "https://isf-cors-check.example"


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


def _is_soft_404(resp, baseline):
    if resp is None or baseline is None:
        return False
    if resp.status != 200:
        return True
    if baseline.status == 200 and similarity(resp.body or "", baseline.body or "") > 0.9:
        return True
    return False


def run(ctx):
    findings = []
    target = ctx.config.target
    origin = _origin(target)

    target_page = None
    try:
        target_page = ctx.target_page()
    except Exception:
        target_page = None
    if target_page is None:
        target_page = ctx.client.get(target)

    # --- Missing security headers on the target page ---
    if target_page is not None and getattr(target_page, "status", 0):
        headers = _headers_of(target_page)
        for lower, display, severity, remediation in SECURITY_HEADERS:
            if lower == "x-frame-options" and any(
                "frame-ancestors" in v.lower()
                for v in headers.get("content-security-policy", [])
            ):
                continue
            if lower not in headers:
                findings.append(Finding(
                    module=NAME,
                    title="Missing %s Header" % display,
                    severity=severity,
                    confidence="confirmed",
                    url=getattr(target_page, "url", target),
                    parameter="",
                    evidence="Response has no %s header" % display,
                    description=(
                        "The target page response does not set the %s "
                        "security header." % display
                    ),
                    remediation=remediation,
                ))
        # Server banner disclosure (version-bearing banner).
        for banner in headers.get("server", []):
            if re.search(r"/\d", banner):
                findings.append(Finding(
                    module=NAME,
                    title="Server Banner Disclosure",
                    severity="low",
                    confidence="confirmed",
                    url=getattr(target_page, "url", target),
                    parameter="",
                    evidence="Server: %s" % banner[:120],
                    description=(
                        "The Server header discloses server software and "
                        "version details."
                    ),
                    remediation=(
                        "Remove version details from the Server header "
                        "or suppress the header entirely."
                    ),
                ))
                break

    # --- Cookie flags (target page + crawled pages, one per cookie) ---
    pages = [p for p in (getattr(ctx, "pages", []) or [])
             if same_host(getattr(p, "url", ""), target)]
    if target_page is not None and target_page not in pages:
        pages.insert(0, target_page)
    cookies_seen = {}
    for page in pages:
        for raw in _headers_of(page).get("set-cookie", []):
            name = raw.split("=", 1)[0].strip()
            if name and name not in cookies_seen:
                cookies_seen[name] = (getattr(page, "url", target), raw)
    for name, (page_url, raw) in cookies_seen.items():
        lowered = raw.lower()
        missing = []
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "secure" not in lowered:
            missing.append("Secure")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            findings.append(Finding(
                module=NAME,
                title="Cookie Missing Security Flags",
                severity="medium" if "HttpOnly" in missing else "low",
                confidence="confirmed",
                url=page_url,
                parameter=name,
                evidence="Set-Cookie %s missing: %s" % (name, ", ".join(missing)),
                description=(
                    "Cookie '%s' is set without the %s flag(s)."
                    % (name, ", ".join(missing))
                ),
                remediation=(
                    "Set cookies with HttpOnly, Secure and "
                    "SameSite=Lax (or Strict) attributes."
                ),
            ))

    # --- CORS policy ---
    cors_candidates = [target]
    for page in pages:
        page_url = getattr(page, "url", "")
        if not same_host(page_url, target):
            continue
        if "/api/" in page_url and page_url not in cors_candidates:
            cors_candidates.append(page_url)
    for extra in (origin + "/api/data",):
        if extra not in cors_candidates:
            cors_candidates.append(extra)
    for url in cors_candidates[:6]:
        resp = ctx.client.get(url, headers={"Origin": CORS_ORIGIN})
        if not resp or not resp.status:
            continue
        headers = _headers_of(resp)
        acao = ", ".join(headers.get("access-control-allow-origin", [])).strip()
        acac = ", ".join(
            headers.get("access-control-allow-credentials", [])
        ).strip().lower()
        if not acao:
            continue
        if acac == "true" and acao in ("*", CORS_ORIGIN):
            findings.append(Finding(
                module=NAME,
                title="CORS Wildcard With Credentials",
                severity="high",
                confidence="confirmed",
                url=url,
                parameter="",
                evidence=(
                    "Origin %s -> Access-Control-Allow-Origin: %s, "
                    "Access-Control-Allow-Credentials: true"
                    % (CORS_ORIGIN, acao)
                ),
                description=(
                    "The endpoint allows credentialed cross-origin "
                    "reads from arbitrary origins, so any website can "
                    "read authenticated responses."
                ),
                remediation=(
                    "Reflect only explicitly trusted origins in "
                    "Access-Control-Allow-Origin when credentials are "
                    "allowed; never combine a wildcard with credentials."
                ),
            ))
        elif acao == "*":
            findings.append(Finding(
                module=NAME,
                title="CORS Wildcard Origin",
                severity="low",
                confidence="possible",
                url=url,
                parameter="",
                evidence="Access-Control-Allow-Origin: *",
                description=(
                    "The endpoint allows cross-origin reads from any "
                    "origin. Confirm the data is intended to be public."
                ),
                remediation=(
                    "Restrict Access-Control-Allow-Origin to trusted "
                    "origins unless the data is fully public."
                ),
            ))

    # --- Risky HTTP methods via OPTIONS only ---
    resp = ctx.client.request("OPTIONS", target)
    if resp is not None and getattr(resp, "status", 0):
        allow = ", ".join(_headers_of(resp).get("allow", [])).upper()
        methods = [m.strip() for m in allow.split(",") if m.strip()]
        risky = [m for m in methods if m in RISKY_METHODS]
        if risky:
            severity = "medium" if any(
                RISKY_METHODS[m] == "medium" for m in risky
            ) else "low"
            findings.append(Finding(
                module=NAME,
                title="Risky HTTP Methods Enabled",
                severity=severity,
                confidence="likely",
                url=target,
                parameter="",
                evidence="OPTIONS Allow: %s" % allow[:160],
                description=(
                    "The server advertises risky HTTP methods (%s) in "
                    "its OPTIONS Allow header." % ", ".join(risky)
                ),
                remediation=(
                    "Disable TRACE and restrict PUT/DELETE to "
                    "authenticated, authorized endpoints only."
                ),
            ))

    # --- Exposed files + debug pages (soft-404 aware) ---
    baseline = getattr(ctx, "baseline", None)
    if baseline is None:
        baseline = ctx.client.get(
            urljoin(origin + "/", "isf-nonexistent-%s" % "check-404")
        )
    for path, title, severity, marker in EXPOSED_FILES:
        url = origin + path
        resp = ctx.client.get(url)
        if not resp or resp.status != 200 or not resp.body:
            continue
        if _is_soft_404(resp, baseline):
            continue
        if not marker.search(resp.body):
            continue
        findings.append(Finding(
            module=NAME,
            title=title,
            severity=severity,
            confidence="confirmed",
            url=url,
            parameter="",
            evidence=(
                "GET %s returned 200 with matching file content "
                "(values redacted, not stored)" % path
            ),
            description=(
                "A sensitive file at %s is publicly accessible." % path
            ),
            remediation=(
                "Remove the file from the web root, block access to "
                "dotfiles/backups at the server level, and rotate any "
                "secrets it contained."
            ),
        ))
    for path, marker in DEBUG_PAGES:
        url = origin + path
        resp = ctx.client.get(url)
        if not resp or resp.status != 200 or not resp.body:
            continue
        if _is_soft_404(resp, baseline):
            continue
        if not marker.search(resp.body):
            continue
        findings.append(Finding(
            module=NAME,
            title="Exposed Debug Page",
            severity="medium",
            confidence="confirmed",
            url=url,
            parameter="",
            evidence="GET %s returned 200 with debug content markers" % path,
            description=(
                "A debug/diagnostic page at %s is publicly accessible "
                "and discloses internal details." % path
            ),
            remediation=(
                "Disable debug endpoints in production or restrict "
                "them to authenticated administrators on a private "
                "network."
            ),
        ))
    return findings
