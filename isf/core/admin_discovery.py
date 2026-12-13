"""Passive-first admin panel discovery support for ISF Option 17.

This module only reads public pages and public metadata files with
low-impact HTTP GET requests.  It never submits a form, tries a
password, bypasses authentication, or stores cookies/tokens/private
page content.  Candidate paths found in public sources are merged with
a conservative common-path list and then classified by the existing
Option 17 evidence engine in ``isf.plugins.web``.
"""

from __future__ import annotations

import logging
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Iterable, Optional
from urllib.parse import unquote, urljoin, urlparse, urlunparse

from isf.core.website_availability import classify_network_error

logger = logging.getLogger("isf")

#: The original Option 17 path list, preserved exactly for the
#: standard profile and backward-compatible result counts.
STANDARD_ADMIN_PATHS = (
    "/admin", "/admin.php", "/admin/", "/administrator", "/administrator/",
    "/login", "/login.php", "/wp-admin", "/wp-admin/", "/wp-login.php",
    "/cpanel", "/dashboard", "/admin/login.php", "/manager", "/controlpanel",
    "/backend", "/user/login", "/signin", "/admin/index.php", "/panel",
)

#: Additional conservative paths used only by the explicit deep profile.
DEEP_ADMIN_PATHS = (
    "/admin/login", "/admin/dashboard", "/administrator/login",
    "/auth/login", "/account/login", "/panel/login", "/cpanel/login",
    "/phpmyadmin/", "/adminer.php", "/manage/", "/management",
    "/console", "/portal", "/backend/login", "/admin/index",
    "/admin/home", "/adminpanel", "/admin-panel", "/login/admin",
    "/secure/admin", "/control/", "/dashboard/", "/login/",
)

CMS_ADMIN_PATHS = {
    "WordPress": ("/wp-admin/", "/wp-login.php"),
    "Joomla": ("/administrator/", "/administrator/index.php"),
    "Drupal": ("/user/login", "/admin", "/admin/content"),
    "Magento": ("/admin", "/admin/dashboard", "/customer/account/login"),
    "Laravel": ("/admin", "/admin/login", "/login"),
    "Django": ("/admin/", "/admin/login/"),
    "cPanel": ("/cpanel", "/cpanel/login"),
    "Plesk": ("/login_up.php", "/admin"),
}

_CANDIDATE_MARKERS = (
    "admin", "administrator", "wp-admin", "wp-login", "login", "signin",
    "sign-in", "auth", "dashboard", "manage", "management", "control",
    "controlpanel", "panel", "backend", "console", "portal",
    "phpmyadmin", "adminer", "cpanel", "plesk", "account",
)
_EXCLUDED_SEGMENTS = {
    "logout", "log-out", "register", "signup", "sign-up", "forgot-password",
    "password-reset", "reset-password",
}
_ASSET_EXTENSIONS = (
    ".css", ".js", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp",
    ".ico", ".woff", ".woff2", ".ttf", ".map", ".json", ".xml", ".txt",
    ".pdf", ".zip",
)
_JS_PATH_RE = re.compile(
    r"""["'`](/(?:[A-Za-z0-9._~!$&()*+,;=:@%/-]{1,200}))["'`]"""
)
_SITEMAP_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


@dataclass
class AdminDiscoveryOptions:
    """Safety limits for passive discovery and active path checks."""

    profile: str = "standard"
    max_passive_requests: int = 12
    max_active_paths: int = 40
    max_total_requests: int = 60
    max_js_files: int = 5
    max_sitemaps: int = 3
    concurrency: int = 2
    delay_seconds: float = 0.05
    base_path: str = ""
    custom_paths: tuple[str, ...] = ()

    def normalized(self) -> "AdminDiscoveryOptions":
        profile = str(self.profile or "standard").strip().lower()
        if profile not in ("standard", "deep"):
            profile = "standard"
        return AdminDiscoveryOptions(
            profile=profile,
            max_passive_requests=max(1, min(30, int(self.max_passive_requests))),
            max_active_paths=max(1, min(100, int(self.max_active_paths))),
            max_total_requests=max(1, min(150, int(self.max_total_requests))),
            max_js_files=max(0, min(10, int(self.max_js_files))),
            max_sitemaps=max(0, min(5, int(self.max_sitemaps))),
            concurrency=max(1, min(8, int(self.concurrency))),
            delay_seconds=max(0.0, min(5.0, float(self.delay_seconds))),
            base_path=normalize_base_path(self.base_path),
            custom_paths=tuple(validate_custom_admin_paths(self.custom_paths)),
        )


def normalize_base_path(value: Any) -> str:
    """Return a safe optional application base path such as ``/app``."""
    text = str(value or "").strip()
    if not text or text == "/":
        return ""
    if "\\" in text or "?" in text or "#" in text or "@" in text:
        return ""
    if not text.startswith("/"):
        text = "/" + text
    text = re.sub(r"/+", "/", text).rstrip("/")
    if len(text) > 200 or any(ord(ch) <= 0x20 for ch in text):
        return ""
    return text


def validate_custom_admin_paths(values: Optional[Iterable[Any]]) -> list[str]:
    """Validate user-supplied relative admin paths; cap the list at 100."""
    result: list[str] = []
    for value in values or ():
        text = str(value or "").strip()
        if not text:
            continue
        if "://" in text or text.startswith("//"):
            continue
        if not text.startswith("/"):
            text = "/" + text
        parsed = urlparse(text)
        path = re.sub(r"/+", "/", parsed.path or "/")
        if (
            "\\" in path
            or "@" in path
            or len(path) > 200
            or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in path)
            or path.lower().endswith(_ASSET_EXTENSIONS)
        ):
            continue
        if path not in result:
            result.append(path)
        if len(result) >= 100:
            break
    return result


def normalize_hostname(host: Any) -> str:
    """Normalize a hostname for same-site comparison.

    Lowercases, drops a trailing root dot and strips exactly one
    leading ``www.`` label, so the canonical pair
    ``example.com`` / ``www.example.com`` compares as one site while
    ``www.www.example.com`` or ``api.example.com`` stay distinct.
    """
    text = str(host or "").strip().lower().rstrip(".")
    if text.startswith("www.") and len(text) > 4:
        text = text[4:].rstrip(".")
    return text


def _safe_port(parsed: Any) -> Optional[int]:
    """Return the explicit port, or None when absent/invalid."""
    try:
        return parsed.port
    except ValueError:
        return None


def _effective_port(scheme: str, port: Optional[int]) -> Optional[int]:
    """Drop a scheme-default port; keep non-default ports distinct."""
    if port is None:
        return None
    if (scheme == "http" and port == 80) or (
        scheme == "https" and port == 443
    ):
        return None
    return port


def _site_key(url: str) -> tuple[str, Optional[int]]:
    """Same-site identity of a URL: normalized host + effective port.

    Scheme is deliberately excluded so an http -> https upgrade (or
    the reverse) on the same host counts as same-site, while a
    non-default port (``example.com:8443``) stays a different site.
    """
    try:
        parsed = urlparse(str(url or ""))
    except ValueError:
        return "", None
    return (
        normalize_hostname(parsed.hostname),
        _effective_port(parsed.scheme.lower(), _safe_port(parsed)),
    )


def is_same_site_url(url: str, base_url: str) -> bool:
    """True when ``url`` is on the same site as ``base_url``.

    A ``www.``/apex canonical pair and an http/https scheme change
    are same-site; any other host or a non-default port is not.
    """
    key = _site_key(url)
    return bool(key[0]) and key == _site_key(base_url)


def is_canonical_host_variant(url: str, base_url: str) -> bool:
    """True when hosts differ only by the leading ``www.`` label."""
    try:
        host_a = (urlparse(str(url or "")).hostname or "").lower().rstrip(".")
        host_b = (
            urlparse(str(base_url or "")).hostname or ""
        ).lower().rstrip(".")
    except ValueError:
        return False
    return bool(host_a) and host_a != host_b and (
        normalize_hostname(host_a) == normalize_hostname(host_b)
    )


def _origin(url: str) -> tuple[str, str, Optional[int]]:
    try:
        parsed = urlparse(str(url or ""))
    except ValueError:
        return "", "", None
    scheme = parsed.scheme.lower()
    return (
        scheme,
        normalize_hostname(parsed.hostname),
        _effective_port(scheme, _safe_port(parsed)),
    )


def normalize_candidate_url(value: Any, base_url: str) -> Optional[dict]:
    """Normalize a same-origin candidate URL, dropping query/fragment."""
    if not value:
        return None
    text = str(value).strip()
    if not text or text.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    try:
        resolved = urljoin(base_url.rstrip("/") + "/", text)
        parsed = urlparse(resolved)
        # Accessing .port validates it; a malformed candidate from a
        # public page must be skipped, never crash discovery.
        _safe_port(parsed)
        if parsed.port is not None and not (0 < parsed.port <= 65535):
            return None
    except ValueError:
        return None
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if not is_same_site_url(resolved, base_url):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    path = re.sub(r"/+", "/", parsed.path or "/")
    if (
        path == "/"
        or "\\" in path
        or "@" in path
        or len(path) > 200
        or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in path)
        or path.lower().endswith(_ASSET_EXTENSIONS)
    ):
        return None
    decoded = unquote(path).lower()
    segments = [segment for segment in decoded.split("/") if segment]
    if any(segment in _EXCLUDED_SEGMENTS for segment in segments):
        return None
    if not any(marker in decoded for marker in _CANDIDATE_MARKERS):
        return None
    clean_url = urlunparse(
        (parsed.scheme.lower(), parsed.netloc.lower(), path, "", "", "")
    )
    return {"path": path, "url": clean_url}


def _candidate_record(
    value: Any, base_url: str, method: str, evidence: str
) -> Optional[dict]:
    normalized = normalize_candidate_url(value, base_url)
    if not normalized:
        return None
    return {
        "path": normalized["path"],
        "url": normalized["url"],
        "methods": [method],
        "evidence": [evidence],
    }


def merge_candidates(candidates: Iterable[dict]) -> list[dict]:
    """Merge duplicate candidate paths while preserving method evidence."""
    merged: dict[str, dict] = {}
    for candidate in candidates:
        path = str(candidate.get("path") or "")
        if not path:
            continue
        if path not in merged:
            merged[path] = {
                "path": path,
                "url": str(candidate.get("url") or ""),
                "methods": [],
                "evidence": [],
            }
        for method in candidate.get("methods") or []:
            if method not in merged[path]["methods"]:
                merged[path]["methods"].append(method)
        for evidence in candidate.get("evidence") or []:
            if evidence not in merged[path]["evidence"]:
                merged[path]["evidence"].append(evidence)
    return list(merged.values())


class _HomepageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[str] = []
        self.scripts: list[str] = []
        self.meta: list[dict[str, str]] = []
        self.title_parts: list[str] = []
        self._in_title = False

    def handle_starttag(self, tag: str, attrs: list) -> None:
        values = {
            str(key).lower(): str(value or "")
            for key, value in attrs
            if key
        }
        tag = tag.lower()
        if tag == "title":
            self._in_title = True
        elif tag == "a" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "form" and values.get("action"):
            self.forms.append(values["action"])
        elif tag == "script" and values.get("src"):
            self.scripts.append(values["src"])
        elif tag == "link" and values.get("href"):
            self.links.append(values["href"])
        elif tag == "meta":
            self.meta.append(values)
            if values.get("http-equiv", "").lower() == "refresh":
                match = re.search(r"url\s*=\s*([^;]+)", values.get("content", ""), re.I)
                if match:
                    self.links.append(match.group(1).strip(" '\""))

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)


def detect_cms(
    body: bytes,
    headers: Optional[dict] = None,
    url: str = "",
) -> list[dict[str, Any]]:
    """Detect common platforms from public HTML/header indicators."""
    text = (body or b"")[:1048576].decode("utf-8", errors="ignore")
    lowered = text.lower()
    headers = headers or {}
    header_text = " ".join(
        "{}: {}".format(key, value)
        for key, value in headers.items()
        if str(key).lower() not in ("set-cookie", "authorization", "cookie")
    ).lower()
    cookie_names = " ".join(
        part.split("=", 1)[0].strip().lower()
        for part in str(headers.get("Set-Cookie") or headers.get("set-cookie") or "").split(";")
    )
    # The probed URL/path alone is never CMS evidence: a 404 response
    # for /cpanel must not identify the site as cPanel.
    haystack = "{}\n{}".format(lowered, header_text)
    signatures = {
        "WordPress": (
            ("wp-content/", 35), ("wp-includes/", 35), ("wp-json", 25),
            ("generator\" content=\"wordpress", 45), ("id=\"loginform\"", 30),
            ("wordpress", 15),
        ),
        "Joomla": (
            ("joomla", 30), ("com_users", 35), ("/media/jui/", 30),
            ("form-login", 25), ("generator\" content=\"joomla", 45),
        ),
        "Drupal": (
            ("drupal.settings", 40), ("/sites/default/", 30),
            ("user-login-form", 35), ("generator\" content=\"drupal", 45),
            ("drupal", 15),
        ),
        "Magento": (
            ("magento", 30), ("/static/version", 25), ("mage/", 25),
            ("form_key", 20), ("customer/account/login", 30),
        ),
        "Laravel": (
            ("laravel", 25), ("livewire", 25), ("filament", 30),
            ("csrf-token", 10),
        ),
        "Django": (
            ("csrfmiddlewaretoken", 30), ("/static/admin/", 40),
            ("django administration", 45), ("django", 20),
        ),
        "cPanel": (
            ("cpanel", 35), ("/cpsess", 40), ("login_form", 15),
        ),
        "Plesk": (
            ("plesk", 35), ("login_up.php", 40), ("psa", 10),
        ),
    }
    if "laravel_session" in cookie_names or "xsrf-token" in cookie_names:
        haystack += "\nlaravel"
    if "csrftoken" in cookie_names:
        haystack += "\ndjango"
    results: list[dict[str, Any]] = []
    for platform, markers in signatures.items():
        score = 0
        evidence: list[str] = []
        for marker, weight in markers:
            if marker in haystack:
                score += weight
                evidence.append(marker)
        if score >= 25:
            results.append(
                {
                    "platform": platform,
                    "confidence": min(95, score),
                    "evidence": evidence[:6],
                }
            )
    return sorted(results, key=lambda item: item["confidence"], reverse=True)


def merge_cms(items: Iterable[dict]) -> list[dict]:
    merged: dict[str, dict] = {}
    for item in items:
        platform = str(item.get("platform") or "")
        if not platform:
            continue
        if platform not in merged:
            merged[platform] = {
                "platform": platform,
                "confidence": 0,
                "evidence": [],
            }
        merged[platform]["confidence"] = max(
            int(merged[platform]["confidence"]),
            int(item.get("confidence") or 0),
        )
        for evidence in item.get("evidence") or []:
            if evidence not in merged[platform]["evidence"]:
                merged[platform]["evidence"].append(evidence)
    return sorted(
        merged.values(), key=lambda item: item["confidence"], reverse=True
    )


def extract_html_candidates(
    body: bytes, base_url: str
) -> dict[str, Any]:
    """Extract public admin/login links, scripts, title and CMS clues."""
    parser = _HomepageParser()
    try:
        parser.feed((body or b"")[:1048576].decode("utf-8", errors="ignore"))
    except Exception:
        pass
    candidates: list[dict] = []
    for href in parser.links:
        candidate = _candidate_record(
            href, base_url, "homepage_html", "Public homepage link"
        )
        if candidate:
            candidates.append(candidate)
    for action in parser.forms:
        candidate = _candidate_record(
            action, base_url, "homepage_form", "Public homepage form action"
        )
        if candidate:
            candidates.append(candidate)
    scripts: list[str] = []
    for src in parser.scripts:
        resolved = urljoin(base_url.rstrip("/") + "/", src)
        if not is_same_site_url(resolved, base_url):
            continue
        parsed = urlparse(resolved)
        if parsed.username is not None or parsed.password is not None:
            continue
        clean = urlunparse(
            (parsed.scheme.lower(), parsed.netloc.lower(), parsed.path, "", "", "")
        )
        if clean not in scripts:
            scripts.append(clean)
    title = " ".join(" ".join(parser.title_parts).split())[:200]
    return {
        "candidates": merge_candidates(candidates),
        "scripts": scripts,
        "title": title,
    }


def extract_robots_candidates(
    body: bytes, base_url: str
) -> dict[str, Any]:
    """Extract candidate paths and sitemap URLs from public robots.txt."""
    text = (body or b"")[:524288].decode("utf-8", errors="ignore")
    candidates: list[dict] = []
    sitemaps: list[str] = []
    for line in text.splitlines():
        clean = line.split("#", 1)[0].strip()
        if ":" not in clean:
            continue
        key, value = clean.split(":", 1)
        key = key.strip().lower()
        value = value.strip()
        if key == "sitemap" and value:
            resolved = urljoin(base_url.rstrip("/") + "/", value)
            if is_same_site_url(resolved, base_url):
                parsed = urlparse(resolved)
                clean_url = urlunparse(
                    (
                        parsed.scheme.lower(),
                        parsed.netloc.lower(),
                        parsed.path,
                        "",
                        "",
                        "",
                    )
                )
                if clean_url not in sitemaps:
                    sitemaps.append(clean_url)
        elif key in ("disallow", "allow") and value and value != "/":
            candidate = _candidate_record(
                value,
                base_url,
                "robots_txt",
                "Public robots.txt {} rule".format(key),
            )
            if candidate:
                candidates.append(candidate)
    return {"candidates": merge_candidates(candidates), "sitemaps": sitemaps}


def extract_sitemap_candidates(
    body: bytes, base_url: str
) -> dict[str, Any]:
    """Extract candidate URLs and child sitemaps from sitemap XML."""
    text = (body or b"")[:1048576].decode("utf-8", errors="ignore")
    candidates: list[dict] = []
    child_sitemaps: list[str] = []
    is_index = "<sitemapindex" in text.lower()
    for raw_url in _SITEMAP_LOC_RE.findall(text)[:1000]:
        if is_index:
            resolved = urljoin(base_url.rstrip("/") + "/", raw_url)
            if is_same_site_url(resolved, base_url):
                parsed = urlparse(resolved)
                clean = urlunparse(
                    (
                        parsed.scheme.lower(),
                        parsed.netloc.lower(),
                        parsed.path,
                        "",
                        "",
                        "",
                    )
                )
                if clean not in child_sitemaps:
                    child_sitemaps.append(clean)
            continue
        candidate = _candidate_record(
            raw_url, base_url, "sitemap_xml", "Public sitemap URL"
        )
        if candidate:
            candidates.append(candidate)
    return {
        "candidates": merge_candidates(candidates),
        "child_sitemaps": child_sitemaps,
    }


def extract_js_candidates(body: bytes, base_url: str) -> list[dict]:
    """Extract quoted same-origin admin/login paths from a public JS file."""
    text = (body or b"")[:1048576].decode("utf-8", errors="ignore")
    candidates: list[dict] = []
    for path in _JS_PATH_RE.findall(text)[:1000]:
        candidate = _candidate_record(
            path,
            base_url,
            "public_javascript",
            "Path referenced by a public JavaScript file",
        )
        if candidate:
            candidates.append(candidate)
    return merge_candidates(candidates)


def build_candidate_paths(
    passive_candidates: Iterable[dict],
    cms: Iterable[dict],
    options: AdminDiscoveryOptions,
) -> list[dict]:
    """Prioritize passive, custom, CMS-specific and common paths."""
    opts = options.normalized()
    ordered: list[dict] = []
    ordered.extend(passive_candidates)
    for path in opts.custom_paths:
        ordered.append(
            {
                "path": path,
                "url": "",
                "methods": ["custom_path"],
                "evidence": ["User-supplied custom path"],
            }
        )
    for item in cms:
        platform = str(item.get("platform") or "")
        for path in CMS_ADMIN_PATHS.get(platform, ()):
            ordered.append(
                {
                    "path": path,
                    "url": "",
                    "methods": ["cms_profile"],
                    "evidence": ["Common {} admin path".format(platform)],
                }
            )
    common = list(STANDARD_ADMIN_PATHS)
    if opts.profile == "deep":
        common.extend(DEEP_ADMIN_PATHS)
    for path in common:
        full_path = "{}{}".format(opts.base_path, path) if opts.base_path else path
        ordered.append(
            {
                "path": full_path,
                "url": "",
                "methods": ["common_path"],
                "evidence": ["Conservative common admin path"],
            }
        )
    merged = merge_candidates(ordered)
    return merged[: opts.max_active_paths]


#: Legacy evidence classifications, preserved for backward
#: compatibility with existing reports and callers.
LEGACY_CLASSIFICATIONS = (
    "CONFIRMED CANDIDATE", "LOGIN PAGE", "ACCESS RESTRICTED",
    "UNVERIFIED", "REDIRECT", "CATCH-ALL", "SOFT-404", "NOT FOUND",
    "RATE LIMITED", "SERVER ERROR", "INCONCLUSIVE",
)

#: Primary classification of every probed path: exactly one per
#: result, and the only vocabulary summary counters aggregate.
#: ``UNVERIFIED`` is kept as a thirteenth category because a bare
#: HTTP 200 that merely differs from the baseline is truthfully
#: neither confirmed nor inconclusive.
PRIMARY_CLASSIFICATIONS = (
    "CONFIRMED_LOGIN", "ACCESS_RESTRICTED", "INCONCLUSIVE",
    "EXTERNAL_REDIRECT", "SAME_HOST_REDIRECT", "CATCH_ALL",
    "SOFT_404", "NOT_FOUND", "RATE_LIMITED", "SERVER_ERROR",
    "CONNECTION_ERROR", "TIMEOUT", "UNVERIFIED",
)

#: Legacy classifications that count as actionable findings.
ACTIONABLE_LEGACY_CLASSIFICATIONS = frozenset(
    {"CONFIRMED CANDIDATE", "LOGIN PAGE", "ACCESS RESTRICTED"}
)

_TIMEOUT_ERROR_MARKERS = ("TIMEOUT", "TIMED_OUT")
_INCONCLUSIVE_ERROR_CODES = frozenset(
    {
        "SSRF_POLICY_BLOCKED", "SCOPE_BLOCKED", "INVALID_URL",
        "REDIRECT_WITHOUT_LOCATION", "MALFORMED_REDIRECT_LOCATION",
        "REDIRECT_LOOP", "TOO_MANY_REDIRECTS", "REDIRECT_BLOCKED",
    }
)
_SAME_HOST_REDIRECT_KINDS = frozenset(
    {"homepage", "login", "internal", "same_host", "canonical"}
)

_REMEDIATION_BY_PRIMARY = {
    "CONFIRMED_LOGIN": (
        "Confirm the login interface is intended to be reachable "
        "and protected by strong authentication."
    ),
    "ACCESS_RESTRICTED": (
        "Confirm the restriction is intentional and that the "
        "protected interface requires strong authentication."
    ),
    "EXTERNAL_REDIRECT": (
        "Confirm the external redirect destination is intentional; "
        "the destination was not followed or verified."
    ),
    "SAME_HOST_REDIRECT": (
        "Confirm the same-host redirect destination is the "
        "intended canonical location."
    ),
    "RATE_LIMITED": (
        "Respect the rate limit and re-check later at a lower "
        "request rate."
    ),
    "SERVER_ERROR": (
        "Review the server error and re-check once the service "
        "responds normally."
    ),
    "CONNECTION_ERROR": (
        "Review DNS, TLS and connectivity, then re-check the path."
    ),
    "TIMEOUT": "Re-check the path when the service responds in time.",
}


def remediation_for_primary(primary: str) -> str:
    """Return the standard remediation text for a primary category."""
    return _REMEDIATION_BY_PRIMARY.get(
        str(primary or "").upper(),
        "Review the recorded evidence before drawing a conclusion "
        "about this path.",
    )


def primary_classification_for(
    legacy_classification: str,
    status_code: Optional[int] = None,
    error_code: str = "",
    redirect_kind: str = "",
    failed: bool = False,
) -> str:
    """Map one probe outcome to its single primary classification.

    Deterministic and total: every input, including an unknown
    legacy state, maps to exactly one known primary category.
    """
    legacy = str(legacy_classification or "").strip().upper()
    code = str(error_code or "").strip().upper()
    kind = str(redirect_kind or "").strip().lower()
    if code and any(marker in code for marker in _TIMEOUT_ERROR_MARKERS):
        return "TIMEOUT"
    if legacy == "REDIRECT":
        if kind == "external":
            return "EXTERNAL_REDIRECT"
        if kind in _SAME_HOST_REDIRECT_KINDS:
            return "SAME_HOST_REDIRECT"
        return "INCONCLUSIVE"
    if failed or (code and legacy in ("", "INCONCLUSIVE")):
        if code in _INCONCLUSIVE_ERROR_CODES:
            return "INCONCLUSIVE"
        return "CONNECTION_ERROR"
    mapping = {
        "CONFIRMED CANDIDATE": "CONFIRMED_LOGIN",
        "LOGIN PAGE": "CONFIRMED_LOGIN",
        "ACCESS RESTRICTED": "ACCESS_RESTRICTED",
        "UNVERIFIED": "UNVERIFIED",
        "CATCH-ALL": "CATCH_ALL",
        "SOFT-404": "SOFT_404",
        "NOT FOUND": "NOT_FOUND",
        "RATE LIMITED": "RATE_LIMITED",
        "SERVER ERROR": "SERVER_ERROR",
        "INCONCLUSIVE": "INCONCLUSIVE",
    }
    if legacy in mapping:
        return mapping[legacy]
    if status_code == 429:
        return "RATE_LIMITED"
    if status_code is not None and 500 <= int(status_code) <= 599:
        return "SERVER_ERROR"
    return "INCONCLUSIVE"


def professional_classification(
    legacy_classification: str,
    status_code: Optional[int],
    evidence: str = "",
    final_url: str = "",
    redirected: bool = False,
    redirect_kind: str = "",
    primary_classification: str = "",
    error_code: str = "",
    failed: bool = False,
) -> tuple[str, int]:
    """Map a probe outcome to its display label and confidence.

    The label always agrees with the primary classification:
    rate-limited, server-error, catch-all and redirect outcomes
    are labelled as themselves, never folded into "Inconclusive"
    while the counters report them separately.
    """
    legacy = str(legacy_classification or "INCONCLUSIVE").upper()
    primary = str(primary_classification or "").upper()
    if primary not in PRIMARY_CLASSIFICATIONS:
        primary = primary_classification_for(
            legacy, status_code, error_code, redirect_kind, failed
        )
    try:
        final_path = urlparse(final_url or "").path.lower()
    except ValueError:
        final_path = ""
    login_destination = any(
        marker in final_path
        for marker in ("login", "signin", "sign-in", "auth", "admin")
    )
    if primary == "CONFIRMED_LOGIN":
        if legacy == "CONFIRMED CANDIDATE":
            if redirected and login_destination:
                return "Redirected Login Interface", 90
            return "Confirmed Login Interface", 90
        if redirected and login_destination:
            return "Redirected Login Interface", 85
        if any(
            marker in final_path
            for marker in ("admin", "dashboard", "manage")
        ):
            return "Confirmed Login Interface", 85
        return "Potential Admin Interface", 75
    if primary == "ACCESS_RESTRICTED":
        if status_code == 401:
            return "Authentication Protected", 80
        return "Forbidden / Access Restricted", 70
    if primary == "EXTERNAL_REDIRECT":
        return "External Redirect", 35
    if primary == "SAME_HOST_REDIRECT":
        return "Same-Host Redirect", 35
    if primary == "UNVERIFIED":
        return "Potential Admin Interface", 45
    if primary == "NOT_FOUND":
        return "Not Found", 85
    if primary == "SOFT_404":
        return "Soft-404", 85
    if primary == "CATCH_ALL":
        return "Catch-All", 25
    if primary == "RATE_LIMITED":
        return "Rate Limited", 30
    if primary == "SERVER_ERROR":
        return "Server Error", 30
    if primary == "CONNECTION_ERROR":
        return "Connection Error", 20
    if primary == "TIMEOUT":
        return "Timeout", 20
    return "Inconclusive", 30


def _redirect_observations(result: dict) -> dict[str, bool]:
    """Secondary redirect observations for one result.

    Counted per result (a path with two same-host hops is one
    same-host observation), separately from the primary
    classification, so observations never inflate primary totals.
    """
    external = bool(result.get("redirect_external"))
    same_host = bool(result.get("redirect_same_host"))
    canonical = bool(result.get("canonical_redirect"))
    kind = str(result.get("redirect_destination_kind") or "").lower()
    if kind == "external":
        external = True
    if kind in _SAME_HOST_REDIRECT_KINDS:
        same_host = True
    for hop in result.get("chain") or result.get("redirect_chain") or []:
        if not isinstance(hop, dict):
            continue
        hop_kind = str(hop.get("destination_kind") or "").lower()
        if hop.get("external") or hop_kind == "external":
            external = True
        if hop.get("same_host") or hop_kind in _SAME_HOST_REDIRECT_KINDS:
            same_host = True
        if hop.get("canonical"):
            canonical = True
    if canonical:
        same_host = True
    return {
        "external": external,
        "same_host": same_host,
        "canonical": canonical,
    }


def finalize_admin_result(
    result: dict, confidence: Optional[int] = None
) -> dict:
    """Sync legacy, primary, display label and confidence in place.

    This is the single step every probe outcome and every later
    reclassification (catch-all, WAF) passes through, so the
    individual label and the summary counters can never diverge.
    An unknown legacy state is coerced to INCONCLUSIVE with a
    recorded warning instead of crashing aggregation.
    """
    legacy = str(result.get("classification") or "").strip().upper()
    if legacy not in LEGACY_CLASSIFICATIONS:
        result["reported_classification"] = legacy or None
        result["classification_warning"] = (
            "Unknown classification {!r} treated as INCONCLUSIVE."
            .format(legacy or "")
        )
        legacy = "INCONCLUSIVE"
    result["classification"] = legacy
    error = result.get("error") or {}
    error_code = (
        str(error.get("code") or "") if isinstance(error, dict) else ""
    )
    primary = primary_classification_for(
        legacy,
        result.get("status_code"),
        error_code,
        str(result.get("redirect_destination_kind") or ""),
        bool(result.get("failed")),
    )
    result["primary_classification"] = primary
    chain = result.get("chain") or result.get("redirect_chain") or []
    label, mapped_confidence = professional_classification(
        legacy,
        result.get("status_code"),
        str(result.get("evidence") or ""),
        str(result.get("final_url") or ""),
        redirected=len(chain) > 1 or bool(
            result.get("redirect_destination")
        ),
        redirect_kind=str(result.get("redirect_destination_kind") or ""),
        primary_classification=primary,
        error_code=error_code,
        failed=bool(result.get("failed")),
    )
    result["professional_classification"] = label
    if confidence is not None:
        result["confidence"] = int(confidence)
    elif result.get("_finalized_primary") != primary or not isinstance(
        result.get("confidence"), int
    ):
        result["confidence"] = mapped_confidence
    result["_finalized_primary"] = primary
    observations = _redirect_observations(result)
    result["redirect_external"] = observations["external"]
    result["redirect_same_host"] = observations["same_host"]
    result["canonical_redirect"] = observations["canonical"]
    result.setdefault("redirect_status", None)
    result.setdefault("redirect_destination", "")
    result.setdefault("redirect_destination_kind", "")
    result["remediation"] = remediation_for_primary(primary)
    return result


def dedupe_admin_results(
    results: Iterable[dict],
) -> tuple[list[dict], list[str]]:
    """Drop duplicate paths, keeping the first result per path."""
    unique: list[dict] = []
    seen: set[str] = set()
    duplicates: list[str] = []
    for item in results or []:
        path = str(item.get("path") or "")
        if path and path in seen:
            duplicates.append(path)
            continue
        if path:
            seen.add(path)
        unique.append(item)
    return unique, duplicates


def summarize_admin_results(
    results: Iterable[dict],
    planned: Optional[int] = None,
    skipped: Optional[int] = None,
    budget_skipped: int = 0,
    target: str = "",
    mode: str = "",
    authorization_confirmed: bool = True,
    timestamp: Optional[str] = None,
    stop_reason: str = "",
    duplicate_paths: Iterable[str] = (),
) -> dict[str, Any]:
    """Aggregate finalized results into one validated summary.

    Every unique result is counted exactly once in the primary,
    legacy and professional tallies. Secondary redirect
    observations are tallied separately and never added into the
    primary total.
    """
    unique, found_duplicates = dedupe_admin_results(
        list(results or [])
    )
    duplicates = list(duplicate_paths or []) + found_duplicates
    for item in unique:
        finalize_admin_result(item)
    checked = len(unique)
    if planned is None:
        planned = checked + max(0, int(skipped or 0))
    planned = max(0, int(planned))
    if skipped is None:
        skipped = planned - checked
    skipped = max(0, int(skipped))

    primary_counts = {name: 0 for name in PRIMARY_CLASSIFICATIONS}
    legacy_counts = {name: 0 for name in LEGACY_CLASSIFICATIONS}
    professional_counts: dict[str, int] = {}
    warnings: list[str] = []
    external_observations = 0
    same_host_observations = 0
    canonical_observations = 0
    login_groups: dict[str, list[str]] = {}
    for item in unique:
        primary_counts[item["primary_classification"]] += 1
        legacy_counts[item["classification"]] += 1
        label = item["professional_classification"]
        professional_counts[label] = professional_counts.get(label, 0) + 1
        if item.get("classification_warning"):
            warnings.append(
                "{}: {}".format(
                    item.get("path") or "?",
                    item["classification_warning"],
                )
            )
        observations = _redirect_observations(item)
        external_observations += 1 if observations["external"] else 0
        same_host_observations += 1 if observations["same_host"] else 0
        canonical_observations += 1 if observations["canonical"] else 0
        if item["classification"] in ("CONFIRMED CANDIDATE", "LOGIN PAGE"):
            login_groups.setdefault(
                str(item.get("final_url") or ""), []
            ).append(str(item.get("path") or ""))
    if duplicates:
        warnings.append(
            "Duplicate result path(s) counted once: {}".format(
                ", ".join(sorted(set(duplicates)))
            )
        )
    summary: dict[str, Any] = {
        "target": target,
        "timestamp": timestamp or datetime.now(timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
        "authorization_confirmed": bool(authorization_confirmed),
        "scan_mode": mode,
        "planned": planned,
        "checked": checked,
        "skipped": skipped,
        "budget_skipped": max(0, int(budget_skipped or 0)),
        "failed": sum(1 for item in unique if item.get("failed")),
        "found": sum(
            legacy_counts[name]
            for name in ACTIONABLE_LEGACY_CLASSIFICATIONS
        ),
        "primary_counts": primary_counts,
        "legacy_counts": legacy_counts,
        "professional_counts": professional_counts,
        "external_redirect_observations": external_observations,
        "same_host_redirect_observations": same_host_observations,
        "canonical_redirect_observations": canonical_observations,
        "unique_login_destinations": len(login_groups),
        "login_destination_groups": login_groups,
        "duplicate_paths": sorted(set(duplicates)),
        "duplicate_count": len(duplicates),
        "warnings": warnings,
        "stop_reason": stop_reason,
    }
    summary["consistency"] = validate_admin_summary(summary, unique)
    summary["consistent"] = bool(summary["consistency"]["consistent"])
    return summary


def validate_admin_summary(
    summary: dict, results: Optional[Iterable[dict]] = None
) -> dict[str, Any]:
    """Check that summary counters agree with the individual results."""
    errors: list[str] = []
    primary_counts = summary.get("primary_counts") or {}
    legacy_counts = summary.get("legacy_counts") or {}
    professional_counts = summary.get("professional_counts") or {}
    checked = int(summary.get("checked") or 0)
    planned = int(summary.get("planned") or 0)
    skipped = int(summary.get("skipped") or 0)
    if set(primary_counts) != set(PRIMARY_CLASSIFICATIONS):
        errors.append("primary_counts does not cover every category")
    if sum(primary_counts.values()) != checked:
        errors.append(
            "primary counts total {} != checked {}".format(
                sum(primary_counts.values()), checked
            )
        )
    if sum(legacy_counts.values()) != checked:
        errors.append(
            "legacy counts total {} != checked {}".format(
                sum(legacy_counts.values()), checked
            )
        )
    if sum(professional_counts.values()) != checked:
        errors.append(
            "professional counts total {} != checked {}".format(
                sum(professional_counts.values()), checked
            )
        )
    if checked + skipped != planned:
        errors.append(
            "checked {} + skipped {} != planned {}".format(
                checked, skipped, planned
            )
        )
    if results is not None:
        unique, _duplicates = dedupe_admin_results(list(results))
        if len(unique) != checked:
            errors.append(
                "unique results {} != checked {}".format(
                    len(unique), checked
                )
            )
        for item in unique:
            if item.get("primary_classification") not in (
                PRIMARY_CLASSIFICATIONS
            ):
                errors.append(
                    "{} has no known primary classification".format(
                        item.get("path") or "?"
                    )
                )
    return {"consistent": not errors, "errors": errors}

def _fetch_public(
    session: Any,
    url: str,
    fetcher: Callable[..., Any],
    timeout: float,
    allow_private: bool,
) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        response = fetcher(
            session,
            url,
            timeout=timeout,
            allow_private=allow_private,
            follow_redirects=False,
        )
    except Exception as exc:
        return {
            "url": url,
            "status_code": None,
            "headers": {},
            "body": b"",
            "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
            "error": classify_network_error(exc, "http"),
        }
    return {
        "url": url,
        "status_code": int(getattr(response, "status_code", 0) or 0),
        "headers": dict(getattr(response, "headers", {}) or {}),
        "body": getattr(response, "content", b"") or b"",
        "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "error": None,
    }


def passive_discovery(
    session: Any,
    base_url: str,
    *,
    fetcher: Callable[..., Any],
    timeout: float,
    allow_private: bool,
    options: Optional[AdminDiscoveryOptions] = None,
) -> dict[str, Any]:
    """Read homepage, robots, sitemap and referenced JS within limits."""
    opts = (options or AdminDiscoveryOptions()).normalized()
    result: dict[str, Any] = {
        "candidates": [],
        "cms": [],
        "sources": [],
        "errors": [],
        "warnings": [],
        "requests_made": 0,
        "stop_reason": "",
        "homepage": {
            "url": base_url.rstrip("/") + "/",
            "status_code": None,
            "title": "",
            "content_type": "",
        },
    }
    candidates: list[dict] = []
    cms_items: list[dict] = []

    def fetch(url: str, source: str) -> Optional[dict]:
        if result["requests_made"] >= opts.max_passive_requests:
            result["warnings"].append(
                "Passive discovery request limit reached."
            )
            return None
        if result["requests_made"] >= opts.max_total_requests:
            result["stop_reason"] = "Total request limit reached."
            return None
        if result["requests_made"] and opts.delay_seconds:
            time.sleep(opts.delay_seconds)
        response = _fetch_public(
            session, url, fetcher, timeout, allow_private
        )
        result["requests_made"] += 1
        source_record = {
            "source": source,
            "url": url,
            "status_code": response["status_code"],
            "response_time_ms": response["response_time_ms"],
            "error": response["error"],
        }
        result["sources"].append(source_record)
        if response["error"]:
            result["errors"].append(response["error"])
        if response["status_code"] == 429:
            result["stop_reason"] = (
                "HTTP 429 rate limit received during passive discovery; "
                "active admin path checks were stopped."
            )
        return response

    homepage_url = base_url.rstrip("/") + "/"
    homepage = fetch(homepage_url, "homepage_html")
    scripts: list[str] = []
    if homepage and homepage["status_code"] in (301, 302, 303, 307, 308):
        location = (
            homepage["headers"].get("Location")
            or homepage["headers"].get("location")
            or ""
        )
        destination = urljoin(homepage_url, str(location))
        if is_same_site_url(destination, base_url):
            homepage = fetch(destination, "homepage_redirect")
            if homepage:
                homepage_url = destination
    if homepage:
        result["homepage"] = {
            "url": homepage_url,
            "status_code": homepage["status_code"],
            "title": "",
            "content_type": str(
                homepage["headers"].get("Content-Type")
                or homepage["headers"].get("content-type")
                or ""
            ),
        }
        if homepage["status_code"] and 200 <= homepage["status_code"] < 300:
            extracted = extract_html_candidates(homepage["body"], base_url)
            candidates.extend(extracted["candidates"])
            scripts = extracted["scripts"]
            result["homepage"]["title"] = extracted["title"]
            cms_items.extend(
                detect_cms(homepage["body"], homepage["headers"], homepage_url)
            )

    robots = fetch(base_url.rstrip("/") + "/robots.txt", "robots_txt")
    sitemap_urls: list[str] = []
    if robots and robots["status_code"] == 200:
        extracted_robots = extract_robots_candidates(robots["body"], base_url)
        candidates.extend(extracted_robots["candidates"])
        sitemap_urls.extend(extracted_robots["sitemaps"])
    default_sitemap = base_url.rstrip("/") + "/sitemap.xml"
    if default_sitemap not in sitemap_urls:
        sitemap_urls.append(default_sitemap)

    sitemap_queue = list(sitemap_urls)
    sitemaps_fetched = 0
    while (
        sitemap_queue
        and sitemaps_fetched < opts.max_sitemaps
        and not result["stop_reason"]
    ):
        sitemap_url = sitemap_queue.pop(0)
        response = fetch(sitemap_url, "sitemap_xml")
        sitemaps_fetched += 1
        if not response or response["status_code"] != 200:
            continue
        extracted_sitemap = extract_sitemap_candidates(
            response["body"], base_url
        )
        candidates.extend(extracted_sitemap["candidates"])
        for child in extracted_sitemap["child_sitemaps"]:
            if child not in sitemap_queue:
                sitemap_queue.append(child)

    for script_url in scripts[: opts.max_js_files]:
        if result["stop_reason"]:
            break
        response = fetch(script_url, "public_javascript")
        if not response or response["status_code"] != 200:
            continue
        candidates.extend(extract_js_candidates(response["body"], base_url))
        cms_items.extend(detect_cms(response["body"], response["headers"], script_url))

    result["candidates"] = merge_candidates(candidates)
    result["cms"] = merge_cms(cms_items)
    logger.info(
        "Passive admin discovery for %s: %s candidate(s), %s request(s)",
        base_url,
        len(result["candidates"]),
        result["requests_made"],
    )
    return result
