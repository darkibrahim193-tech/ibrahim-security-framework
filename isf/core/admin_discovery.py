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


def _origin(url: str) -> tuple[str, str, Optional[int]]:
    parsed = urlparse(url)
    return (
        parsed.scheme.lower(),
        (parsed.hostname or "").lower().rstrip("."),
        parsed.port,
    )


def normalize_candidate_url(value: Any, base_url: str) -> Optional[dict]:
    """Normalize a same-origin candidate URL, dropping query/fragment."""
    if not value:
        return None
    text = str(value).strip()
    if not text or text.startswith(("#", "mailto:", "tel:", "javascript:", "data:")):
        return None
    resolved = urljoin(base_url.rstrip("/") + "/", text)
    parsed = urlparse(resolved)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if _origin(resolved) != _origin(base_url):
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
        if _origin(resolved) != _origin(base_url):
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
            if _origin(resolved) == _origin(base_url):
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
            if _origin(resolved) == _origin(base_url):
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


def professional_classification(
    legacy_classification: str,
    status_code: Optional[int],
    evidence: str = "",
    final_url: str = "",
    redirected: bool = False,
) -> tuple[str, int]:
    """Map the legacy evidence result to the professional label/confidence."""
    legacy = str(legacy_classification or "INCONCLUSIVE").upper()
    final_path = urlparse(final_url or "").path.lower()
    login_destination = any(
        marker in final_path
        for marker in ("login", "signin", "sign-in", "auth", "admin")
    )
    if legacy == "CONFIRMED CANDIDATE":
        if redirected and login_destination:
            return "Redirected Login Interface", 90
        return "Confirmed Login Interface", 90
    if legacy == "LOGIN PAGE":
        if redirected and login_destination:
            return "Redirected Login Interface", 85
        if any(marker in final_path for marker in ("admin", "dashboard", "manage")):
            return "Confirmed Login Interface", 85
        return "Potential Admin Interface", 75
    if legacy == "ACCESS RESTRICTED":
        if status_code == 401:
            return "Authentication Protected", 80
        return "Forbidden / Access Restricted", 70
    if legacy == "REDIRECT":
        if login_destination:
            return "Redirected Login Interface", 65
        return "Inconclusive", 35
    if legacy == "UNVERIFIED":
        return "Potential Admin Interface", 45
    if legacy in ("NOT FOUND", "SOFT-404"):
        return "Not Found", 85
    if legacy == "CATCH-ALL":
        return "Inconclusive", 25
    return "Inconclusive", 30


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
        if _origin(destination) == _origin(base_url):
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
