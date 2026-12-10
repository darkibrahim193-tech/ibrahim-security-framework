"""Same-host breadth-first crawler and soft-404 baseline."""

import uuid
from collections import deque
from dataclasses import dataclass, field
from typing import List, Tuple
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .utils import extract_links, same_host, similarity

_SKIP_EXTENSIONS = (
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp",
    ".bmp", ".tif", ".tiff", ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".pdf", ".zip", ".gz", ".tar", ".rar", ".7z", ".mp3", ".mp4", ".avi",
    ".mov", ".wmv", ".flv", ".webm", ".doc", ".docx", ".xls", ".xlsx",
    ".ppt", ".pptx", ".exe", ".dll", ".bin", ".dmg", ".iso",
)


@dataclass
class Page:
    url: str = ""
    status: int = 0
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: str = ""
    error: str = ""

    def header(self, name):
        wanted = str(name or "").lower()
        for key, value in self.headers or []:
            if str(key).lower() == wanted:
                return str(value)
        return ""


def _normalize(url):
    parts = urlparse(url or "")
    pairs = sorted(parse_qsl(parts.query, keep_blank_values=True))
    path = parts.path or "/"
    return urlunparse((
        parts.scheme.lower(), parts.netloc.lower(), path, "",
        urlencode(pairs), "",
    ))


def _skippable(url):
    path = urlparse(url or "").path.lower()
    return path.endswith(_SKIP_EXTENSIONS)


def crawl(client, base, max_pages):
    # type: (object, str, int) -> List[Page]
    """Breadth-first crawl of ``base``, staying on the same host."""
    try:
        limit = int(max_pages)
    except (TypeError, ValueError):
        limit = 20
    if limit < 1:
        limit = 1
    pages = []
    seen = set()
    queue = deque()
    if base:
        queue.append(base)
        seen.add(_normalize(base))
    while queue and len(pages) < limit:
        url = queue.popleft()
        response = client.get(url)
        if response is None:
            continue
        # A redirect may land off-host; never probe or keep that page.
        if not same_host(response.url or url, base):
            continue
        if "BlockedRedirect" in (getattr(response, "error", "") or ""):
            continue
        page = Page(
            url=response.url or url,
            status=int(response.status or 0),
            headers=list(response.headers or []),
            body=response.body or "",
            error=getattr(response, "error", "") or "",
        )
        # A redirect may land on an already-seen URL; keep the first copy.
        final_key = _normalize(page.url)
        if final_key in seen and _normalize(url) != final_key:
            continue
        seen.add(final_key)
        pages.append(page)
        if len(pages) >= limit:
            break
        content_type = page.header("Content-Type").lower()
        if content_type and not any(
            kind in content_type
            for kind in ("html", "text", "json", "xml", "javascript")
        ):
            continue
        if page.status >= 400 or page.status == 0:
            continue
        for link in extract_links(page.body, page.url):
            if not same_host(link, base) or _skippable(link):
                continue
            key = _normalize(link)
            if key in seen:
                continue
            seen.add(key)
            queue.append(link)
    return pages


def soft_404_baseline(client, base):
    # type: (object, str) -> Response
    """Fetch a random nonexistent path to learn the site's 404 behaviour."""
    parts = urlparse(base or "")
    probe_path = "/isf-not-found-{0}".format(uuid.uuid4().hex[:16])
    probe_url = urlunparse((parts.scheme, parts.netloc, probe_path, "", "", ""))
    return client.get(probe_url)


def is_soft_404(resp, baseline):
    # type: (Optional[Response], Optional[Response]) -> bool
    if resp is None:
        return True
    if int(getattr(resp, "status", 0) or 0) == 404:
        return True
    if baseline is None:
        return False
    if int(getattr(resp, "status", 0) or 0) != int(getattr(baseline, "status", 0) or 0):
        return False
    body = getattr(resp, "body", "") or ""
    baseline_body = getattr(baseline, "body", "") or ""
    if not body and not baseline_body:
        return True
    return similarity(body, baseline_body) >= 0.90
