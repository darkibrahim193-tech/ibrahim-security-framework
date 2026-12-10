"""Shared scan context handed to every module."""

from dataclasses import dataclass, field
from typing import List, Optional

from .crawler import Page
from .http_client import Response
from .utils import extract_links, params_of, same_host


@dataclass
class ScanContext:
    client: object = None
    config: object = None
    pages: List[Page] = field(default_factory=list)
    baseline: Optional[Response] = None

    def param_urls(self):
        # type: () -> List[Tuple[str, str, str]]
        """(url, parameter, value) triples discovered while crawling.

        Crawled page URLs come first, then parameter links found inside page
        bodies (so endpoints beyond the page limit are still testable).
        """
        results = []
        seen = set()

        def add(url):
            for key, value in params_of(url):
                marker = (url, key)
                if marker in seen:
                    continue
                seen.add(marker)
                results.append((url, key, value))

        target = getattr(self.config, "target", "") if self.config else ""
        for page in self.pages or []:
            if target and not same_host(page.url, target):
                continue
            add(page.url)
        for page in self.pages or []:
            if target and not same_host(page.url, target):
                continue
            for link in extract_links(page.body, page.url):
                if target and not same_host(link, target):
                    continue
                if params_of(link):
                    add(link)
        return results

    def target_page(self):
        # type: () -> Optional[Page]
        if not self.pages:
            return None
        target = getattr(self.config, "target", "") if self.config else ""
        if target:
            wanted = target.rstrip("/")
            for page in self.pages:
                if page.url.rstrip("/") == wanted:
                    return page
            for page in self.pages:
                if same_host(page.url, target):
                    return page
            return None
        return self.pages[0]
