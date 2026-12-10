"""Scan configuration for ISF Advanced Web Security."""

import math
from dataclasses import dataclass, field
from typing import Dict, List, Optional
from urllib.parse import urlparse

MIN_SECRET_LENGTH = 6


@dataclass
class ScanConfig:
    target: str = ""
    modules: Optional[List[str]] = None  # None means all modules
    cookie: str = ""
    second_cookie: str = ""
    headers: Dict[str, str] = field(default_factory=dict)
    timeout: float = 10.0
    delay: float = 0.0
    max_pages: int = 20
    insecure: bool = False
    output_dir: str = "reports"
    format: str = "all"
    permission: bool = False
    oob_callback: str = ""
    stored_submit_url: str = ""
    stored_view_url: str = ""
    stored_param: str = "comment"
    idor_ids: List[str] = field(default_factory=list)
    verbose: bool = False
    allow_private: bool = False

    def __post_init__(self):
        self.target = str(self.target or "").strip()
        if self.modules is not None:
            self.modules = [str(m).strip().lower() for m in self.modules if str(m).strip()]
        self.cookie = str(self.cookie or "")
        self.second_cookie = str(self.second_cookie or "")
        self.headers = dict(self.headers or {})
        try:
            self.timeout = float(self.timeout)
        except (TypeError, ValueError):
            self.timeout = 10.0
        if not math.isfinite(self.timeout) or self.timeout <= 0:
            self.timeout = 10.0
        try:
            self.delay = float(self.delay)
        except (TypeError, ValueError):
            self.delay = 0.0
        if not math.isfinite(self.delay) or self.delay < 0:
            self.delay = 0.0
        try:
            self.max_pages = int(self.max_pages)
        except (TypeError, ValueError):
            self.max_pages = 20
        if self.max_pages < 1:
            self.max_pages = 1
        self.format = str(self.format or "all").strip().lower()
        if self.format not in ("console", "json", "html", "all"):
            self.format = "all"
        self.idor_ids = [str(i).strip() for i in (self.idor_ids or []) if str(i).strip()]
        self.allow_private = bool(self.allow_private)

    def secrets(self):
        # type: () -> List[str]
        """Values that must never appear in a report."""
        values = [self.cookie, self.second_cookie]
        for name, value in self.headers.items():
            if str(name).strip().lower() in (
                "cookie", "authorization", "x-api-key", "api-key",
                "x-auth-token", "auth-token", "proxy-authorization",
                "x-access-token", "access-token", "x-session-token",
                "session-token", "apikey",
            ):
                values.append(str(value))
        # Also protect individual cookie values, not only the full string.
        extra = []
        for value in values:
            if value and "=" in value:
                for part in value.split(";"):
                    if "=" in part:
                        extra.append(part.split("=", 1)[1].strip())
        # Short values (e.g. cookie "a=1") would redact common text
        # everywhere; only protect values long enough to be secrets.
        result = []
        for value in values + extra:
            if value and len(value) >= MIN_SECRET_LENGTH \
                    and value not in result:
                result.append(value)
        return result

    def validate_stored_urls(self):
        """Stored-XSS submit/view URLs must stay on the target host."""
        target_host = urlparse(self.target or "").netloc.lower()
        for label, url in (("stored_submit_url", self.stored_submit_url),
                           ("stored_view_url", self.stored_view_url)):
            url = str(url or "").strip()
            if not url:
                continue
            parts = urlparse(url)
            if parts.scheme not in ("http", "https") \
                    or not parts.netloc \
                    or parts.netloc.lower() != target_host:
                raise ValueError(
                    "{0} must be on the same host as the target: {1!r}"
                    .format(label, url))
