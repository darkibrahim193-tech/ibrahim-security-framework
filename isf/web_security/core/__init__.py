"""Core engine for ISF Advanced Web Security."""

from .config import ScanConfig
from .context import ScanContext
from .coverage import ModuleCoverage, ScanCoverage, ScanFindings
from .crawler import Page, crawl, is_soft_404, soft_404_baseline
from .finding import Finding, dedupe
from .http_client import HttpClient, Response
from .report import redact_findings, render_console, summary, write_html, write_json

__all__ = [
    "Finding", "dedupe", "ScanConfig", "HttpClient", "Response",
    "Page", "crawl", "soft_404_baseline", "is_soft_404", "ScanContext",
    "redact_findings", "render_console", "write_json", "write_html", "summary",
    "ModuleCoverage", "ScanCoverage", "ScanFindings",
]
