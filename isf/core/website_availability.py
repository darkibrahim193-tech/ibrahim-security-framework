"""Website availability and connectivity diagnostics for ISF Option 17.

The analyzer is deliberately low-impact: it resolves the target once,
opens at most one TCP/TLS connection per address family, and then makes
one HTTP GET per redirect hop through ISF's SSRF-safe fetch layer.  It
never disables TLS verification, never stores response bodies or
credentials, and never treats a TCP connection or an HTTP error status
as proof that a website is simply "up" or "down".
"""

from __future__ import annotations

import errno
import ipaddress
import logging
import re
import socket
import ssl
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from html.parser import HTMLParser
from typing import Any, Callable, Optional
from urllib.parse import urljoin, urlparse, urlunparse

import requests

from isf.core.tls_trust import (
    CABundleError,
    configure_session_tls,
    create_verified_tls_context,
)
from isf.core.utils import (
    DNSResolutionError,
    MalformedURLError,
    RedirectBlockedError,
    SSRFBlockedError,
    ScopeBlockedError,
    describe_fetch_error,
    enforce_scope_url,
    get_session,
    is_public_ip,
    normalize_url,
    resolve_hostname_detailed,
    safe_fetch,
)

logger = logging.getLogger("isf")

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
SAFE_RESPONSE_HEADERS = (
    "Server",
    "Content-Type",
    "Content-Length",
    "Location",
    "Retry-After",
    "WWW-Authenticate",
    "Cache-Control",
    "X-Powered-By",
    "Via",
    "CF-Cache-Status",
)
_CREDENTIAL_URL_RE = re.compile(
    r"(?i)\b([a-z][a-z0-9+.-]*://)[^/@\s]+@"
)
_SECRET_VALUE_RE = re.compile(
    r"(?i)\b(password|passwd|token|secret|api[_-]?key|authorization|cookie)"
    r"(\s*[:=]\s*)[^\s,;]+"
)


@dataclass
class AvailabilityOptions:
    """Timeouts and safety limits for one availability diagnosis."""

    dns_timeout: float = 5.0
    tcp_timeout: float = 5.0
    tls_timeout: float = 5.0
    http_timeout: float = 10.0
    retries: int = 1
    max_redirects: int = 5
    allow_private: bool = False
    check_alternate_scheme: bool = True
    #: Explicit CA bundle file (``--cafile``); None resolves the
    #: platform bundle / certifi through ``isf.core.tls_trust``.
    ca_bundle: Optional[str] = None

    def normalized(self) -> "AvailabilityOptions":
        """Return a copy with every value clamped to a safe range."""
        return AvailabilityOptions(
            dns_timeout=_clamp_timeout(self.dns_timeout, 5.0),
            tcp_timeout=_clamp_timeout(self.tcp_timeout, 5.0),
            tls_timeout=_clamp_timeout(self.tls_timeout, 5.0),
            http_timeout=_clamp_timeout(self.http_timeout, 10.0),
            retries=max(0, min(2, int(self.retries))),
            max_redirects=max(0, min(10, int(self.max_redirects))),
            allow_private=bool(self.allow_private),
            check_alternate_scheme=bool(self.check_alternate_scheme),
            ca_bundle=(
                str(self.ca_bundle).strip()
                if self.ca_bundle and str(self.ca_bundle).strip()
                else None
            ),
        )


def _clamp_timeout(value: Any, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default
    if number != number or number in (float("inf"), float("-inf")):
        return default
    return max(0.1, min(120.0, number))


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _sanitize_detail(value: Any, limit: int = 500) -> str:
    """Remove credentials/secrets and control characters from a detail."""
    text = str(value or "")
    text = _CREDENTIAL_URL_RE.sub(r"\1[redacted]@", text)
    text = _SECRET_VALUE_RE.sub(r"\1\2[redacted]", text)
    text = "".join(
        ch if ch in "\n\t" or ord(ch) >= 0x20 else " " for ch in text
    )
    text = " ".join(text.split())
    return text[:limit]


def _error(
    code: str,
    category: str,
    message: str,
    detail: Any = "",
    retryable: bool = False,
    **extra: Any,
) -> dict[str, Any]:
    result = {
        "code": code,
        "category": category,
        "message": message,
        "detail": _sanitize_detail(detail),
        "retryable": bool(retryable),
    }
    result.update(extra)
    return result


def normalize_availability_target(raw: Any) -> tuple[Optional[str], Optional[dict]]:
    """Validate and normalize a target without contacting the network.

    A missing scheme defaults to HTTPS.  Embedded credentials, spaces,
    control characters, backslashes, unsupported schemes, missing hosts
    and invalid ports are rejected with a specific diagnostic.
    """
    if not isinstance(raw, str) or not raw.strip():
        return None, _error(
            "INVALID_URL", "url", "No website URL was entered."
        )
    cleaned = raw.strip()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return None, _error(
            "INVALID_URL",
            "url",
            "The URL contains spaces or control characters.",
        )
    if "\\" in cleaned:
        return None, _error(
            "INVALID_URL", "url", "The URL contains a backslash."
        )
    url = normalize_url(cleaned)
    if not url:
        return None, _error(
            "INVALID_URL", "url", "The URL could not be parsed."
        )
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port
    except ValueError as exc:
        return None, _error(
            "INVALID_URL", "url", "The URL is invalid.", exc
        )
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None, _error(
            "INVALID_URL",
            "url",
            "Only HTTP and HTTPS website URLs are supported.",
            "Scheme: {}".format(parsed.scheme or "missing"),
        )
    if not host:
        return None, _error(
            "INVALID_URL", "url", "The URL has no hostname."
        )
    if parsed.username is not None or parsed.password is not None:
        return None, _error(
            "INVALID_URL",
            "url",
            "URLs with embedded credentials are not accepted.",
        )
    if port is not None and not 1 <= port <= 65535:
        return None, _error(
            "INVALID_URL", "url", "The URL port is out of range."
        )
    host_text = host.lower().rstrip(".")
    netloc_host = "[{}]".format(host_text) if ":" in host_text else host_text
    netloc = netloc_host
    if port is not None:
        netloc = "{}:{}".format(netloc_host, port)
    normalized = urlunparse(
        (scheme, netloc, parsed.path or "/", "", parsed.query, "")
    )
    return normalized, None


def _exception_chain(exc: BaseException) -> list[BaseException]:
    chain: list[BaseException] = []
    seen: set[int] = set()
    current: Optional[BaseException] = exc
    while current is not None and id(current) not in seen:
        chain.append(current)
        seen.add(id(current))
        current = current.__cause__ or current.__context__
    return chain


#: OpenSSL X509 verify codes -> stable Option 17 TLS reason.
_TLS_VERIFY_CODE_REASONS = {
    2: "untrusted_issuer",
    9: "certificate_not_yet_valid",
    10: "certificate_expired",
    14: "untrusted_issuer",
    18: "self_signed_certificate",
    19: "self_signed_certificate",
    20: "untrusted_issuer",
    21: "untrusted_issuer",
    24: "untrusted_issuer",
    27: "untrusted_issuer",
    29: "untrusted_issuer",
    30: "untrusted_issuer",
    62: "hostname_mismatch",
    63: "hostname_mismatch",
    64: "hostname_mismatch",
}

_TLS_REASON_MESSAGES = {
    "certificate_expired": (
        "TLS certificate verification failed: the certificate has expired."
    ),
    "certificate_not_yet_valid": (
        "TLS certificate verification failed: the certificate is not "
        "yet valid."
    ),
    "hostname_mismatch": (
        "TLS certificate verification failed: the certificate is not "
        "valid for this hostname."
    ),
    "self_signed_certificate": (
        "TLS certificate verification failed: the certificate is "
        "self-signed and is not trusted by the configured CA bundle."
    ),
    "untrusted_issuer": (
        "TLS certificate verification failed: the certificate issuer "
        "is not trusted by the configured CA bundle."
    ),
    "ca_bundle_missing": (
        "TLS verification could not run: the configured CA "
        "certificate bundle is missing on this device."
    ),
    "ca_bundle_invalid": (
        "TLS verification could not run: the configured CA "
        "certificate bundle is empty, unreadable or invalid."
    ),
    "verification_failed": "TLS certificate verification failed.",
}

_TLS_REASON_REMEDIATION = {
    "certificate_expired": (
        "Renew the server certificate, and check that this device's "
        "date and time are correct."
    ),
    "certificate_not_yet_valid": (
        "Check that this device's date and time are correct, or wait "
        "until the certificate becomes valid."
    ),
    "hostname_mismatch": (
        "Use the hostname the certificate was issued for, or install "
        "a certificate that covers this hostname."
    ),
    "self_signed_certificate": (
        "Install a certificate from a trusted CA, or pass the "
        "issuing CA bundle with --cafile for an authorized test "
        "server. Verification stays on."
    ),
    "untrusted_issuer": (
        "Update the device CA bundle (ca-certificates / certifi), or "
        "pass the issuing CA bundle with --cafile for an authorized "
        "private CA. Verification stays on."
    ),
    "ca_bundle_missing": (
        "Install ca-certificates (Termux: pkg install "
        "ca-certificates) or reinstall ISF's Python dependencies so "
        "certifi is available, and fix REQUESTS_CA_BUNDLE / "
        "SSL_CERT_FILE if they point at a missing file."
    ),
    "ca_bundle_invalid": (
        "Replace the configured CA bundle with a valid PEM bundle, "
        "or fix REQUESTS_CA_BUNDLE / SSL_CERT_FILE."
    ),
    "verification_failed": (
        "Review the certificate chain and the device CA bundle; "
        "verification stays on."
    ),
}


def _tls_certificate_reason(
    chain: list[BaseException], text: str
) -> Optional[str]:
    """Specific TLS verification reason, or None if not a cert failure."""
    for item in chain:
        code = getattr(item, "verify_code", None)
        if isinstance(code, int) and code in _TLS_VERIFY_CODE_REASONS:
            return _TLS_VERIFY_CODE_REASONS[code]
    if any(
        marker in text
        for marker in (
            "could not find a suitable tls ca certificate bundle",
            "ca certificate bundle",
            "ca bundle",
        )
    ):
        return "ca_bundle_missing"
    if "expired" in text and "certificate" in text:
        return "certificate_expired"
    if (
        "certificate is not yet valid" in text
        or "not yet valid" in text
    ):
        return "certificate_not_yet_valid"
    if any(
        marker in text
        for marker in (
            "hostname mismatch",
            "certificate is not valid for",
            "doesn't match",
            "does not match",
            "no appropriate subjectaltname",
            "ip address mismatch",
            "mismatch, certificate",
            "hostname mismatch",
            "not valid for",
            "name mismatch",
        )
    ):
        return "hostname_mismatch"
    if "self-signed" in text or "self signed" in text:
        return "self_signed_certificate"
    if any(
        marker in text
        for marker in (
            "unable to get local issuer",
            "unable to verify the first certificate",
            "unknown issuer",
            "unable to get issuer",
            "unknown ca",
            "certificate chain",
            "issuer certificate",
            "not trusted",
        )
    ):
        return "untrusted_issuer"
    if any(
        marker in text
        for marker in (
            "certificate verify failed",
            "certificate_verify_failed",
            "verify failed",
            "verification failed",
        )
    ):
        return "verification_failed"
    return None


def classify_network_error(exc: BaseException, stage: str = "http") -> dict:
    """Classify a network/TLS/proxy exception into a stable diagnostic."""
    chain = _exception_chain(exc)
    text = " ".join(
        "{} {}".format(item, getattr(item, "verify_message", "") or "")
        for item in chain
    ).lower()
    types = tuple(type(item) for item in chain)

    if any(isinstance(item, ScopeBlockedError) for item in chain):
        return _error(
            "SCOPE_BLOCKED", "policy", "The target is outside the declared scope.", exc
        )
    if any(isinstance(item, DNSResolutionError) for item in chain):
        return _error(
            "DNS_RESOLUTION_FAILED",
            "dns",
            "DNS resolution failed; the hostname could not be resolved.",
            exc,
        )
    if any(isinstance(item, MalformedURLError) for item in chain):
        return _error("INVALID_URL", "url", "The URL is invalid.", exc)
    if any(isinstance(item, RedirectBlockedError) for item in chain):
        if "loop" in text:
            return _error(
                "REDIRECT_LOOP",
                "redirect",
                "A redirect loop was detected.",
                exc,
            )
        if "too many" in text or "longer" in text:
            return _error(
                "TOO_MANY_REDIRECTS",
                "redirect",
                "The redirect chain exceeded the configured limit.",
                exc,
            )
        return _error(
            "REDIRECT_BLOCKED",
            "redirect",
            "A redirect was blocked by ISF safety policy.",
            exc,
        )
    if any(isinstance(item, SSRFBlockedError) for item in chain):
        return _error(
            "SSRF_POLICY_BLOCKED",
            "policy",
            "The request was blocked by ISF SSRF protection.",
            describe_fetch_error(exc),
        )

    # requests/urllib3 exception classes are checked by name as well as
    # type so wrapped causes keep their precise category.
    names = {item.__name__ for item in types}

    # A missing/invalid CA bundle is a local trust-configuration
    # failure, not a server certificate failure and not a generic
    # handshake failure.  requests raises a plain OSError for it, so
    # it must be recognised before the generic OSError handling.
    bundle_errors = [
        item for item in chain if isinstance(item, CABundleError)
    ]
    if bundle_errors:
        bundle_error = bundle_errors[0]
        reason = bundle_error.reason or "ca_bundle_missing"
        return _error(
            bundle_error.code,
            "tls",
            _TLS_REASON_MESSAGES.get(
                reason, _TLS_REASON_MESSAGES["ca_bundle_missing"]
            ),
            exc,
            retryable=False,
            tls_reason=reason,
            remediation=_TLS_REASON_REMEDIATION.get(reason, ""),
            ca_bundle_path=bundle_error.path,
            ca_bundle_source=bundle_error.source,
        )

    # Certificate verification failures are classified before the
    # proxy check: an SSLError that merely mentions a proxy in its
    # wrapped text is still a certificate failure, and it is never
    # retryable and never falls back to unverified requests.
    tls_reason = _tls_certificate_reason(chain, text)
    is_ssl_error = (
        "SSLError" in names
        or "SSLCertVerificationError" in names
        or "CertificateError" in names
        or any(isinstance(item, ssl.SSLError) for item in chain)
    )
    if tls_reason in ("ca_bundle_missing", "ca_bundle_invalid"):
        return _error(
            "TLS_CA_BUNDLE_MISSING"
            if tls_reason == "ca_bundle_missing"
            else "TLS_CA_BUNDLE_INVALID",
            "tls",
            _TLS_REASON_MESSAGES[tls_reason],
            exc,
            retryable=False,
            tls_reason=tls_reason,
            remediation=_TLS_REASON_REMEDIATION[tls_reason],
        )
    if tls_reason and (is_ssl_error or stage in ("tls", "http")):
        return _error(
            "TLS_CERTIFICATE_VERIFICATION_FAILED",
            "tls",
            _TLS_REASON_MESSAGES[tls_reason],
            exc,
            retryable=False,
            tls_reason=tls_reason,
            remediation=_TLS_REASON_REMEDIATION[tls_reason],
        )
    if "ProxyError" in names or "InvalidProxyURL" in names or "proxy" in text:
        return _error(
            "PROXY_ERROR",
            "proxy",
            "The configured proxy could not be used or reached.",
            exc,
        )
    if (is_ssl_error or stage == "tls") and not (
        isinstance(exc, (TimeoutError, socket.timeout))
        or "timed out" in text
        or "Timeout" in names
    ):
        if stage == "tls" or "ssl" in text or "tls" in text:
            return _error(
                "TLS_HANDSHAKE_FAILED",
                "tls",
                "The TLS handshake failed.",
                exc,
                retryable=True,
            )
    if isinstance(exc, socket.gaierror) or "NameResolutionError" in names:
        return _error(
            "DNS_RESOLUTION_FAILED",
            "dns",
            "DNS resolution failed; the hostname could not be resolved.",
            exc,
        )
    if (
        isinstance(exc, (TimeoutError, socket.timeout))
        or "ConnectTimeout" in names
        or "ReadTimeout" in names
        or "Timeout" in names
        or "timed out" in text
    ):
        code = {
            "dns": "DNS_TIMEOUT",
            "tcp": "TCP_CONNECTION_TIMEOUT",
            "tls": "TLS_HANDSHAKE_TIMEOUT",
        }.get(stage, "HTTP_TIMEOUT")
        return _error(
            code,
            stage,
            "The {} stage timed out.".format(stage.upper()),
            exc,
            retryable=True,
        )

    os_errors = [item for item in chain if isinstance(item, OSError)]
    errnos = {getattr(item, "errno", None) for item in os_errors}
    if errno.ECONNREFUSED in errnos or "connection refused" in text:
        return _error(
            "CONNECTION_REFUSED",
            "tcp",
            "The server refused the TCP connection.",
            exc,
            retryable=True,
        )
    if errno.ECONNRESET in errnos or "connection reset" in text:
        return _error(
            "CONNECTION_RESET",
            "tcp",
            "The connection was reset by the peer.",
            exc,
            retryable=True,
        )
    if errnos.intersection({errno.ENETUNREACH, errno.EHOSTUNREACH}) or any(
        marker in text
        for marker in ("network is unreachable", "no route to host", "host is unreachable")
    ):
        return _error(
            "NETWORK_UNREACHABLE",
            "network",
            "The network or host is unreachable from this device.",
            exc,
            retryable=True,
        )
    if "TooManyRedirects" in names:
        return _error(
            "TOO_MANY_REDIRECTS",
            "redirect",
            "The redirect chain exceeded the configured limit.",
            exc,
        )
    if "InvalidURL" in names or "MissingSchema" in names or "InvalidSchema" in names:
        return _error("INVALID_URL", "url", "The URL is invalid.", exc)
    if "ConnectionError" in names or "NewConnectionError" in names:
        return _error(
            "CONNECTION_FAILED",
            "network",
            "A network connection could not be established.",
            exc,
            retryable=True,
        )
    return _error(
        "NETWORK_ERROR",
        stage,
        "The {} stage failed.".format(stage.upper()),
        exc,
        retryable=isinstance(exc, requests.RequestException),
    )


def classify_http_status(status: int, headers: Optional[dict] = None) -> dict:
    """Classify an HTTP status without calling every error downtime."""
    headers = headers or {}
    retry_after = headers.get("Retry-After") or headers.get("retry-after")
    if 200 <= status <= 299:
        return {
            "code": "HTTP_AVAILABLE",
            "category": "http",
            "message": "The website returned a successful HTTP response.",
            "availability": "available",
            "retryable": False,
        }
    if status in REDIRECT_STATUSES:
        return {
            "code": "HTTP_REDIRECT",
            "category": "redirect",
            "message": "The website returned a redirect response.",
            "availability": "responding",
            "retryable": False,
        }
    if status == 401:
        return {
            "code": "HTTP_401_AUTHENTICATION_REQUIRED",
            "category": "http",
            "message": "The website is responding but requires authentication.",
            "availability": "responding_restricted",
            "retryable": False,
        }
    if status == 403:
        return {
            "code": "HTTP_403_FORBIDDEN",
            "category": "http",
            "message": (
                "The website is responding but refused this request "
                "(HTTP 403); this is not proof of downtime."
            ),
            "availability": "responding_restricted",
            "retryable": False,
        }
    if status in (404, 410):
        return {
            "code": "HTTP_{}_NOT_FOUND".format(status),
            "category": "http",
            "message": (
                "The server responded, but the requested page was not found."
            ),
            "availability": "responding_not_found",
            "retryable": False,
        }
    if status == 429:
        message = "The website is rate limiting requests (HTTP 429)."
        if retry_after:
            message += " Retry-After: {}.".format(
                _sanitize_detail(retry_after, 80)
            )
        return {
            "code": "HTTP_429_RATE_LIMITED",
            "category": "http",
            "message": message,
            "availability": "responding_rate_limited",
            "retryable": False,
            "retry_after": _sanitize_detail(retry_after, 80),
        }
    if 500 <= status <= 599:
        return {
            "code": "HTTP_{}_SERVER_ERROR".format(status),
            "category": "http",
            "message": "The server responded with an HTTP {} error.".format(status),
            "availability": "responding_server_error",
            "retryable": False,
        }
    if 400 <= status <= 499:
        return {
            "code": "HTTP_{}_CLIENT_ERROR".format(status),
            "category": "http",
            "message": "The server responded with an HTTP {} error.".format(status),
            "availability": "responding_client_error",
            "retryable": False,
        }
    return {
        "code": "HTTP_{}_UNEXPECTED".format(status),
        "category": "http",
        "message": "The server returned an unexpected HTTP status.",
        "availability": "responding",
        "retryable": False,
    }


class _TitleParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self._in_title = False
        self.title_parts: list[str] = []

    def handle_starttag(self, tag: str, attrs: list) -> None:
        if tag.lower() == "title":
            self._in_title = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)


def _page_title(body: bytes, content_type: str) -> str:
    if not body or "html" not in (content_type or "").lower():
        return ""
    parser = _TitleParser()
    try:
        parser.feed(body[:262144].decode("utf-8", errors="ignore"))
    except Exception:
        return ""
    return _sanitize_detail(" ".join(parser.title_parts), 200)


def _safe_headers(headers: Any) -> dict[str, str]:
    result: dict[str, str] = {}
    if not headers:
        return result
    lowered = {str(key).lower(): value for key, value in dict(headers).items()}
    for name in SAFE_RESPONSE_HEADERS:
        value = lowered.get(name.lower())
        if value is not None:
            result[name] = _sanitize_detail(value, 300)
    return result


def _certificate_summary(cert: Optional[dict]) -> dict[str, Any]:
    if not cert:
        return {}
    def names(key: str) -> list[str]:
        values: list[str] = []
        for group in cert.get(key, ()) or ():
            for item in group or ():
                if isinstance(item, (tuple, list)) and len(item) >= 2:
                    values.append("{}={}".format(item[0], item[1]))
        return values

    not_after = str(cert.get("notAfter") or "")
    expires_at = ""
    days_remaining: Optional[int] = None
    if not_after:
        try:
            parsed = datetime.strptime(
                not_after, "%b %d %H:%M:%S %Y %Z"
            ).replace(tzinfo=timezone.utc)
            expires_at = parsed.strftime("%Y-%m-%d %H:%M:%S UTC")
            days_remaining = int(
                (parsed - datetime.now(timezone.utc)).total_seconds() // 86400
            )
        except ValueError:
            expires_at = not_after
    san = [
        str(value)
        for kind, value in cert.get("subjectAltName", ()) or ()
        if kind in ("DNS", "IP Address")
    ]
    return {
        "subject": names("subject"),
        "issuer": names("issuer"),
        "serial_number": str(cert.get("serialNumber") or ""),
        "not_before": str(cert.get("notBefore") or ""),
        "not_after": not_after,
        "expires_at": expires_at,
        "days_remaining": days_remaining,
        "subject_alt_names": san[:50],
        "expiry_warning": bool(
            days_remaining is not None and days_remaining <= 30
        ),
    }


def _address_family(ip_text: str) -> str:
    try:
        return "IPv{}".format(ipaddress.ip_address(ip_text).version)
    except ValueError:
        return "unknown"


def _probe_tcp_tls(
    host: str,
    ip_text: str,
    port: int,
    scheme: str,
    options: AvailabilityOptions,
) -> dict[str, Any]:
    """Probe one validated address; TLS verification always stays on."""
    result: dict[str, Any] = {
        "address": ip_text,
        "family": _address_family(ip_text),
        "port": port,
        "tcp": {"status": "not_tested", "response_time_ms": None, "error": None},
        "tls": {
            "status": "not_applicable" if scheme != "https" else "not_tested",
            "response_time_ms": None,
            "version": "",
            "cipher": "",
            "certificate": {},
            "error": None,
        },
    }
    raw_socket = None
    tls_socket = None
    started = time.perf_counter()
    try:
        raw_socket = socket.create_connection(
            (ip_text, port), timeout=options.tcp_timeout
        )
        result["tcp"] = {
            "status": "success",
            "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
            "error": None,
        }
        if scheme != "https":
            return result
        raw_socket.settimeout(options.tls_timeout)
        # Same resolved CA bundle as the HTTP session (passive,
        # baseline and active checks): one trust store for every
        # Option 17 stage, with hostname verification on.  A
        # missing bundle raises CABundleError, classified below as
        # TLS_CA_BUNDLE_MISSING -- never an unverified fallback.
        context, bundle_info = create_verified_tls_context(
            options.ca_bundle
        )
        result["tls"]["ca_bundle_source"] = bundle_info.source
        result["tls"]["ca_bundle_path"] = bundle_info.path
        try:
            context.set_alpn_protocols(["http/1.1"])
        except (NotImplementedError, ssl.SSLError):
            pass
        tls_started = time.perf_counter()
        tls_socket = context.wrap_socket(raw_socket, server_hostname=host)
        raw_socket = None
        cipher = tls_socket.cipher() or ()
        result["tls"] = {
            "status": "success",
            "response_time_ms": round(
                (time.perf_counter() - tls_started) * 1000, 2
            ),
            "version": tls_socket.version() or "",
            "cipher": str(cipher[0]) if cipher else "",
            "certificate": _certificate_summary(tls_socket.getpeercert()),
            "error": None,
            "ca_bundle_source": result["tls"].get("ca_bundle_source", ""),
            "ca_bundle_path": result["tls"].get("ca_bundle_path", ""),
        }
        return result
    except Exception as exc:
        if result["tcp"]["status"] != "success":
            result["tcp"] = {
                "status": "failed",
                "response_time_ms": round(
                    (time.perf_counter() - started) * 1000, 2
                ),
                "error": classify_network_error(exc, "tcp"),
            }
        else:
            result["tls"] = {
                "status": "failed",
                "response_time_ms": None,
                "version": "",
                "cipher": "",
                "certificate": {},
                "error": classify_network_error(exc, "tls"),
                "ca_bundle_source": result["tls"].get(
                    "ca_bundle_source", ""
                ),
                "ca_bundle_path": result["tls"].get("ca_bundle_path", ""),
            }
        logger.info(
            "Availability %s probe failed for %s:%s (%s)",
            scheme,
            host,
            port,
            type(exc).__name__,
        )
        return result
    finally:
        for sock in (tls_socket, raw_socket):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass


def _http_probe(
    session: Any,
    url: str,
    options: AvailabilityOptions,
    fetcher: Callable[..., Any],
) -> dict[str, Any]:
    """One GET with manual, bounded redirect tracking."""
    current_url = url
    visited = {current_url}
    chain: list[dict[str, Any]] = []
    started = time.perf_counter()
    attempts = 0
    while True:
        attempts += 1
        hop_started = time.perf_counter()
        try:
            response = fetcher(
                session,
                current_url,
                timeout=options.http_timeout,
                allow_private=options.allow_private,
                follow_redirects=False,
            )
        except Exception as exc:
            error = classify_network_error(exc, "http")
            if error.get("retryable") and attempts <= options.retries:
                time.sleep(min(0.5 * attempts, 1.0))
                continue
            return {
                "status": "failed",
                "status_code": None,
                "reason": "",
                "final_url": current_url,
                "response_time_ms": round(
                    (time.perf_counter() - started) * 1000, 2
                ),
                "attempts": attempts,
                "redirects": chain,
                "headers": {},
                "content_type": "",
                "content_length": None,
                "body_bytes_received": 0,
                "title": "",
                "classification": {
                    "code": error["code"],
                    "category": error["category"],
                    "message": error["message"],
                    "availability": "unreachable",
                    "retryable": error["retryable"],
                },
                "error": error,
            }
        status = int(getattr(response, "status_code", 0) or 0)
        headers = dict(getattr(response, "headers", {}) or {})
        body = getattr(response, "content", b"") or b""
        safe_headers = _safe_headers(headers)
        content_type = safe_headers.get("Content-Type", "")
        location = headers.get("Location") or headers.get("location") or ""
        hop = {
            "url": current_url,
            "status_code": status,
            "response_time_ms": round(
                (time.perf_counter() - hop_started) * 1000, 2
            ),
            "location": _sanitize_detail(location, 500),
        }
        chain.append(hop)
        if status in REDIRECT_STATUSES and location:
            destination = urljoin(current_url, str(location).strip())
            normalized_destination, destination_error = (
                normalize_availability_target(destination)
            )
            if destination_error or not normalized_destination:
                error = destination_error or _error(
                    "REDIRECT_BLOCKED",
                    "redirect",
                    "The redirect destination is invalid.",
                )
                return _http_failure_result(
                    current_url, chain, started, attempts, error, status
                )
            if normalized_destination in visited:
                error = _error(
                    "REDIRECT_LOOP",
                    "redirect",
                    "A redirect loop was detected.",
                    normalized_destination,
                )
                return _http_failure_result(
                    current_url, chain, started, attempts, error, status
                )
            if len(chain) > options.max_redirects:
                error = _error(
                    "TOO_MANY_REDIRECTS",
                    "redirect",
                    "The redirect chain exceeded {} hops.".format(
                        options.max_redirects
                    ),
                )
                return _http_failure_result(
                    current_url, chain, started, attempts, error, status
                )
            # safe_fetch revalidates DNS/SSRF/scope on the next hop.
            visited.add(normalized_destination)
            current_url = normalized_destination
            continue
        classification = classify_http_status(status, headers)
        content_length: Optional[int] = None
        raw_length = safe_headers.get("Content-Length")
        if raw_length:
            try:
                content_length = int(raw_length)
            except ValueError:
                content_length = None
        return {
            "status": "success" if 200 <= status <= 299 else "responding",
            "status_code": status,
            "reason": _sanitize_detail(getattr(response, "reason", ""), 120),
            "final_url": current_url,
            "response_time_ms": round(
                (time.perf_counter() - started) * 1000, 2
            ),
            "attempts": attempts,
            "redirects": chain,
            "headers": safe_headers,
            "content_type": content_type,
            "content_length": content_length,
            "body_bytes_received": len(body),
            "body_truncated": bool(
                getattr(response, "isf_body_truncated", False)
            ),
            "title": _page_title(body, content_type),
            "classification": classification,
            "error": None
            if 200 <= status <= 399
            else _error(
                classification["code"],
                classification["category"],
                classification["message"],
                "HTTP {}".format(status),
            ),
        }


def _http_failure_result(
    final_url: str,
    chain: list,
    started: float,
    attempts: int,
    error: dict,
    status: Optional[int] = None,
) -> dict[str, Any]:
    return {
        "status": "failed",
        "status_code": status,
        "reason": "",
        "final_url": final_url,
        "response_time_ms": round((time.perf_counter() - started) * 1000, 2),
        "attempts": attempts,
        "redirects": chain,
        "headers": {},
        "content_type": "",
        "content_length": None,
        "body_bytes_received": 0,
        "title": "",
        "classification": {
            "code": error["code"],
            "category": error["category"],
            "message": error["message"],
            "availability": "unreachable",
            "retryable": error.get("retryable", False),
        },
        "error": error,
    }


def _alternate_scheme_url(url: str) -> Optional[str]:
    parsed = urlparse(url)
    if parsed.port is not None:
        return None
    alternate = "http" if parsed.scheme == "https" else "https"
    return urlunparse(
        (alternate, parsed.netloc, parsed.path or "/", "", parsed.query, "")
    )


def analyze_website_availability(
    raw_target: Any,
    *,
    session: Any = None,
    options: Optional[AvailabilityOptions] = None,
    fetcher: Optional[Callable[..., Any]] = None,
) -> dict[str, Any]:
    """Run the complete DNS -> TCP -> TLS -> HTTP diagnostic workflow."""
    opts = (options or AvailabilityOptions()).normalized()
    started = time.perf_counter()
    report: dict[str, Any] = {
        "timestamp": _utc_now(),
        "target_input": _sanitize_detail(raw_target, 500),
        "target_url": "",
        "normalized_url": "",
        "scheme": "",
        "host": "",
        "port": None,
        "authorization_confirmed": True,
        "timeouts": {
            "dns_seconds": opts.dns_timeout,
            "tcp_seconds": opts.tcp_timeout,
            "tls_seconds": opts.tls_timeout,
            "http_seconds": opts.http_timeout,
            "retries": opts.retries,
            "max_redirects": opts.max_redirects,
        },
        "dns": {
            "status": "not_tested",
            "response_time_ms": None,
            "records": {"A": [], "AAAA": []},
            "addresses": [],
            "ipv4": [],
            "ipv6": [],
            "error": None,
        },
        "connections": [],
        "tcp": {"status": "not_tested", "error": None},
        "tls": {"status": "not_tested", "error": None, "certificate": {}},
        "http": {
            "status": "not_tested",
            "status_code": None,
            "final_url": "",
            "response_time_ms": None,
            "redirects": [],
            "headers": {},
            "content_type": "",
            "classification": {},
            "error": None,
        },
        "alternate_scheme": {"status": "not_tested"},
        "errors": [],
        "warnings": [],
        "verdict": "INCONCLUSIVE",
        "availability": "inconclusive",
        "assessment": "",
        "total_time_ms": None,
    }

    url, url_error = normalize_availability_target(raw_target)
    if url_error or not url:
        report["errors"].append(url_error)
        report["verdict"] = "INVALID URL"
        report["availability"] = "invalid"
        report["assessment"] = url_error["message"] if url_error else "Invalid URL."
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        return report

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower().rstrip(".")
    scheme = parsed.scheme.lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    report.update(
        {
            "target_url": url,
            "normalized_url": url,
            "scheme": scheme,
            "host": host,
            "port": port,
        }
    )

    try:
        enforce_scope_url(url)
    except Exception as exc:
        error = classify_network_error(exc, "policy")
        report["errors"].append(error)
        report["verdict"] = "BLOCKED BY SCOPE"
        report["availability"] = "blocked"
        report["assessment"] = error["message"]
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        return report

    # DNS / address validation.  A literal IP needs no resolver call.
    dns_started = time.perf_counter()
    literal_ip: Optional[str] = None
    try:
        literal_ip = str(ipaddress.ip_address(host))
    except ValueError:
        literal_ip = None
    if literal_ip:
        addresses = [literal_ip]
        dns_error_text = ""
        report["dns"]["status"] = "success"
        report["dns"]["method"] = "IP literal"
    else:
        addresses, dns_error_text = resolve_hostname_detailed(
            host, timeout=opts.dns_timeout
        )
        report["dns"]["method"] = "system resolver (A/AAAA)"
        report["dns"]["status"] = "success" if addresses else "failed"
    report["dns"]["response_time_ms"] = round(
        (time.perf_counter() - dns_started) * 1000, 2
    )

    clean_addresses: list[str] = []
    for address in addresses or []:
        try:
            parsed_ip = ipaddress.ip_address(str(address))
        except ValueError:
            continue
        if parsed_ip.version == 6 and parsed_ip.ipv4_mapped is not None:
            address_text = str(parsed_ip.ipv4_mapped)
        else:
            address_text = str(parsed_ip)
        if address_text not in clean_addresses:
            clean_addresses.append(address_text)
    ipv4 = [ip for ip in clean_addresses if _address_family(ip) == "IPv4"]
    ipv6 = [ip for ip in clean_addresses if _address_family(ip) == "IPv6"]
    report["dns"].update(
        {
            "records": {"A": ipv4, "AAAA": ipv6},
            "addresses": clean_addresses,
            "ipv4": ipv4,
            "ipv6": ipv6,
        }
    )
    if not clean_addresses:
        error = _error(
            "DNS_RESOLUTION_FAILED",
            "dns",
            "DNS resolution failed; the hostname could not be resolved.",
            dns_error_text,
        )
        report["dns"]["error"] = error
        report["errors"].append(error)
        report["verdict"] = "DNS FAILURE"
        report["availability"] = "unreachable_dns"
        report["assessment"] = (
            "The hostname could not be resolved, so TCP, TLS and HTTP "
            "were not tested. This is a DNS failure, not proof that the "
            "web server itself is down."
        )
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        return report

    non_public = [ip for ip in clean_addresses if not is_public_ip(ip)]
    if non_public and not opts.allow_private:
        error = _error(
            "SSRF_POLICY_BLOCKED",
            "policy",
            "The hostname resolves to a non-public address, so ISF "
            "blocked the connection.",
            ", ".join(non_public),
        )
        report["dns"]["status"] = "blocked"
        report["dns"]["error"] = error
        report["errors"].append(error)
        report["verdict"] = "BLOCKED BY SSRF PROTECTION"
        report["availability"] = "blocked"
        report["assessment"] = error["message"]
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        return report

    # One address per family is enough to prove IPv4/IPv6 connectivity
    # without turning the check into a port scan.
    probe_addresses: list[str] = []
    if ipv4:
        probe_addresses.append(ipv4[0])
    if ipv6:
        probe_addresses.append(ipv6[0])
    if not probe_addresses:
        probe_addresses = clean_addresses[:1]
    connections = [
        _probe_tcp_tls(host, address, port, scheme, opts)
        for address in probe_addresses
    ]
    report["connections"] = connections
    tcp_success = [item for item in connections if item["tcp"]["status"] == "success"]
    tcp_errors = [
        item["tcp"]["error"] for item in connections if item["tcp"].get("error")
    ]
    report["tcp"] = {
        "status": "success" if tcp_success else "failed",
        "tested_addresses": probe_addresses,
        "successful_addresses": [item["address"] for item in tcp_success],
        "ipv4_status": _family_status(connections, "IPv4", "tcp"),
        "ipv6_status": _family_status(connections, "IPv6", "tcp"),
        "error": None if tcp_success else (tcp_errors[0] if tcp_errors else None),
    }
    if scheme == "https":
        tls_success = [
            item for item in connections if item["tls"]["status"] == "success"
        ]
        tls_errors = [
            item["tls"]["error"]
            for item in connections
            if item["tls"].get("error")
        ]
        chosen_tls = tls_success[0]["tls"] if tls_success else {}
        report["tls"] = {
            "status": "success" if tls_success else "failed",
            "version": chosen_tls.get("version", ""),
            "cipher": chosen_tls.get("cipher", ""),
            "certificate": chosen_tls.get("certificate", {}),
            "successful_addresses": [
                item["address"] for item in tls_success
            ],
            "ipv4_status": _family_status(connections, "IPv4", "tls"),
            "ipv6_status": _family_status(connections, "IPv6", "tls"),
            "error": None
            if tls_success
            else (tls_errors[0] if tls_errors else None),
            "ca_bundle_source": (
                chosen_tls.get("ca_bundle_source", "")
                or next(
                    (
                        item["tls"].get("ca_bundle_source", "")
                        for item in connections
                        if item["tls"].get("ca_bundle_source")
                    ),
                    "",
                )
            ),
            "ca_bundle_path": (
                chosen_tls.get("ca_bundle_path", "")
                or next(
                    (
                        item["tls"].get("ca_bundle_path", "")
                        for item in connections
                        if item["tls"].get("ca_bundle_path")
                    ),
                    "",
                )
            ),
        }
        certificate = report["tls"].get("certificate") or {}
        if certificate.get("expiry_warning"):
            report["warnings"].append(
                "The TLS certificate expires in {} day(s).".format(
                    certificate.get("days_remaining")
                )
            )
    else:
        report["tls"] = {
            "status": "not_applicable",
            "version": "",
            "cipher": "",
            "certificate": {},
            "error": None,
        }

    if not tcp_success:
        error = report["tcp"]["error"] or _error(
            "CONNECTION_FAILED", "tcp", "TCP connection failed."
        )
        report["errors"].append(error)
        report["verdict"] = "TCP CONNECTION FAILED"
        report["availability"] = "unreachable_tcp"
        report["assessment"] = (
            "DNS resolved, but no tested address accepted a TCP "
            "connection on port {}. {}".format(port, error["message"])
        )
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        return report

    if scheme == "https" and report["tls"]["status"] != "success":
        error = report["tls"]["error"] or _error(
            "TLS_HANDSHAKE_FAILED", "tls", "The TLS handshake failed."
        )
        report["errors"].append(error)
        report["verdict"] = "TLS FAILURE"
        report["availability"] = "unreachable_tls"
        report["assessment"] = (
            "TCP connected, but a verified TLS session could not be "
            "established. {}".format(error["message"])
        )
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        return report

    own_session = session is None
    active_session = session or get_session(timeout=opts.http_timeout, retries=0)
    # Pin the HTTP session to the same CA bundle as the direct TLS
    # probe.  A real requests session with verify=False is
    # re-secured here; test doubles keep their own transport.
    tls_config_error = None
    if isinstance(active_session, requests.Session):
        try:
            bundle_info = configure_session_tls(
                active_session, opts.ca_bundle
            )
            report["tls"]["ca_bundle_source"] = bundle_info.source
            report["tls"]["ca_bundle_path"] = bundle_info.path
        except CABundleError as exc:
            tls_config_error = classify_network_error(exc, "tls")
    if tls_config_error is not None and scheme == "https":
        report["errors"].append(tls_config_error)
        report["tls"]["status"] = "failed"
        report["tls"]["error"] = tls_config_error
        report["verdict"] = "TLS FAILURE"
        report["availability"] = "unreachable_tls"
        report["assessment"] = (
            "A verified TLS session could not be established. {}"
            .format(tls_config_error["message"])
        )
        report["total_time_ms"] = round(
            (time.perf_counter() - started) * 1000, 2
        )
        if own_session:
            try:
                active_session.close()
            except Exception:
                pass
        return report
    if tls_config_error is not None:
        # Plain HTTP can still be diagnosed, but the HTTPS alternate
        # check must not run without a verified trust store.
        report["warnings"].append(tls_config_error["message"])
        opts = AvailabilityOptions(
            dns_timeout=opts.dns_timeout,
            tcp_timeout=opts.tcp_timeout,
            tls_timeout=opts.tls_timeout,
            http_timeout=opts.http_timeout,
            retries=opts.retries,
            max_redirects=opts.max_redirects,
            allow_private=opts.allow_private,
            check_alternate_scheme=False,
            ca_bundle=opts.ca_bundle,
        )
    try:
        http_result = _http_probe(
            active_session, url, opts, fetcher or safe_fetch
        )
        report["http"] = http_result
        if http_result.get("error"):
            report["errors"].append(http_result["error"])
        if opts.check_alternate_scheme:
            alternate_url = _alternate_scheme_url(url)
            if alternate_url:
                alternate = _http_probe(
                    active_session,
                    alternate_url,
                    opts,
                    fetcher or safe_fetch,
                )
                report["alternate_scheme"] = {
                    "status": alternate["status"],
                    "url": alternate_url,
                    "status_code": alternate.get("status_code"),
                    "final_url": alternate.get("final_url", ""),
                    "response_time_ms": alternate.get("response_time_ms"),
                    "redirects": alternate.get("redirects", []),
                    "classification": alternate.get("classification", {}),
                    "error": alternate.get("error"),
                }
    finally:
        if own_session:
            try:
                active_session.close()
            except Exception:
                pass

    classification = http_result.get("classification") or {}
    availability = classification.get("availability", "inconclusive")
    report["availability"] = availability
    status_code = http_result.get("status_code")
    if availability == "available":
        report["verdict"] = "AVAILABLE"
        report["assessment"] = (
            "DNS, TCP{} and HTTP succeeded. The website returned HTTP {} "
            "in {} ms.".format(
                ", TLS" if scheme == "https" else "",
                status_code,
                http_result.get("response_time_ms"),
            )
        )
        if http_result.get("body_bytes_received") == 0:
            report["warnings"].append(
                "The successful HTTP response contained no body bytes."
            )
    elif availability.startswith("responding"):
        report["verdict"] = "RESPONDING WITH HTTP {}".format(status_code)
        report["assessment"] = (
            "The server is reachable and responding. {}".format(
                classification.get("message", "")
            )
        )
    elif http_result.get("error"):
        error = http_result["error"]
        report["verdict"] = error["code"].replace("_", " ")
        report["assessment"] = (
            "DNS and TCP{} succeeded, but the HTTP stage failed. {}".format(
                ", TLS" if scheme == "https" else "",
                error["message"],
            )
        )
    else:
        report["verdict"] = "INCONCLUSIVE"
        report["assessment"] = "The website state could not be determined."

    if ipv4 and ipv6:
        v4 = report["tcp"].get("ipv4_status")
        v6 = report["tcp"].get("ipv6_status")
        if v4 != v6:
            report["warnings"].append(
                "IPv4 TCP is {} while IPv6 TCP is {}.".format(v4, v6)
            )
    report["total_time_ms"] = round(
        (time.perf_counter() - started) * 1000, 2
    )
    logger.info(
        "Availability diagnosis for %s finished: %s",
        host,
        report["verdict"],
    )
    return report


def _family_status(connections: list, family: str, stage: str) -> str:
    matching = [item for item in connections if item.get("family") == family]
    if not matching:
        return "not_available"
    return str(matching[0].get(stage, {}).get("status") or "not_tested")


def availability_rows(report: dict[str, Any]) -> list[dict[str, str]]:
    """Label/value rows shared by terminal, JSON, TXT and HTML reports."""
    dns = report.get("dns") or {}
    tcp = report.get("tcp") or {}
    tls = report.get("tls") or {}
    http = report.get("http") or {}
    certificate = tls.get("certificate") or {}
    headers = http.get("headers") or {}
    redirects = http.get("redirects") or []
    redirect_text = " -> ".join(
        "{} (HTTP {})".format(hop.get("url"), hop.get("status_code"))
        for hop in redirects
    ) or "None"
    rows = [
        {"label": "Availability target", "value": str(report.get("target_url") or "-")},
        {"label": "Scan timestamp", "value": str(report.get("timestamp") or "-")},
        {
            "label": "DNS status",
            "value": "{} ({} ms)".format(
                dns.get("status", "not_tested"), dns.get("response_time_ms")
            ),
        },
        {
            "label": "Resolved IPv4",
            "value": ", ".join(dns.get("ipv4") or []) or "None",
        },
        {
            "label": "Resolved IPv6",
            "value": ", ".join(dns.get("ipv6") or []) or "None",
        },
        {
            "label": "TCP status",
            "value": "{}; IPv4={}, IPv6={}".format(
                tcp.get("status", "not_tested"),
                tcp.get("ipv4_status", "not_tested"),
                tcp.get("ipv6_status", "not_tested"),
            ),
        },
        {
            "label": "SSL/TLS status",
            "value": "{} {}".format(
                tls.get("status", "not_tested"), tls.get("version", "")
            ).strip(),
        },
        {
            "label": "Certificate expiry",
            "value": str(certificate.get("expires_at") or "Not available"),
        },
        {
            "label": "TLS CA bundle",
            "value": (
                "{} ({})".format(
                    tls.get("ca_bundle_path"), tls.get("ca_bundle_source")
                )
                if tls.get("ca_bundle_path")
                else "Not available"
            ),
        },
        {
            "label": "HTTP status",
            "value": "{} {}".format(
                http.get("status_code") or "No response",
                http.get("reason") or "",
            ).strip(),
        },
        {
            "label": "HTTP response time",
            "value": "{} ms".format(http.get("response_time_ms"))
            if http.get("response_time_ms") is not None
            else "Not available",
        },
        {"label": "Final URL", "value": str(http.get("final_url") or "-")},
        {"label": "Redirect chain", "value": redirect_text},
        {
            "label": "Content-Type",
            "value": str(http.get("content_type") or "Not disclosed"),
        },
        {
            "label": "Server",
            "value": str(headers.get("Server") or "Not disclosed"),
        },
        {
            "label": "Availability verdict",
            "value": str(report.get("verdict") or "INCONCLUSIVE"),
        },
        {
            "label": "Availability assessment",
            "value": str(report.get("assessment") or "-"),
        },
    ]
    alternate = report.get("alternate_scheme") or {}
    if alternate.get("status") not in (None, "not_tested"):
        rows.insert(
            -2,
            {
                "label": "Alternate scheme",
                "value": "{} -> HTTP {}".format(
                    alternate.get("url"),
                    alternate.get("status_code") or "no response",
                ),
            },
        )
    return rows
