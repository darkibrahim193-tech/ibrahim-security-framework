"""Framework engine: scan profiles and the scope manager (Phase 5).

Two engine-level controls sit above every tool:

* **Scan profiles** (quick / standard / deep / custom JSON) choose
  which check families run inside the host tools and cap requests,
  timeout, rate, parameters and page counts. With no profile the
  Phase 4 behaviour is unchanged, exactly.
* **Scope manager**: the user declares allowed hosts (exact or
  ``*.example.com`` subdomain wildcard), allowed path prefixes,
  excluded paths, a request budget and a rate limit. Enforcement
  lives in the shared fetch layer (``isf.core.utils.safe_fetch`` /
  ``safe_post`` and the pinned socket helper), so an out-of-scope
  URL, host or path -- including a redirect that leaves scope -- is
  refused *before* any DNS or network contact. Scope never replaces
  the authorization gate: both are required for active tools.

The active scope is process-wide (not thread-local) on purpose:
threaded tools must not be able to bypass it. The CLI runs one tool
at a time and API mode serialises scan jobs, so one active scope is
always the right scope.
"""

from __future__ import annotations

import json
import math
import posixpath
import re
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional
from urllib.parse import unquote, urlparse

#: Check families a profile may switch on inside the host tools.
CHECK_FAMILIES = (
    "headers", "api", "csrf", "ssti", "sqli", "xss", "advanced-web",
)

_PROFILE_KEYS = {
    "name", "description", "checks", "max_requests", "timeout",
    "rate_limit_per_sec", "max_params", "crawl_depth", "max_pages",
    "min_delay",
}
_SCOPE_KEYS = {
    "allowed_hosts", "allowed_paths", "excluded_paths",
    "max_requests", "rate_limit_per_sec",
}

_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
_HOST_LABEL_RE = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


class EngineError(ValueError):
    """Invalid profile/scope configuration (clean, user-readable)."""

    code = "ENGINE_CONFIG_INVALID"


class ScopeError(ValueError):
    """A fetch was refused by the scope manager before any contact."""

    code = "SCOPE_BLOCKED"


# ---------------------------------------------------------------------------
# Scan profiles
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class ScanProfile:
    """One scan profile: check families plus engine caps."""

    name: str
    description: str = ""
    checks: tuple[str, ...] = ("headers",)
    max_requests: int = 60
    timeout: int = 10
    rate_limit_per_sec: Optional[float] = None
    max_params: int = 4
    crawl_depth: int = 1
    max_pages: int = 20
    min_delay: float = 0.3

    def has(self, family: str) -> bool:
        return family in self.checks or "advanced-web" in self.checks \
            and family in ("api", "csrf", "ssti", "xss")

    @property
    def advanced_web(self) -> bool:
        """True when any advanced family is switched on."""
        return any(self.has(f) for f in ("api", "csrf", "ssti", "xss"))

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "checks": list(self.checks),
            "max_requests": self.max_requests,
            "timeout": self.timeout,
            "rate_limit_per_sec": self.rate_limit_per_sec,
            "max_params": self.max_params,
            "crawl_depth": self.crawl_depth,
            "max_pages": self.max_pages,
            "min_delay": self.min_delay,
        }


BUILTIN_PROFILES: dict[str, ScanProfile] = {
    "quick": ScanProfile(
        name="quick",
        description="Headers and base checks only, small request budget.",
        checks=("headers",),
        max_requests=20, timeout=5, rate_limit_per_sec=2.0,
        max_params=2, crawl_depth=0, max_pages=5, min_delay=0.5,
    ),
    "standard": ScanProfile(
        name="standard",
        description="Headers, API security, CSRF, SQLi and XSS checks.",
        checks=("headers", "api", "csrf", "sqli", "xss"),
        max_requests=60, timeout=10, rate_limit_per_sec=5.0,
        max_params=4, crawl_depth=1, max_pages=20, min_delay=0.3,
    ),
    "deep": ScanProfile(
        name="deep",
        description="Every check family incl. SSTI and advanced XSS, "
                    "larger budget.",
        checks=("headers", "api", "csrf", "ssti", "sqli", "xss",
                "advanced-web"),
        max_requests=200, timeout=15, rate_limit_per_sec=5.0,
        max_params=10, crawl_depth=2, max_pages=50, min_delay=0.3,
    ),
}


def _int_field(data: dict, key: str, default: int, lo: int, hi: int) -> int:
    value = data.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) \
            or not math.isfinite(float(value)) \
            or int(value) != value:
        raise EngineError(
            "Profile field '{}' must be a whole number.".format(key))
    value = int(value)
    if not lo <= value <= hi:
        raise EngineError(
            "Profile field '{}' must be between {} and {} (got {})."
            .format(key, lo, hi, value))
    return value


def _float_field(data: dict, key: str, default, lo: float, hi: float):
    value = data.get(key, default)
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise EngineError(
            "Field '{}' must be a number.".format(key))
    value = float(value)
    if not math.isfinite(value) or value <= lo:
        raise EngineError(
            "Field '{}' must be a finite number greater than {} "
            "(got {}).".format(key, lo, value))
    # An absurd finite rate is clamped to the documented maximum
    # instead of being honoured (or crashing the run).
    return min(value, hi)


def profile_from_dict(data: Any, default_name: str = "custom") -> ScanProfile:
    """Validate a profile dict (custom JSON) into a ScanProfile."""
    if not isinstance(data, dict):
        raise EngineError("A profile must be a JSON object.")
    unknown = set(data) - _PROFILE_KEYS
    if unknown:
        raise EngineError(
            "Unknown profile field(s): {}. Allowed: {}.".format(
                ", ".join(sorted(unknown)),
                ", ".join(sorted(_PROFILE_KEYS))))
    name = str(data.get("name") or default_name).strip().lower()
    if not _NAME_RE.match(name):
        raise EngineError(
            "Invalid profile name {!r}. Use lowercase letters, digits, "
            "'-' or '_'.".format(name))
    checks_raw = data.get("checks", ["headers"])
    if not isinstance(checks_raw, list) or not checks_raw or \
            not all(isinstance(c, str) for c in checks_raw):
        raise EngineError(
            "Profile 'checks' must be a non-empty list of check "
            "families: {}.".format(", ".join(CHECK_FAMILIES)))
    checks = []
    for check in checks_raw:
        check = check.strip().lower()
        if check not in CHECK_FAMILIES:
            raise EngineError(
                "Unknown check family {!r}. Allowed: {}.".format(
                    check, ", ".join(CHECK_FAMILIES)))
        if check not in checks:
            checks.append(check)
    min_delay = data.get("min_delay", 0.3)
    if isinstance(min_delay, bool) or \
            not isinstance(min_delay, (int, float)) or \
            not math.isfinite(float(min_delay)) or \
            not 0 <= float(min_delay) <= 10:
        raise EngineError(
            "Profile field 'min_delay' must be a number from 0 to 10.")
    return ScanProfile(
        name=name,
        description=str(data.get("description") or "")[:300],
        checks=tuple(checks),
        max_requests=_int_field(data, "max_requests", 60, 1, 10000),
        timeout=_int_field(data, "timeout", 10, 1, 120),
        rate_limit_per_sec=_float_field(
            data, "rate_limit_per_sec", None, 0, 100),
        max_params=_int_field(data, "max_params", 4, 1, 20),
        crawl_depth=_int_field(data, "crawl_depth", 1, 0, 5),
        max_pages=_int_field(data, "max_pages", 20, 1, 1000),
        min_delay=float(min_delay),
    )


MAX_ENGINE_JSON_BYTES = 1024 * 1024  # profile/scope files are tiny


def _load_json_file(path: str, what: str) -> Any:
    try:
        if Path(path).stat().st_size > MAX_ENGINE_JSON_BYTES:
            raise EngineError(
                "{} file {!r} exceeds the 1 MB limit.".format(what, path))
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise EngineError(
            "Could not read {} file {!r}: {}".format(what, path, exc)
        ) from exc
    def _reject_constant(name):
        raise ValueError(
            "non-finite number {!r} is not allowed".format(name))

    try:
        return json.loads(text, parse_constant=_reject_constant)
    except ValueError as exc:
        raise EngineError(
            "{} file {!r} is not valid JSON: {}".format(what, path, exc)
        ) from exc


def resolve_profile(name: Optional[str] = None,
                    profile_file: Optional[str] = None
                    ) -> Optional[ScanProfile]:
    """Resolve --profile / --profile-file to a ScanProfile or None.

    No name and no file means no profile (Phase 4 behaviour). A file
    may hold one profile object, or ``{"profiles": {name: {...}}}``
    where --profile picks one. An unknown name or an invalid file is
    an EngineError -- the caller must not start any scan.
    """
    if profile_file:
        data = _load_json_file(profile_file, "Profile")
        if isinstance(data, dict) and isinstance(
                data.get("profiles"), dict):
            profiles = data["profiles"]
            if not name:
                if len(profiles) != 1:
                    raise EngineError(
                        "Profile file defines {} profiles ({}); pick "
                        "one with --profile NAME.".format(
                            len(profiles),
                            ", ".join(sorted(profiles)) or "none"))
                name = next(iter(profiles))
            if name not in profiles:
                raise EngineError(
                    "Profile {!r} is not defined in {!r}. Defined: {}."
                    .format(name, profile_file,
                            ", ".join(sorted(profiles)) or "none"))
            return profile_from_dict(profiles[name], default_name=name)
        profile = profile_from_dict(data, default_name=name or "custom")
        if name and profile.name != name.lower():
            raise EngineError(
                "Profile file defines {!r}, not {!r}.".format(
                    profile.name, name))
        return profile
    if name:
        key = name.strip().lower()
        if key not in BUILTIN_PROFILES:
            raise EngineError(
                "Unknown profile {!r}. Built-in profiles: {}. "
                "Custom profiles come from --profile-file.".format(
                    name, ", ".join(sorted(BUILTIN_PROFILES))))
        return BUILTIN_PROFILES[key]
    return None


# ---------------------------------------------------------------------------
# Scope manager
# ---------------------------------------------------------------------------

def _validate_host_pattern(pattern: Any) -> str:
    """Validate one allowed-host pattern; returns its canonical form.

    ``example.com`` matches only that host. ``*.example.com`` matches
    subdomains at any depth but NOT the apex ``example.com`` itself
    (list both when both are in scope). IP literals match exactly.
    Schemes, ports, paths and bare ``*`` are refused.
    """
    text = str(pattern or "").strip().lower().rstrip(".")
    if not text or text == "*":
        raise EngineError(
            "Invalid scope host {!r}. Use a host like 'example.com' "
            "or a subdomain wildcard like '*.example.com'.".format(pattern))
    if any(ch in text for ch in "/:?#@ \t\r\n\\"):
        raise EngineError(
            "Invalid scope host {!r}. Hosts only -- no scheme, port "
            "or path.".format(pattern))
    wildcard = text.startswith("*.")
    host = text[2:] if wildcard else text
    if "*" in host:
        raise EngineError(
            "Invalid scope host {!r}. Only a leading '*.' wildcard "
            "is supported.".format(pattern))
    try:
        ascii_host = host.encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        raise EngineError(
            "Invalid scope host {!r}.".format(pattern)) from None
    labels = ascii_host.split(".")
    if len(ascii_host) > 253 or any(
            not _HOST_LABEL_RE.match(label) for label in labels):
        # An IPv6 literal has colons and was refused above; a plain
        # IPv4 literal passes the label rule, which is fine.
        raise EngineError(
            "Invalid scope host {!r}. Use a hostname or IPv4 "
            "address.".format(pattern))
    if wildcard and len(labels) < 2:
        raise EngineError(
            "Invalid scope host {!r}. A wildcard needs a domain, "
            "e.g. '*.example.com'.".format(pattern))
    return ("*." if wildcard else "") + ascii_host


def _validate_path_prefix(path: Any, what: str) -> str:
    text = str(path or "").strip()
    if not text.startswith("/") or any(
            ch in text for ch in "?#\\ \t\r\n") or ".." in text.split("/"):
        raise EngineError(
            "Invalid {} path {!r}. Use an absolute path prefix like "
            "'/app'.".format(what, path))
    cleaned = posixpath.normpath(text)
    return cleaned if cleaned.startswith("/") else "/" + cleaned


@dataclass
class Scope:
    """User-declared scan scope, enforced at the fetch layer.

    Empty ``allowed_hosts`` / ``allowed_paths`` mean "no restriction
    on that axis"; ``excluded_paths`` always wins. ``max_requests``
    is a hard budget across the whole run (redirect hops count);
    ``rate_limit_per_sec`` spaces requests out. The budget/rate
    state lives on the instance, so one Scope object is one run.
    """

    allowed_hosts: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    excluded_paths: tuple[str, ...] = ()
    max_requests: Optional[int] = None
    rate_limit_per_sec: Optional[float] = None
    def __post_init__(self):
        if self.rate_limit_per_sec is not None:
            rate = float(self.rate_limit_per_sec)
            if not math.isfinite(rate) or rate <= 0:
                raise EngineError(
                    "Scope 'rate_limit_per_sec' must be a finite "
                    "positive number.")
            self.rate_limit_per_sec = min(rate, 100.0)
        if self.max_requests is not None:
            if not math.isfinite(float(self.max_requests)):
                raise EngineError(
                    "Scope 'max_requests' must be finite.")

    _count: int = field(default=0, repr=False)
    _next_slot: float = field(default=0.0, repr=False)
    _lock: threading.Lock = field(
        default_factory=threading.Lock, repr=False, compare=False)

    @property
    def requests_made(self) -> int:
        return self._count

    def is_restrictive(self) -> bool:
        return bool(self.allowed_hosts or self.allowed_paths
                    or self.excluded_paths
                    or self.max_requests is not None
                    or self.rate_limit_per_sec is not None)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed_hosts": list(self.allowed_hosts),
            "allowed_paths": list(self.allowed_paths),
            "excluded_paths": list(self.excluded_paths),
            "max_requests": self.max_requests,
            "rate_limit_per_sec": self.rate_limit_per_sec,
        }

    def fresh(self) -> "Scope":
        """A copy with a reset request budget (one per run)."""
        return Scope(self.allowed_hosts, self.allowed_paths,
                     self.excluded_paths, self.max_requests,
                     self.rate_limit_per_sec)

    # -- matching -----------------------------------------------------
    def _host_allowed(self, host: str) -> bool:
        if not self.allowed_hosts:
            return True
        host = (host or "").strip().lower().rstrip(".")
        try:
            host = host.encode("idna").decode("ascii").lower()
        except (UnicodeError, ValueError):
            return False
        for pattern in self.allowed_hosts:
            if pattern.startswith("*."):
                suffix = pattern[1:]  # ".example.com"
                if host.endswith(suffix) and host != pattern[2:]:
                    return True
            elif host == pattern:
                return True
        return False

    @staticmethod
    def _path_matches(path: str, prefix: str) -> bool:
        if prefix == "/":
            return True
        return path == prefix or path.startswith(prefix + "/")

    @staticmethod
    def _normalise_path(raw_path: str) -> str:
        path = raw_path or "/"
        # Decode percent-escapes (twice, for double-encoding) and
        # collapse dot segments, so /app/%2e%2e/admin is judged as
        # /admin, never as an allowed /app path.
        for _ in range(2):
            decoded = unquote(path)
            if decoded == path:
                break
            path = decoded
        path = path.replace("\\", "/")
        if not path.startswith("/"):
            path = "/" + path
        cleaned = posixpath.normpath(path)
        return cleaned if cleaned.startswith("/") else "/" + cleaned

    def check_host(self, host: str) -> Optional[str]:
        """None when the host is in scope, else the refusal reason."""
        if not self._host_allowed(host):
            return ("host {!r} is outside the allowed scope hosts ({})"
                    .format(host, ", ".join(self.allowed_hosts)))
        return None

    def check_url(self, url: str) -> Optional[str]:
        """None when the URL is in scope, else the refusal reason."""
        try:
            parsed = urlparse(url or "")
            host = parsed.hostname or ""
        except ValueError:
            return "URL {!r} could not be parsed".format(url)
        reason = self.check_host(host)
        if reason:
            return reason
        path = self._normalise_path(parsed.path or "/")
        for prefix in self.excluded_paths:
            if self._path_matches(path, prefix):
                return ("path {!r} is in the excluded scope paths ({})"
                        .format(path, ", ".join(self.excluded_paths)))
        if self.allowed_paths and not any(
                self._path_matches(path, prefix)
                for prefix in self.allowed_paths):
            return ("path {!r} is outside the allowed scope paths ({})"
                    .format(path, ", ".join(self.allowed_paths)))
        return None

    # -- enforcement --------------------------------------------------
    def _acquire_slot(self, what: str) -> None:
        """Count one request against budget/rate, or refuse it."""
        wait = 0.0
        with self._lock:
            if self.max_requests is not None and \
                    self._count >= self.max_requests:
                error = ScopeError(
                    "Scope request budget reached ({} requests); {} "
                    "was not sent.".format(self.max_requests, what))
                error.code = "SCOPE_BUDGET_EXCEEDED"
                raise error
            self._count += 1
            if self.rate_limit_per_sec:
                now = time.monotonic()
                start = max(now, self._next_slot)
                self._next_slot = start + 1.0 / self.rate_limit_per_sec
                wait = start - now
        if wait > 0:
            time.sleep(wait)

    def acquire_url(self, url: str) -> None:
        """Refuse (ScopeError) or account for one fetch of ``url``.

        Called by the fetch layer before DNS or any network contact,
        for the first URL and again for every redirect hop.
        """
        reason = self.check_url(url)
        if reason:
            raise ScopeError(
                "Scope blocked: {}. The request was not sent."
                .format(reason))
        self._acquire_slot("the request to {!r}".format(url))

    def acquire_host(self, host: str) -> None:
        """Scope-check + account for one non-HTTP connection."""
        reason = self.check_host(host)
        if reason:
            raise ScopeError(
                "Scope blocked: {}. The connection was not made."
                .format(reason))
        self._acquire_slot("the connection to {!r}".format(host))


def scope_from_dict(data: Any) -> Scope:
    """Validate a scope dict (JSON file / API request) into a Scope."""
    if not isinstance(data, dict):
        raise EngineError("Scope must be a JSON object.")
    if isinstance(data.get("scope"), dict) and len(data) == 1:
        data = data["scope"]
    unknown = set(data) - _SCOPE_KEYS
    if unknown:
        raise EngineError(
            "Unknown scope field(s): {}. Allowed: {}.".format(
                ", ".join(sorted(unknown)),
                ", ".join(sorted(_SCOPE_KEYS))))

    def _list(key: str) -> list:
        value = data.get(key, [])
        if value is None:
            return []
        if isinstance(value, str):
            return [value]
        if not isinstance(value, list) or not all(
                isinstance(v, str) for v in value):
            raise EngineError(
                "Scope field '{}' must be a list of strings.".format(key))
        return value

    max_requests = data.get("max_requests")
    if max_requests is not None:
        if isinstance(max_requests, bool) or not isinstance(
                max_requests, (int, float)) or \
                not math.isfinite(float(max_requests)) or \
                int(max_requests) != max_requests or \
                not 1 <= int(max_requests) <= 100000:
            raise EngineError(
                "Scope 'max_requests' must be a whole number from 1 "
                "to 100000.")
        max_requests = int(max_requests)
    return Scope(
        allowed_hosts=tuple(
            _validate_host_pattern(h) for h in _list("allowed_hosts")),
        allowed_paths=tuple(
            _validate_path_prefix(p, "allowed")
            for p in _list("allowed_paths")),
        excluded_paths=tuple(
            _validate_path_prefix(p, "excluded")
            for p in _list("excluded_paths")),
        max_requests=max_requests,
        rate_limit_per_sec=_float_field(
            data, "rate_limit_per_sec", None, 0, 100),
    )


def resolve_scope(scope_file: Optional[str] = None,
                  hosts: Optional[list] = None,
                  paths: Optional[list] = None,
                  excluded: Optional[list] = None,
                  max_requests: Optional[int] = None,
                  rate_limit_per_sec: Optional[float] = None
                  ) -> Optional[Scope]:
    """Merge --scope-file with CLI scope flags (flags extend the file).

    Returns None when the user declared no scope at all.
    """
    data: dict[str, Any] = {}
    if scope_file:
        loaded = _load_json_file(scope_file, "Scope")
        scope = scope_from_dict(loaded)
        data = scope.to_dict()
    if hosts:
        data["allowed_hosts"] = list(data.get("allowed_hosts") or []) \
            + list(hosts)
    if paths:
        data["allowed_paths"] = list(data.get("allowed_paths") or []) \
            + list(paths)
    if excluded:
        data["excluded_paths"] = list(data.get("excluded_paths") or []) \
            + list(excluded)
    if max_requests is not None:
        data["max_requests"] = max_requests
    if rate_limit_per_sec is not None:
        data["rate_limit_per_sec"] = rate_limit_per_sec
    if not data:
        return None
    scope = scope_from_dict(data)
    return scope if scope.is_restrictive() else None


def effective_scope(profile: Optional[ScanProfile],
                    scope: Optional[Scope]) -> Optional[Scope]:
    """The scope actually enforced for one run.

    A profile's request cap and rate limit apply even without a
    user scope (budget-only scope); when both are present the
    stricter value wins. Returns a fresh Scope (budget reset), or
    None when neither profile nor scope restricts anything.
    """
    if profile is None and scope is None:
        return None
    base = scope.fresh() if scope is not None else Scope()
    if profile is not None:
        caps = [c for c in (base.max_requests, profile.max_requests)
                if c is not None]
        base.max_requests = min(caps) if caps else None
        rates = [r for r in (base.rate_limit_per_sec,
                             profile.rate_limit_per_sec)
                 if r is not None]
        base.rate_limit_per_sec = min(rates) if rates else None
    return base if base.is_restrictive() else None
