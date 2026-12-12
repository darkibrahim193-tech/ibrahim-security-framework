"""Local automation API (Phase 5 API mode), stdlib only.

Security defaults are mandatory, not optional:

* Binds ``127.0.0.1`` only by default. A non-loopback bind needs
  BOTH the explicit allow-remote flag AND a token supplied through
  the ``ISF_API_TOKEN`` environment variable.
* Every endpoint requires the token (``Authorization: Bearer ...``
  or ``X-ISF-Token``). The token comes from the environment or is
  generated and shown to the operator exactly once; it is never
  hardcoded and never written to logs or responses.
* Scan jobs need ``"authorize": true`` for any tool that contacts
  an external target, and the scope manager is enforced exactly as
  on the CLI. Jobs run one at a time (the active scope is
  process-wide), reusing the existing tool functions -- the API
  adds no scanning capability beyond the CLI.
* JSON only, request-size cap, per-client rate limit, clean JSON
  errors with no stack traces, secrets redacted in responses.

Endpoints:
  GET  /health                 service + version
  GET  /tools                  core tool list (60)
  GET  /profiles               built-in scan profiles
  POST /jobs                   start a job {tool, target, authorize,
                               profile?, scope?, options?}
  GET  /jobs/<id>              job status (+ report when done)
  GET  /jobs/<id>/report?format=json|sarif
"""

from __future__ import annotations

import hmac
import io
import ipaddress
import json
import os
import secrets
import threading
import time
import uuid
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Callable, Optional
from urllib.parse import parse_qs, urlparse

from isf import __version__
from isf.core.engine import (BUILTIN_PROFILES, EngineError,
                             effective_scope, resolve_profile,
                             scope_from_dict)
from isf.core.evidence import redact_value
from isf.core.utils import active_scope, is_public_ip

TOKEN_ENV = "ISF_API_TOKEN"
MAX_BODY_BYTES = 64 * 1024
#: Job options the API accepts. File paths, account headers and
#: allow_private are deliberately NOT accepted over HTTP.
_ALLOWED_JOB_OPTIONS = {
    "advanced_web", "max_requests", "max_params", "mode", "ports",
    "top100", "top1000", "banner", "text", "hash", "keyword",
    "length", "http_check", "modules", "probe_post_forms",
    "expected_origin",
}


@dataclass
class ApiConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    token: Optional[str] = None
    allow_remote: bool = False
    max_body_bytes: int = MAX_BODY_BYTES
    rate_limit_per_minute: int = 120
    generated_token: bool = field(default=False, repr=False)

    def resolve_token(self) -> str:
        """Token from env/explicit config, else generate one.

        A non-loopback bind refuses to start without the explicit
        allow-remote flag AND an operator-supplied token (env or
        explicit) -- a generated token is loopback-only.
        """
        env_token = os.environ.get(TOKEN_ENV) or None
        supplied = self.token or env_token
        if not _is_loopback(self.host):
            if not self.allow_remote:
                raise EngineError(
                    "Refusing to bind non-loopback address {!r}. "
                    "Pass --api-allow-remote AND set {} to expose "
                    "the API beyond this machine.".format(
                        self.host, TOKEN_ENV))
            if not supplied:
                raise EngineError(
                    "Refusing remote API bind without a token. Set "
                    "the {} environment variable first.".format(TOKEN_ENV))
        if supplied:
            if len(supplied) < 16:
                raise EngineError(
                    "API token is too short; use at least 16 "
                    "characters.")
            self.token = supplied
            self.generated_token = False
        else:
            self.token = secrets.token_urlsafe(32)
            self.generated_token = True
        return self.token


def _is_loopback(host: str) -> bool:
    text = (host or "").strip().lower()
    if text in ("localhost",):
        return True
    try:
        return ipaddress.ip_address(text).is_loopback
    except ValueError:
        return False


MAX_HANDLER_THREADS = 32
MAX_QUEUED_JOBS = 20
MAX_RETAINED_JOBS = 100


class JobStore:
    """In-memory jobs, executed one at a time by a single worker.

    Bounded (Phase 6 audit): at most ``MAX_QUEUED_JOBS`` waiting
    jobs (further submissions are refused) and at most
    ``MAX_RETAINED_JOBS`` finished jobs kept for report polling,
    so a long-running API cannot grow memory without limit.
    """

    def __init__(self, runner: Callable[..., Any]):
        self._runner = runner
        self._jobs: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._queue: list[str] = []
        self._wake = threading.Event()
        self._worker = threading.Thread(
            target=self._work, name="isf-api-jobs", daemon=True)
        self._worker.start()

    def submit(self, payload: dict[str, Any]) -> str:
        job_id = uuid.uuid4().hex
        with self._lock:
            if len(self._queue) >= MAX_QUEUED_JOBS:
                error = EngineError(
                    "Job queue is full ({} waiting). Try again "
                    "later.".format(MAX_QUEUED_JOBS))
                error.code = "QUEUE_FULL"
                raise error
            finished = [jid for jid, job in self._jobs.items()
                        if job["status"] in ("done", "failed")]
            while len(finished) >= MAX_RETAINED_JOBS:
                self._jobs.pop(finished.pop(0), None)
            self._jobs[job_id] = {
                "id": job_id, "status": "queued",
                "tool": payload.get("tool"),
                "target": payload.get("target"),
                "created_at": int(time.time()),
                "result": None, "error": None, "_payload": payload,
            }
            self._queue.append(job_id)
        self._wake.set()
        return job_id

    def get(self, job_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if job is None:
                return None
            return {k: v for k, v in job.items()
                    if not k.startswith("_")}

    def _work(self) -> None:
        while True:
            self._wake.wait(timeout=1.0)
            with self._lock:
                job_id = self._queue.pop(0) if self._queue else None
                if not self._queue:
                    self._wake.clear()
                job = self._jobs.get(job_id) if job_id else None
                if job is not None:
                    job["status"] = "running"
                    payload = job["_payload"]
            if job is None:
                continue
            try:
                result = self._runner(payload)
                with self._lock:
                    job["status"] = "done"
                    job["result"] = result
            except Exception as exc:  # clean error, never a traceback
                with self._lock:
                    job["status"] = "failed"
                    job["error"] = "{}: {}".format(
                        type(exc).__name__, exc)[:500]


def default_job_runner(payload: dict[str, Any]) -> dict[str, Any]:
    """Run one core tool exactly like the CLI does."""
    from rich.console import Console

    from isf.core import config as config_mod
    from isf.core.report import ToolResult
    from isf.plugins import ToolContext, get_plugin

    plugin = get_plugin(str(payload.get("tool") or ""))
    if plugin is None:
        raise EngineError("Unknown tool {!r}.".format(payload.get("tool")))
    profile = payload.get("_profile")
    scope = payload.get("_scope")
    options = dict(payload.get("options") or {})
    options.setdefault("authorize", True)
    # API jobs are never the operator's own session: no environment
    # cookie fallback (from_api), no session cookies, and private
    # targets stay blocked -- allow_private is CLI-only. Forced,
    # not setdefault, so a crafted payload cannot override them.
    options["from_api"] = True
    options["allow_private"] = False
    options.pop("cookie", None)
    options.pop("second_cookie", None)
    if profile is not None:
        options["profile"] = profile.to_dict()
        options["profile_checks"] = list(profile.checks)
        options.setdefault("advanced_web", profile.advanced_web)
        options.setdefault("advanced_explicit", False)
        options.setdefault("max_requests", profile.max_requests)
        options.setdefault("max_params", profile.max_params)
        options.setdefault("min_delay", profile.min_delay)
    cfg = config_mod.load_config()
    if profile is not None:
        cfg = dict(cfg)
        cfg["timeout"] = profile.timeout
    ctx = ToolContext(
        console=Console(file=io.StringIO(), width=100), config=cfg,
        interactive=False, target=payload.get("target"),
        options=options)
    with active_scope(effective_scope(profile, scope)):
        result = plugin.run(ctx)
    if result is None:
        raise EngineError(
            "Tool {!r} produced no result (check the target and "
            "authorization).".format(plugin.slug))
    if isinstance(result, ToolResult):
        return {"report": result.to_dict(),
                "sarif": json.loads(_render_sarif(result))}
    return {"report": redact_value(result), "sarif": None}


def _render_sarif(result) -> str:
    from isf.core.sarif import render_sarif
    return render_sarif(result, result.prepared_findings())


def _is_private_literal_target(target: str) -> bool:
    """True for a literal private/loopback/metadata target host."""
    text = str(target or "").strip()
    host = urlparse(text).hostname if "://" in text else \
        text.split("/")[0].split(":")[0]
    host = (host or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host in ("localhost", "metadata",
                "metadata.google.internal") or \
            host.endswith(".localhost"):
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False  # hostname: SSRF check resolves it at run time
    return not is_public_ip(host)


def validate_job_payload(data: Any) -> dict[str, Any]:
    """Validate a POST /jobs body; raises EngineError with status."""
    from isf.plugins import get_plugin

    if not isinstance(data, dict):
        raise EngineError("Job body must be a JSON object.")
    unknown = set(data) - {"tool", "target", "authorize", "profile",
                           "scope", "options"}
    if unknown:
        raise EngineError(
            "Unknown job field(s): {}.".format(", ".join(sorted(unknown))))
    tool = str(data.get("tool") or "").strip()
    plugin = get_plugin(tool) if tool else None
    if plugin is None:
        raise EngineError(
            "Unknown tool {!r}. GET /tools lists the core tools."
            .format(tool))
    if plugin.requires_authorization and data.get("authorize") is not True:
        error = EngineError(
            "Tool {!r} contacts an external target; the job must "
            "carry \"authorize\": true to confirm you have "
            "authorization to test it.".format(tool))
        error.code = "AUTHORIZATION_REQUIRED"
        raise error
    profile = None
    if data.get("profile"):
        # Built-in profiles only over HTTP: no local file paths.
        profile = resolve_profile(str(data["profile"]))
    scope = None
    if data.get("scope") is not None:
        scope = scope_from_dict(data["scope"])
    options = data.get("options") or {}
    if not isinstance(options, dict):
        raise EngineError("Job 'options' must be a JSON object.")
    bad_options = set(options) - _ALLOWED_JOB_OPTIONS
    if bad_options:
        raise EngineError(
            "Job option(s) not accepted over the API: {}.".format(
                ", ".join(sorted(bad_options))))
    target = data.get("target")
    if target is not None and not isinstance(target, str):
        raise EngineError("Job 'target' must be a string.")
    # Advanced Web Security tools (42-51) over the API may never
    # target a private/loopback host: allow_private is CLI-only
    # and is forced False for jobs. Literal hosts are refused
    # before queueing; hostnames resolving to non-public
    # addresses are refused by the tool's SSRF check at run time.
    if tool.startswith("adv-") and target and \
            _is_private_literal_target(target):
        error = EngineError(
            "Scope blocked: private/loopback targets are not "
            "allowed over the API. The job was not queued.")
        error.code = "SCOPE_BLOCKED"
        raise error
    # Scope pre-check: an out-of-scope target is refused before the
    # job is even queued (the fetch layer enforces it again).
    if scope is not None and target:
        reason = None
        if "://" in target:
            reason = scope.check_url(target)
        elif scope.allowed_hosts:
            reason = scope.check_host(
                target.split("/")[0].split(":")[0])
        if reason:
            error = EngineError(
                "Scope blocked: {}. The job was not queued."
                .format(reason))
            error.code = "SCOPE_BLOCKED"
            raise error
    return {
        "tool": tool, "target": target,
        "options": options, "_profile": profile, "_scope": scope,
    }


class _RateLimiter:
    def __init__(self, per_minute: int):
        try:
            value = int(per_minute)
        except (TypeError, ValueError, OverflowError):
            value = 120
        self.limit = max(1, min(10000, value))
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, client: str) -> bool:
        now = time.monotonic()
        with self._lock:
            hits = [t for t in self._hits.get(client, [])
                    if now - t < 60.0]
            if len(hits) >= self.limit:
                self._hits[client] = hits
                return False
            hits.append(now)
            self._hits[client] = hits
            if len(self._hits) > 1000:
                # Bound the per-client table (remote mode): drop
                # clients whose window has fully expired.
                self._hits = {
                    key: value for key, value in self._hits.items()
                    if value and now - value[-1] < 60.0}
            return True


class _BoundedThreadingHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer with a hard cap on handler threads.

    Beyond ``MAX_HANDLER_THREADS`` concurrent connections, new
    connections get an immediate 503 instead of spawning
    unbounded threads (slow-loris / connection-flood bound).
    """

    daemon_threads = True

    def __init__(self, *args, **kwargs):
        self._slots = threading.BoundedSemaphore(MAX_HANDLER_THREADS)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            try:
                request.sendall(
                    b"HTTP/1.1 503 Service Unavailable\r\n"
                    b"Content-Length: 0\r\nConnection: close\r\n\r\n")
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def make_server(config: ApiConfig,
                runner: Optional[Callable] = None) -> ThreadingHTTPServer:
    """Build (but do not start) the API server. Validates the bind."""
    token = config.resolve_token()
    store = JobStore(runner or default_job_runner)
    limiter = _RateLimiter(config.rate_limit_per_minute)

    class Handler(BaseHTTPRequestHandler):
        server_version = "ISF-API/{}".format(__version__)
        protocol_version = "HTTP/1.1"
        # A stalled client can hold a handler thread for at most
        # this long (slow-loris bound, Phase 6 audit).
        timeout = 30

        def log_message(self, format, *args):  # never log tokens/bodies
            pass

        # -- helpers --------------------------------------------------
        def _send(self, status: int, payload: Any) -> None:
            body = json.dumps(redact_value(payload), default=str) \
                .encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Content-Type-Options", "nosniff")
            # One request per connection: an error response sent
            # before the request body was read can then never
            # desynchronise a kept-alive connection.
            self.send_header("Connection", "close")
            self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def _error(self, status: int, message: str,
                   code: str = "ERROR") -> None:
            self._send(status, {"error": message, "code": code})

        def _authorized(self) -> bool:
            header = self.headers.get("Authorization") or ""
            presented = ""
            if header.lower().startswith("bearer "):
                presented = header[7:].strip()
            if not presented:
                presented = (self.headers.get("X-ISF-Token") or "").strip()
            # Compare as bytes: compare_digest on str raises
            # TypeError for non-ASCII input, which must be a
            # clean 401, never a crashed handler.
            return bool(presented) and hmac.compare_digest(
                presented.encode("utf-8"), token.encode("utf-8"))

        def _guard(self) -> bool:
            if not limiter.allow(self.client_address[0]):
                self._error(429, "Rate limit reached. Slow down.",
                            "RATE_LIMITED")
                return False
            if not self._authorized():
                self._error(401, "A valid API token is required.",
                            "UNAUTHORIZED")
                return False
            return True

        # -- routes ---------------------------------------------------
        def do_GET(self):
            if not self._guard():
                return
            parsed = urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            try:
                if path == "/health":
                    self._send(200, {"status": "ok", "tool": "ISF",
                                     "version": __version__})
                elif path == "/tools":
                    from isf.plugins import get_plugins
                    self._send(200, {"tools": [
                        {"slug": p.slug, "name": p.name,
                         "category": p.category,
                         "description": p.description,
                         "requires_authorization":
                             p.requires_authorization}
                        for p in get_plugins()]})
                elif path == "/profiles":
                    self._send(200, {"profiles": [
                        p.to_dict()
                        for p in BUILTIN_PROFILES.values()]})
                elif path.startswith("/jobs/"):
                    self._job_get(path, parsed)
                else:
                    self._error(404, "Unknown endpoint.", "NOT_FOUND")
            except Exception:
                self._error(500, "Internal error.", "INTERNAL")

        def _job_get(self, path: str, parsed) -> None:
            parts = path.split("/")
            job = store.get(parts[2]) if len(parts) >= 3 else None
            if job is None:
                self._error(404, "Unknown job.", "NOT_FOUND")
                return
            if len(parts) == 4 and parts[3] == "report":
                if job["status"] != "done":
                    self._error(
                        409, "Job is {}; the report is not ready."
                        .format(job["status"]), "NOT_READY")
                    return
                fmt = (parse_qs(parsed.query).get("format")
                       or ["json"])[0].lower()
                result = job.get("result") or {}
                if fmt == "sarif":
                    if result.get("sarif") is None:
                        self._error(400, "No SARIF report for this job.",
                                    "NO_SARIF")
                        return
                    self._send(200, result["sarif"])
                elif fmt == "json":
                    self._send(200, result.get("report") or {})
                else:
                    self._error(400, "format must be json or sarif.",
                                "BAD_FORMAT")
                return
            public = {k: job[k] for k in
                      ("id", "status", "tool", "target",
                       "created_at", "error")}
            if job["status"] == "done":
                public["report"] = (job.get("result") or {}).get("report")
            self._send(200, public)

        def do_POST(self):
            if not self._guard():
                return
            path = urlparse(self.path).path.rstrip("/") or "/"
            if path != "/jobs":
                self._error(404, "Unknown endpoint.", "NOT_FOUND")
                return
            content_type = (self.headers.get("Content-Type") or "")
            if "application/json" not in content_type.lower():
                self._error(415, "Content-Type must be application/json.",
                            "BAD_CONTENT_TYPE")
                return
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0 or length > config.max_body_bytes:
                self._error(
                    413, "Request body must be 1..{} bytes.".format(
                        config.max_body_bytes), "BODY_TOO_LARGE")
                return
            raw = self.rfile.read(length)
            try:
                data = json.loads(raw.decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                self._error(400, "Body is not valid JSON.", "BAD_JSON")
                return
            try:
                payload = validate_job_payload(data)
            except EngineError as exc:
                status = 403 if getattr(exc, "code", "") in (
                    "AUTHORIZATION_REQUIRED", "SCOPE_BLOCKED") else 400
                self._error(status, str(exc),
                            getattr(exc, "code", "BAD_JOB"))
                return
            except Exception:
                self._error(500, "Internal error.", "INTERNAL")
                return
            try:
                job_id = store.submit(payload)
            except EngineError as exc:
                self._error(429, str(exc),
                            getattr(exc, "code", "QUEUE_FULL"))
                return
            self._send(202, {"id": job_id, "status": "queued"})

        def _method_not_allowed(self):
            if self._guard():
                self._error(405, "Method not allowed.", "METHOD")

        do_PUT = _method_not_allowed
        do_DELETE = _method_not_allowed
        do_PATCH = _method_not_allowed

    server = _BoundedThreadingHTTPServer(
        (config.host, config.port), Handler)
    server.isf_job_store = store  # type: ignore[attr-defined]
    return server


def serve_api(config: ApiConfig) -> int:
    """Serve until Ctrl+C. Prints the generated token exactly once."""
    server = make_server(config)
    host, port = server.server_address[:2]
    print("ISF API listening on http://{}:{} (loopback only unless "
          "remote was explicitly allowed)".format(host, port))
    if config.generated_token:
        print("API token (shown once, store it safely): {}"
              .format(config.token))
    else:
        print("API token: taken from the environment/configuration.")
    print("Press Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nAPI stopped.")
    finally:
        server.server_close()
    return 0
