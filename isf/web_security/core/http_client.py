"""HTTP client built on urllib (standard library only).

Network failures never raise: they return a Response with status 0 and an
``error`` message, so one bad request cannot stop a scan.

Connection pinning: each connection resolves its host exactly
once, validates every resolved address (public only, unless the
operator enabled ``allow_private`` for the configured target), and
connects the socket to a validated address. The Host header, TLS
SNI and certificate hostname check keep the original hostname, so
a DNS answer that changes after validation (rebinding) cannot move
the connection to a different address. Redirect hops are resolved,
validated and pinned the same way, one hop at a time.

Redirect safety: authentication headers are stripped when a redirect
crosses to a different host (or port) or downgrades https -> http, and a
redirect to a private/loopback/link-local address different from the
original host is blocked without sending the request. Response bodies
are capped and every request has a total deadline.
"""

import http.client
import ipaddress
import json
import socket
import math
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from typing import List, Tuple

USER_AGENT = "ISF-Advanced-Web-Security/2.0.2 (DARK IBRAHIM)"

MAX_BODY_BYTES = 5 * 1024 * 1024
# Total wall-clock budget for one request (redirects + body), as a
# multiple of the per-socket timeout.
_DEADLINE_FACTOR = 3.0

AUTH_HEADER_NAMES = frozenset((
    "cookie", "authorization", "proxy-authorization", "x-api-key",
    "api-key", "apikey", "x-auth-token", "auth-token", "x-access-token",
    "access-token", "x-session-token", "session-token", "x-csrf-token",
    "x-xsrf-token",
))
_AUTH_HINTS = ("auth", "token", "api-key", "apikey", "secret", "cookie",
               "session", "password", "credential")


def is_auth_header(name):
    lowered = str(name or "").strip().lower()
    if lowered in AUTH_HEADER_NAMES:
        return True
    return any(hint in lowered for hint in _AUTH_HINTS)


def _finite_positive(value, default):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    if not math.isfinite(number) or number <= 0:
        return default
    return number


def _host_key(url):
    """(hostname, effective port) for a URL, or (hostname, None)."""
    parts = urllib.parse.urlparse(url or "")
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return host, port


def _is_private_host(host):
    """True for literal private/loopback/link-local IPs and localhost."""
    host = str(host or "").strip().lower().rstrip(".")
    if not host:
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return bool(
        address.is_private or address.is_loopback
        or address.is_link_local or address.is_reserved
        or address.is_unspecified or address.is_multicast
    )



def _is_public_address(ip_text):
    """True only for a globally routable address."""
    try:
        address = ipaddress.ip_address(str(ip_text).strip())
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    return bool(address.is_global) and not (
        address.is_private or address.is_loopback
        or address.is_link_local or address.is_reserved
        or address.is_multicast or address.is_unspecified)


def _resolve_addresses(host, port):
    """Resolve ``host`` once; return [(family, sockaddr), ...].

    This is the single resolution a connection is pinned to: the
    caller validates these addresses and the socket connects to
    one of them directly, never re-resolving the name.
    """
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = []
    seen = set()
    for family, _type, _proto, _canon, sockaddr in infos:
        key = (family, sockaddr)
        if key not in seen:
            seen.add(key)
            addresses.append((family, sockaddr))
    return addresses


class _BlockedConnection(Exception):
    """A connection was refused by the address validation."""


def _validated_addresses(host, port, allow_private):
    """Resolve once and validate every address for pinning.

    Literal IPs and localhost are judged directly. For a name, any
    non-public resolved address blocks the connection unless
    ``allow_private`` (a mixed answer is a rebinding signal, never
    a reason to pick the public-looking entry).
    """
    host = str(host or "").strip().rstrip(".")
    if not host:
        raise _BlockedConnection("URL has no host")
    if host.lower() == "localhost" or host.lower().endswith(".localhost"):
        if not allow_private:
            raise _BlockedConnection(
                "host {0!r} is not a public address".format(host))
        return [(socket.AF_INET, ("127.0.0.1", port))]
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not allow_private and not _is_public_address(host):
            raise _BlockedConnection(
                "IP address {0} is not a public address".format(host))
        family = socket.AF_INET6 if literal.version == 6 else socket.AF_INET
        sockaddr = (host, port, 0, 0) if literal.version == 6 else (host, port)
        return [(family, sockaddr)]
    addresses = _resolve_addresses(host, port)
    if not addresses:
        raise _BlockedConnection(
            "host {0!r} resolved to no addresses".format(host))
    if not allow_private:
        bad = [sockaddr[0] for _family, sockaddr in addresses
               if not _is_public_address(sockaddr[0])]
        if bad:
            raise _BlockedConnection(
                "host {0!r} resolves to a non-public address ({1})"
                .format(host, ", ".join(sorted(set(bad)))))
    return addresses


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection pinned to pre-validated addresses.

    ``self.host`` stays the original hostname, so the Host header
    is built from it; only the socket target is the validated IP.
    """

    def __init__(self, host, port=None, timeout=None, addresses=None):
        http.client.HTTPConnection.__init__(
            self, host, port=port, timeout=timeout)
        self._pinned_addresses = list(addresses or [])

    def _connect_pinned(self):
        last_error = None
        for family, sockaddr in self._pinned_addresses:
            sock = socket.socket(family, socket.SOCK_STREAM)
            try:
                sock.settimeout(self.timeout)
                sock.connect(sockaddr)
                return sock
            except OSError as exc:
                last_error = exc
                try:
                    sock.close()
                except OSError:
                    pass
        if last_error is not None:
            raise last_error
        raise _BlockedConnection("no validated address to connect to")

    def connect(self):
        self.sock = self._connect_pinned()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection pinned like HTTP, with original-host TLS.

    SNI and the certificate hostname check use the original
    hostname while the socket connects to the validated IP.
    """

    def __init__(self, host, port=None, timeout=None, context=None,
                 addresses=None):
        http.client.HTTPSConnection.__init__(
            self, host, port=port, timeout=timeout, context=context)
        self._pinned_addresses = list(addresses or [])

    def connect(self):
        # Reuse the pinned raw connect, then wrap with TLS using
        # the original hostname for SNI / certificate checking.
        raw = _PinnedHTTPConnection._connect_pinned(self)
        try:
            self.sock = self._context.wrap_socket(
                raw, server_hostname=self.host)
        except Exception:
            try:
                raw.close()
            except OSError:
                pass
            raise


def _request_host_port(url):
    parts = urllib.parse.urlparse(url or "")
    host = (parts.hostname or "").lower()
    try:
        port = parts.port
    except ValueError:
        port = None
    if port is None:
        port = 443 if parts.scheme.lower() == "https" else 80
    return host, port


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    """urllib handler that resolves, validates and pins per request."""

    def __init__(self, allow_private_for=None):
        urllib.request.HTTPHandler.__init__(self)
        self._allow_private_for = allow_private_for or (lambda url: False)

    def http_open(self, req):
        host, port = _request_host_port(req.full_url)
        addresses = _validated_addresses(
            host, port, bool(self._allow_private_for(req.full_url)))

        def factory(host_arg, timeout=None):
            return _PinnedHTTPConnection(
                host, port=port, timeout=timeout, addresses=addresses)

        return self.do_open(factory, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS variant: pinned socket, original-host SNI/cert check."""

    def __init__(self, context=None, allow_private_for=None):
        urllib.request.HTTPSHandler.__init__(self, context=context)
        self._allow_private_for = allow_private_for or (lambda url: False)

    def https_open(self, req):
        host, port = _request_host_port(req.full_url)
        addresses = _validated_addresses(
            host, port, bool(self._allow_private_for(req.full_url)))

        def factory(host_arg, timeout=None, context=None):
            return _PinnedHTTPSConnection(
                host, port=port, timeout=timeout,
                context=context if context is not None else self._context,
                addresses=addresses)

        return self.do_open(factory, req, context=self._context)


class _BlockedRedirect(Exception):
    pass


@dataclass
class Response:
    url: str = ""
    status: int = 0
    headers: List[Tuple[str, str]] = field(default_factory=list)
    body: str = ""
    elapsed: float = 0.0
    error: str = ""

    @property
    def ok(self):
        # type: () -> bool
        return 200 <= self.status < 400 and not self.error

    def header(self, name):
        # type: (str) -> str
        wanted = str(name or "").lower()
        for key, value in self.headers or []:
            if str(key).lower() == wanted:
                return str(value)
        return ""

    def headers_all(self, name):
        # type: (str) -> List[str]
        wanted = str(name or "").lower()
        return [str(v) for k, v in (self.headers or []) if str(k).lower() == wanted]


class _RedirectHandler(urllib.request.HTTPRedirectHandler):
    """Follow at most 5 redirects, with auth-strip / private-host rules."""

    max_redirections = 5
    max_repeats = 5

    def __init__(self, original_url="", deadline=None):
        urllib.request.HTTPRedirectHandler.__init__(self)
        self._original_key = _host_key(original_url)
        self._deadline = deadline

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if self._deadline is not None and time.time() > self._deadline:
            raise _BlockedRedirect("request deadline exceeded")
        new_req = urllib.request.HTTPRedirectHandler.redirect_request(
            self, req, fp, code, msg, headers, newurl)
        if new_req is None:
            return None
        old_scheme = urllib.parse.urlparse(req.full_url).scheme.lower()
        new_parts = urllib.parse.urlparse(newurl)
        new_scheme = new_parts.scheme.lower()
        new_key = _host_key(newurl)
        # Block redirects into private space away from the original host
        # (a different port on a private host is a different service).
        if new_key != self._original_key and _is_private_host(new_key[0]):
            raise _BlockedRedirect(
                "redirect to private host blocked: {0}".format(new_key[0]))
        cross_host = _host_key(req.full_url) != new_key
        downgrade = old_scheme == "https" and new_scheme == "http"
        if cross_host or downgrade:
            for store in (new_req.headers, new_req.unredirected_hdrs):
                for key in list(store):
                    if is_auth_header(key):
                        del store[key]
        return new_req


class HttpClient(object):
    def __init__(self, config):
        self.config = config
        self.request_count = 0
        self._last_request_at = 0.0
        if getattr(config, "insecure", False):
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        else:
            context = ssl.create_default_context()
        self._ssl_context = context

    def _allow_private_for(self, url):
        """Private addresses only for the configured target host.

        ``allow_private`` is the operator opting in to testing
        their own private target; it never opens private space
        for other hosts (a redirect or a module request to a
        different private host stays blocked at connect time).
        With no configured target, an explicit ``allow_private``
        on a directly constructed client applies as given.
        """
        if not getattr(self.config, "allow_private", False):
            return False
        target = str(getattr(self.config, "target", "") or "")
        if not target:
            return True
        return _host_key(url) == _host_key(target)

    def _opener(self, url, deadline):
        return urllib.request.build_opener(
            # No proxy: a proxy would resolve the name itself and
            # defeat pinning.
            urllib.request.ProxyHandler({}),
            _RedirectHandler(url, deadline=deadline),
            _PinnedHTTPHandler(allow_private_for=self._allow_private_for),
            _PinnedHTTPSHandler(context=self._ssl_context,
                                allow_private_for=self._allow_private_for),
        )

    # -- public API -----------------------------------------------------
    def get(self, url, headers=None, cookie=None, unauthenticated=False):
        return self.request("GET", url, headers=headers, cookie=cookie,
                            unauthenticated=unauthenticated)

    def post(self, url, data=None, headers=None, cookie=None, json_body=None,
             unauthenticated=False):
        return self.request(
            "POST", url, data=data, headers=headers, cookie=cookie,
            json_body=json_body, unauthenticated=unauthenticated,
        )

    def request(self, method, url, data=None, headers=None, cookie=None,
                json_body=None, unauthenticated=False):
        method = str(method or "GET").upper()
        self._respect_delay()
        self.request_count += 1
        started = time.time()
        timeout = _finite_positive(getattr(self.config, "timeout", 10.0), 10.0)
        deadline = started + timeout * _DEADLINE_FACTOR

        merged = {}
        for key, value in (getattr(self.config, "headers", {}) or {}).items():
            merged[str(key)] = str(value)
        for key, value in (headers or {}).items():
            for existing in list(merged):
                if existing.lower() == str(key).lower():
                    del merged[existing]
            merged[str(key)] = str(value)
        if not any(k.lower() == "user-agent" for k in merged):
            merged["User-Agent"] = USER_AGENT
        if not any(k.lower() == "accept" for k in merged):
            merged["Accept"] = "*/*"

        # cookie=None -> configured cookie; cookie="" (or
        # unauthenticated=True) -> no credentials at all: strip the
        # cookie and every configured/per-request auth header.
        if unauthenticated or cookie == "":
            for existing in list(merged):
                if is_auth_header(existing):
                    del merged[existing]
            effective_cookie = ""
        else:
            effective_cookie = (getattr(self.config, "cookie", "")
                                if cookie is None else cookie)
            for existing in list(merged):
                if existing.lower() == "cookie":
                    del merged[existing]
            if effective_cookie:
                merged["Cookie"] = str(effective_cookie)

        body_bytes = None
        if json_body is not None:
            body_bytes = json.dumps(json_body).encode("utf-8")
            if not any(k.lower() == "content-type" for k in merged):
                merged["Content-Type"] = "application/json"
        elif data is not None:
            if isinstance(data, (bytes, bytearray)):
                body_bytes = bytes(data)
            elif isinstance(data, str):
                body_bytes = data.encode("utf-8")
            else:
                body_bytes = urllib.parse.urlencode(data, doseq=True).encode("utf-8")
                if not any(k.lower() == "content-type" for k in merged):
                    merged["Content-Type"] = "application/x-www-form-urlencoded"

        request = urllib.request.Request(
            url, data=body_bytes, headers=merged, method=method,
        )
        try:
            with self._opener(url, deadline).open(
                    request, timeout=timeout) as resp:
                raw, truncated = self._read_capped(resp, deadline)
                return Response(
                    url=resp.geturl() or url,
                    status=int(getattr(resp, "status", 0) or resp.getcode() or 0),
                    headers=[(str(k), str(v)) for k, v in resp.headers.items()],
                    body=self._decode(raw, resp.headers.get("Content-Type", "")),
                    elapsed=time.time() - started,
                    error="response deadline exceeded" if truncated else "",
                )
        except _BlockedConnection as exc:
            return Response(
                url=url, status=0, headers=[], body="",
                elapsed=time.time() - started,
                error="BlockedConnection: {0}".format(exc),
            )
        except _BlockedRedirect as exc:
            return Response(
                url=url, status=0, headers=[], body="",
                elapsed=time.time() - started,
                error="BlockedRedirect: {0}".format(exc),
            )
        except urllib.error.HTTPError as exc:
            # 4xx/5xx (and redirect overflow) are real responses, not errors.
            try:
                raw, _truncated = self._read_capped(exc, deadline)
            except Exception:
                raw = b""
            headers_list = []
            if exc.headers is not None:
                headers_list = [(str(k), str(v)) for k, v in exc.headers.items()]
            final_url = url
            try:
                final_url = exc.geturl() or url
            except Exception:
                pass
            return Response(
                url=final_url,
                status=int(exc.code or 0),
                headers=headers_list,
                body=self._decode(raw, exc.headers.get("Content-Type", "") if exc.headers else ""),
                elapsed=time.time() - started,
            )
        except Exception as exc:  # URLError, timeout, TLS, DNS, bad URL...
            return Response(
                url=url,
                status=0,
                headers=[],
                body="",
                elapsed=time.time() - started,
                error="{0}: {1}".format(type(exc).__name__, exc),
            )
        finally:
            self._last_request_at = time.time()

    # -- helpers --------------------------------------------------------
    def _respect_delay(self):
        try:
            delay = float(getattr(self.config, "delay", 0.0) or 0.0)
        except (TypeError, ValueError):
            delay = 0.0
        if not math.isfinite(delay) or delay < 0:
            delay = 0.0
        if delay > 0 and self._last_request_at:
            wait = delay - (time.time() - self._last_request_at)
            if wait > 0:
                time.sleep(wait)

    @staticmethod
    def _read_capped(stream, deadline):
        """Read at most MAX_BODY_BYTES, stopping at the total deadline.

        Returns (bytes, deadline_exceeded).
        """
        chunks = []
        total = 0
        read = getattr(stream, "read1", None) or stream.read
        while total <= MAX_BODY_BYTES:
            if time.time() > deadline:
                return b"".join(chunks)[:MAX_BODY_BYTES], True
            chunk = read(min(65536, MAX_BODY_BYTES + 1 - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks)[:MAX_BODY_BYTES], False

    @staticmethod
    def _decode(raw, content_type):
        charset = "utf-8"
        for part in str(content_type or "").split(";"):
            part = part.strip()
            if part.lower().startswith("charset="):
                charset = part.split("=", 1)[1].strip().strip('"') or "utf-8"
        try:
            return (raw or b"").decode(charset, errors="replace")
        except (LookupError, UnicodeError):
            return (raw or b"").decode("utf-8", errors="replace")
