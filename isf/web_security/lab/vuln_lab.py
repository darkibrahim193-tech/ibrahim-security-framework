"""Intentionally vulnerable local lab (127.0.0.1 only).

Implements the routes in INTERFACE.md so the ISF Advanced Web Security
modules can be verified end to end. All data is dummy lab data.
"""

import html
import json
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

HOME_LINKS = [
    ("/search?q=apple", "Search"),
    ("/comment-page", "Comment"),
    ("/dom", "DOM"),
    ("/csrf-page", "CSRF"),
    ("/api/users/1", "API user 1"),
    ("/api/users/2", "API user 2"),
    ("/api/data", "API data"),
    ("/fetch?url=https://example.com/", "Fetch"),
    ("/render?name=Guest", "Render"),
    ("/files?name=readme.txt", "Files"),
    ("/openapi.json", "OpenAPI"),
    ("/graphql", "GraphQL"),
    ("/api/error", "API error"),
    ("/debug", "Debug"),
    ("/.env", "Env"),
    ("/safe-search?q=apple", "Safe search"),
    ("/safe-render?name=Guest", "Safe render"),
    ("/safe-files?name=readme.txt", "Safe files"),
    ("/safe-csrf-page", "Safe CSRF"),
    ("/api/safe/users/1", "Safe API user 1"),
    ("/comments", "Comments"),
    ("/safe-comments", "Safe comments"),
    ("/secure", "Secure"),
]

TEMPLATE_PATTERNS = [
    re.compile(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}"),
    re.compile(r"\$\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),
    re.compile(r"#\{\s*(\d+)\s*\*\s*(\d+)\s*\}"),
    re.compile(r"<%=\s*(\d+)\s*\*\s*(\d+)\s*%>"),
]


def _render_template(value):
    result = value
    for pattern in TEMPLATE_PATTERNS:
        result = pattern.sub(
            lambda m: str(int(m.group(1)) * int(m.group(2))), result
        )
    return result


def _is_traversal(name):
    decoded = name
    for _ in range(3):
        newer = unquote(decoded)
        if newer == decoded:
            break
        decoded = newer
    lowered = decoded.lower()
    if "../" in lowered or "..\\" in lowered:
        return True
    if "\x00" in decoded and "secret" in lowered:
        return True
    return False


class LabHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def parse_request(self):
        """Count every successfully parsed request (thread-safe).

        The self-test's zero-request check for a permission refusal
        reads ``server.request_count``; counting here (once per
        request line, before routing) makes that check real.
        """
        result = super().parse_request()
        if result:
            lock = getattr(self.server, "request_count_lock", None)
            if lock is not None:
                with lock:
                    self.server.request_count = (
                        getattr(self.server, "request_count", 0) + 1)
            else:
                self.server.request_count = (
                    getattr(self.server, "request_count", 0) + 1)
        return result

    # -- plumbing -----------------------------------------------------
    def log_message(self, format, *args):  # noqa: A002 - stdlib name
        pass

    def _send(self, status, body, content_type="text/html; charset=utf-8",
              extra_headers=None, secure=False):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response_only(status)
        if not secure:
            self.send_header("Server", "ISF-Lab/1.0")
            self.send_header("Via", "1.1 lab-proxy")
            self.send_header("X-Cache", "MISS from lab-proxy")
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (extra_headers or []):
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _json(self, status, obj, extra_headers=None):
        self._send(status, json.dumps(obj), "application/json", extra_headers)

    def _cookie_user(self):
        cookie = self.headers.get("Cookie", "") or ""
        match = re.search(r"session=(user\d+)", cookie)
        return match.group(1) if match else None

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return ""
        return self.rfile.read(length).decode("utf-8", "replace")

    # -- methods ------------------------------------------------------
    def do_OPTIONS(self):
        self._send(200, "", "text/plain",
                   [("Allow", "GET, POST, PUT, DELETE, TRACE")])

    def do_PUT(self):
        self._send(405, "method not allowed", "text/plain",
                   [("Allow", "GET, POST, PUT, DELETE, TRACE")])

    do_DELETE = do_PUT
    do_TRACE = do_PUT
    do_HEAD = lambda self: self.do_GET()  # noqa: E731

    def do_POST(self):
        parts = urlsplit(self.path)
        path = parts.path
        body = self._read_body()
        if path == "/comment":
            fields = parse_qs(body)
            comment = (fields.get("comment") or [""])[0]
            with self.server.lock:
                self.server.comments.append(comment)
            self._send(200, "<html><body><h1>Comment stored</h1>"
                            "<a href=\"/comments\">View comments</a>"
                            "</body></html>")
            return
        if path == "/transfer":
            fields = parse_qs(body)
            amount = (fields.get("amount") or [""])[0]
            self._send(200, "<html><body>Transferred amount %s"
                            "</body></html>" % html.escape(amount))
            return
        if path == "/safe-transfer":
            fields = parse_qs(body)
            token = (fields.get("csrf_token") or [""])[0]
            if token != "lab-csrf-token":
                self._send(403, "forbidden", "text/plain")
                return
            amount = (fields.get("amount") or [""])[0]
            self._send(200, "<html><body>Transferred amount %s"
                            "</body></html>" % html.escape(amount))
            return
        if path == "/graphql":
            query = ""
            try:
                payload = json.loads(body or "{}")
                query = str(payload.get("query", ""))
            except ValueError:
                query = body
            if "__schema" in query or "introspection" in query.lower():
                self._json(200, {"data": {"__schema": {
                    "queryType": {"name": "Query"},
                    "types": [{"name": "Query"}, {"name": "User"}],
                }}})
            else:
                self._json(200, {"data": {"ok": True}})
            return
        self._send(404, "not found", "text/plain")

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        params = parse_qs(parts.query, keep_blank_values=True)

        def param(name, default=""):
            values = params.get(name)
            return values[0] if values else default

        if path == "/":
            links = "\n".join(
                '<li><a href="%s">%s</a></li>' % (href, label)
                for href, label in HOME_LINKS
            )
            self._send(
                200,
                "<html><head><title>ISF Lab</title></head><body>"
                "<h1>ISF Advanced Web Security Lab</h1><ul>%s</ul>"
                "</body></html>" % links,
                extra_headers=[("Set-Cookie", "session=lab; Path=/")],
            )
            return

        if path == "/search":
            q = param("q")
            if "sleep(2)" in q.lower():
                time.sleep(2)
                self._send(200, "<html><body><h1>Search</h1>"
                                "<p>apple result</p></body></html>")
                return
            if "' AND '1'='1" in q:
                self._send(200, "<html><body><h1>Search results</h1>"
                                "<p>apple result</p><p>banana result</p>"
                                "</body></html>")
                return
            if "' AND '1'='2" in q:
                self._send(200, "<html><body><h1>Search results</h1>"
                                "<p>no results</p></body></html>")
                return
            if "'" in q:
                self._send(200, "<html><body><h1>Error</h1><p>SQL syntax "
                                "error near '%s'</p></body></html>" % q)
                return
            if q.startswith("apple"):
                self._send(200, "<html><body><h1>Search results</h1>"
                                "<p>apple result</p></body></html>")
                return
            self._send(200, "<html><body><h1>Search results</h1>"
                            "<p>Results for: %s</p></body></html>" % q)
            return

        if path == "/safe-search":
            q = param("q")
            self._send(200, "<html><body><h1>Search results</h1>"
                            "<p>Results for: %s</p><p>apple result</p>"
                            "</body></html>" % html.escape(q))
            return

        if path in ("/comment-page", "/comment"):
            self._send(200, "<html><body><h1>Leave a comment</h1>"
                            "<form action=\"/comment\" method=\"post\">"
                            "<input type=\"text\" name=\"comment\">"
                            "<input type=\"submit\" value=\"Post\">"
                            "</form></body></html>")
            return

        if path == "/comments":
            with self.server.lock:
                items = list(self.server.comments)
            listing = "\n".join("<div class=\"comment\">%s</div>" % c
                                for c in items)
            self._send(200, "<html><body><h1>Comments</h1>%s</body></html>"
                            % listing)
            return

        if path == "/safe-comments":
            with self.server.lock:
                items = list(self.server.comments)
            listing = "\n".join(
                "<div class=\"comment\">%s</div>" % html.escape(c)
                for c in items
            )
            self._send(200, "<html><body><h1>Comments</h1>%s</body></html>"
                            % listing)
            return

        if path == "/dom":
            self._send(200, "<html><body><h1>DOM page</h1>"
                            "<div id=\"out\"></div><script>"
                            "var data = location.hash.substring(1);"
                            "document.getElementById('out').innerHTML = data;"
                            "</script></body></html>")
            return

        if path == "/csrf-page":
            self._send(200, "<html><body><h1>Transfer</h1>"
                            "<form action=\"/transfer\" method=\"post\">"
                            "<input type=\"text\" name=\"amount\">"
                            "<input type=\"submit\" value=\"Send\">"
                            "</form>"
                            "<a href=\"/transfer?amount=10\">Quick transfer</a>"
                            "</body></html>")
            return

        if path == "/transfer":
            amount = param("amount")
            self._send(200, "<html><body>Transferred amount %s"
                            "</body></html>" % html.escape(amount))
            return

        if path == "/safe-csrf-page":
            self._send(
                200,
                "<html><body><h1>Transfer</h1>"
                "<form action=\"/safe-transfer\" method=\"post\">"
                "<input type=\"hidden\" name=\"csrf_token\" "
                "value=\"lab-csrf-token\">"
                "<input type=\"text\" name=\"amount\">"
                "<input type=\"submit\" value=\"Send\">"
                "</form></body></html>",
                extra_headers=[(
                    "Set-Cookie",
                    "session=safe; Path=/; SameSite=Lax; Secure; HttpOnly",
                )],
            )
            return

        match = re.match(r"^/api/users/(\d+)$", path)
        if match:
            uid = int(match.group(1))
            self._json(200, {
                "id": uid,
                "name": "Lab User %d" % uid,
                "email": "user%d@lab.example" % uid,
                "owner": "user%d" % uid,
                "authenticated_as": self._cookie_user(),
            })
            return

        match = re.match(r"^/api/safe/users/(\d+)$", path)
        if match:
            uid = int(match.group(1))
            if self._cookie_user() != "user%d" % uid:
                self._json(403, {"error": "forbidden"})
                return
            self._json(200, {
                "id": uid,
                "name": "Lab User %d" % uid,
                "owner": "user%d" % uid,
                "authenticated_as": self._cookie_user(),
            })
            return

        if path == "/fetch":
            url = param("url")
            if not url:
                self._send(200, "usage: /fetch?url=URL", "text/plain")
                return
            if "canary" in url:
                self._send(200, "fetched: ISF-CANARY-OK", "text/plain")
                return
            self._send(502, "upstream error: internal-host.lab connection "
                            "refused for " + url, "text/plain")
            return

        if path == "/render":
            name = param("name", "Guest")
            self._send(200, "<html><body><h1>Hello %s</h1></body></html>"
                            % _render_template(name))
            return

        if path == "/safe-render":
            name = param("name", "Guest")
            self._send(200, "<html><body><h1>Hello %s</h1></body></html>"
                            % html.escape(name))
            return

        if path == "/files":
            name = param("name")
            if _is_traversal(name):
                self._send(200, "ISF_TRAVERSAL_MARKER harmless lab file",
                           "text/plain")
                return
            if name == "readme.txt":
                self._send(200, "public readme", "text/plain")
                return
            self._send(404, "not found", "text/plain")
            return

        if path == "/safe-files":
            name = param("name")
            if _is_traversal(name):
                self._send(404, "not found", "text/plain")
                return
            base = name.replace("\\", "/").rsplit("/", 1)[-1]
            if base == "readme.txt":
                self._send(200, "public readme", "text/plain")
                return
            self._send(404, "not found", "text/plain")
            return

        if path == "/.env":
            self._send(200, "APP_ENV=lab\nDUMMY_KEY=not-a-real-secret\n",
                       "text/plain")
            return

        if path == "/debug":
            self._send(200, "<html><body><h1>Debug console (lab)</h1>"
                            "<p>stack trace: lab debug page</p>"
                            "</body></html>")
            return

        if path == "/openapi.json":
            self._json(200, {
                "openapi": "3.0.0",
                "info": {"title": "ISF Lab API", "version": "1.0"},
                "paths": {
                    "/api/users/{id}": {"get": {"summary": "Get user"}},
                    "/api/data": {"get": {"summary": "Get data"}},
                },
            })
            return

        if path == "/graphql":
            self._send(200, "<html><body><h1>GraphiQL</h1>"
                            "<p>GraphiQL IDE hint: POST queries to "
                            "/graphql</p></body></html>")
            return

        if path == "/api/error":
            self._send(500,
                       "Traceback (most recent call last):\n"
                       "  File \"lab_app.py\", line 42, in handler\n"
                       "SQL syntax error near 'lab' - stack trace (lab)",
                       "text/plain")
            return

        if path == "/api/data":
            self._json(200, {
                "users": [{
                    "id": 1,
                    "email": "user1@lab.example",
                    "password_hash": "lab-dummy-hash",
                }],
            }, extra_headers=[
                ("Access-Control-Allow-Origin", "*"),
                ("Access-Control-Allow-Credentials", "true"),
            ])
            return

        if path == "/secure":
            self._send(
                200,
                "<html><body><h1>Secure page</h1></body></html>",
                extra_headers=[
                    ("Strict-Transport-Security",
                     "max-age=31536000; includeSubDomains"),
                    ("Content-Security-Policy", "default-src 'self'"),
                    ("X-Content-Type-Options", "nosniff"),
                    ("X-Frame-Options", "DENY"),
                    ("Referrer-Policy", "no-referrer"),
                    ("Permissions-Policy", "geolocation=()"),
                    ("Set-Cookie",
                     "session=secure; Path=/; SameSite=Lax; Secure; HttpOnly"),
                ],
                secure=True,
            )
            return

        self._send(404, "not found", "text/plain")


def make_server(port=0):
    """Start the lab on 127.0.0.1; return (server, base_url)."""
    server = ThreadingHTTPServer(("127.0.0.1", port), LabHandler)
    server.daemon_threads = True
    server.request_count = 0
    server.request_count_lock = threading.Lock()
    server.comments = []
    server.lock = threading.Lock()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    actual_port = server.server_address[1]
    return server, "http://127.0.0.1:%d" % actual_port


if __name__ == "__main__":
    _server, _base_url = make_server(8765)
    print("ISF lab running at %s (Ctrl+C to stop)" % _base_url)
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        _server.shutdown()
