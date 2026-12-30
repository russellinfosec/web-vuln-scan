"""A deliberately vulnerable local test site, included for safe demos.

Every weakness here is intentional and labelled, the "secrets" are fake
demo values, and the server binds to 127.0.0.1 only. It exists so the
scanner can be tested end to end offline, without touching any real
system. Never deploy this code anywhere reachable.
"""

from __future__ import annotations

import html
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOME_PAGE = """<!doctype html>
<html><head><title>Demo Shop (vulnerable test target)</title></head>
<body>
  <h1>Demo Shop</h1>
  <p>A deliberately vulnerable local site for testing web-vuln-scanner.</p>
  <form action="/search" method="get">
    <label>Search products <input name="q" value=""></label>
    <button type="submit">Search</button>
  </form>
  <ul>
    <li><a href="/product?id=1">Product 1</a></li>
    <li><a href="/about">About</a></li>
    <li><a href="/safe?msg=hello">Safe page (properly encoded)</a></li>
  </ul>
</body></html>
"""

ABOUT_PAGE = """<!doctype html>
<html><head><title>About</title></head>
<body><h1>About the demo shop</h1><p>Nothing to see here.</p>
<a href="/">Home</a></body></html>
"""

# Fake values only — this file is part of the demo, not a real secret.
DEMO_ENV = "APP_ENV=demo\nDEMO_API_KEY=demo-not-a-real-key\nDEMO_DB_PASSWORD=demo-password\n"


class DemoHandler(BaseHTTPRequestHandler):
    """Routes with one intentional weakness each, plus a safe control page."""

    server_version = "DemoTarget/1.0"

    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass  # keep demo output clean

    def _send(self, body: str, status: int = 200, extra_headers: dict | None = None) -> None:
        encoded = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(encoded)))
        # Intentional weakness: a session cookie with no protective flags,
        # and no security headers anywhere on the site.
        self.send_header("Set-Cookie", "session=demo-session-value; Path=/")
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(encoded)

    def do_GET(self) -> None:  # noqa: N802 - http.server naming
        parsed = urlparse(self.path)
        params = {key: values[0] for key, values in parse_qs(parsed.query).items()}
        path = parsed.path

        if path == "/":
            self._send(HOME_PAGE)
        elif path == "/about":
            self._send(ABOUT_PAGE)
        elif path == "/search":
            query = params.get("q", "")
            # Intentional weakness: user input reflected WITHOUT encoding.
            self._send(
                "<!doctype html><html><body>"
                f"<h1>Results for: {query}</h1>"
                "<p>No products matched your search.</p>"
                '<a href="/">Home</a></body></html>'
            )
        elif path == "/product":
            product_id = params.get("id", "")
            if "'" in product_id:
                # Intentional weakness: database errors leak to the user,
                # simulating an unsanitised query. No real database is used.
                self._send(
                    "<!doctype html><html><body><h1>Database error</h1>"
                    "<p>You have an error in your SQL syntax; check the manual "
                    "that corresponds to your MySQL server version.</p>"
                    "</body></html>",
                    status=500,
                )
            else:
                self._send(
                    "<!doctype html><html><body>"
                    f"<h1>Product {html.escape(product_id)}</h1>"
                    "<p>A very fine demo product.</p>"
                    '<a href="/">Home</a></body></html>'
                )
        elif path == "/safe":
            message = params.get("msg", "")
            # Control page: input IS encoded and headers ARE set, so the
            # scanner should report nothing for this parameter.
            self._send(
                "<!doctype html><html><body>"
                f"<h1>You said: {html.escape(message)}</h1>"
                '<a href="/">Home</a></body></html>',
                extra_headers={
                    "Content-Security-Policy": "default-src 'self'",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                },
            )
        elif path == "/.env":
            # Intentional weakness: an exposed environment file (fake values).
            self._send(DEMO_ENV)
        else:
            self._send(
                "<!doctype html><html><body><h1>404 Not Found</h1></body></html>",
                status=404,
            )


def make_server(port: int = 0) -> ThreadingHTTPServer:
    """Create the demo server bound to localhost (port 0 = pick a free one)."""
    return ThreadingHTTPServer(("127.0.0.1", port), DemoHandler)


def serve(port: int = 8765) -> None:
    """Run the demo target until interrupted."""
    server = make_server(port)
    print(f"Vulnerable demo target running at http://127.0.0.1:{port}")
    print("It is deliberately insecure and bound to localhost only. Ctrl+C to stop.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        server.shutdown()
