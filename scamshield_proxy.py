"""
ScamShield AI single-origin frontend + API reverse proxy.
Serves only the frontend directory and forwards /api/* to FastAPI.
"""
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from pathlib import Path
import logging

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / "frontend"
BACKEND = "http://127.0.0.1:8000"
PROXY_PREFIXES = ("/api", "/docs", "/redoc", "/openapi.json", "/health")

class ScamShieldHandler(SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(FRONTEND), **kwargs)

    def _is_backend_route(self):
        path = urlsplit(self.path).path
        return any(path == prefix or path.startswith(prefix + "/")
                   for prefix in PROXY_PREFIXES)

    def _proxy(self):
        parsed = urlsplit(self.path)
        path = parsed.path
        if path == "/api":
            backend_path = "/"
        elif path.startswith("/api/"):
            backend_path = path[4:]
        else:
            backend_path = path

        target = BACKEND + backend_path
        if parsed.query:
            target += "?" + parsed.query

        length = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(length) if length else None
        headers = {}
        for key, value in self.headers.items():
            if key.lower() not in {
                "host", "connection", "keep-alive", "proxy-authenticate",
                "proxy-authorization", "te", "trailers", "transfer-encoding",
                "upgrade"
            }:
                headers[key] = value

        request = Request(target, data=body, headers=headers, method=self.command)
        try:
            response = urlopen(request, timeout=120)
            status = response.status
            response_headers = response.headers
            payload = response.read()
        except HTTPError as exc:
            status = exc.code
            response_headers = exc.headers
            payload = exc.read()
        except (URLError, TimeoutError, OSError) as exc:
            logging.exception("Backend proxy error")
            payload = b'{"detail":"Backend service is unavailable. Please try again."}'
            self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return

        self.send_response(status)
        excluded = {
            "connection", "keep-alive", "proxy-authenticate",
            "proxy-authorization", "te", "trailers", "transfer-encoding",
            "upgrade", "content-length"
        }
        for key, value in response_headers.items():
            if key.lower() not in excluded:
                self.send_header(key, value)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def do_GET(self):
        if self._is_backend_route():
            return self._proxy()
        return super().do_GET()

    def do_HEAD(self):
        if self._is_backend_route():
            return self._proxy()
        return super().do_HEAD()

    def do_POST(self):
        return self._proxy() if self._is_backend_route() else self.send_error(404)

    def do_PATCH(self):
        return self._proxy() if self._is_backend_route() else self.send_error(404)

    def do_PUT(self):
        return self._proxy() if self._is_backend_route() else self.send_error(404)

    def do_DELETE(self):
        return self._proxy() if self._is_backend_route() else self.send_error(404)

    def do_OPTIONS(self):
        return self._proxy() if self._is_backend_route() else self.send_error(404)

if __name__ == "__main__":
    if not FRONTEND.is_dir():
        raise SystemExit(f"Frontend directory not found: {FRONTEND}")
    server = ThreadingHTTPServer(("127.0.0.1", 8080), ScamShieldHandler)
    print("ScamShield single-origin server: http://127.0.0.1:8080")
    print("Frontend: / | API proxy: /api/* | Swagger: /docs")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\\nStopping single-origin server...")
    finally:
        server.server_close()
