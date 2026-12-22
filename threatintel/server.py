"""The local dashboard: the React page and a small JSON API, on this computer only (127.0.0.1)."""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .intel import Intel
from .store import Store

DIST = Path(__file__).resolve().parent.parent / "web" / "dist"
MAX_BODY = 64 * 1024


def handler_for(db_path: str):
    class Handler(BaseHTTPRequestHandler):
        def send(self, code, body: bytes, kind: str = "application/json"):
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'"), ("Cache-Control", "no-store")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def json(self, data, code=200):
            self.send(code, json.dumps(data).encode())

        def do_GET(self):  # noqa: N802
            url = urlsplit(self.path)
            qs = {k: v[0] for k, v in parse_qs(url.query).items()}
            if url.path.startswith("/api/"):
                store = Store(db_path)
                try:
                    intel = Intel(store)
                    if url.path == "/api/status":
                        return self.json(intel.status())
                    if url.path == "/api/indicators":
                        return self.json(intel.search(qs.get("q", ""), qs.get("kind", ""), qs.get("band", ""), qs.get("status", "")))
                    if url.path.startswith("/api/indicators/") and url.path.rsplit("/", 1)[1].isdigit():
                        r = intel.get(int(url.path.rsplit("/", 1)[1]))
                        return self.json(r) if r else self.json({"error": "not found"}, 404)
                    return self.json({"error": "not found"}, 404)
                finally:
                    store.close()
            file = (DIST / (url.path.lstrip("/") or "index.html")).resolve()
            if DIST in file.parents and file.is_file():
                return self.send(200, file.read_bytes(), mimetypes.guess_type(file.name)[0] or "application/octet-stream")
            self.send(404, b"Not found", "text/plain")

        def do_POST(self):  # noqa: N802
            # Checking values. The custom header can't be sent by another website's form, so only this page can do it.
            if self.headers.get("X-ThreatIntel") != "1" or self.path != "/api/check":
                return self.json({"error": "forbidden"}, 403)
            n = int(self.headers.get("Content-Length") or 0)
            if n > MAX_BODY:
                return self.json({"error": "too large"}, 413)
            try:
                values = json.loads(self.rfile.read(n) or b"{}").get("values", [])
            except (ValueError, AttributeError):
                return self.json({"error": "bad request"}, 400)
            store = Store(db_path)
            try:
                intel = Intel(store)
                return self.json([intel.check(str(v)) for v in values[:100] if str(v).strip()])
            finally:
                store.close()

        def log_message(self, *args):
            pass
    return Handler


def serve(db_path: str, port: int = 8767) -> None:
    print(f"ThreatIntel dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), handler_for(db_path)).serve_forever()
