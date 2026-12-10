"""Local HTTP server (standard library, 127.0.0.1 only)."""
from __future__ import annotations

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from . import config
from .engine import Engine, EngineError

log = logging.getLogger("ransomguard.http")
MAX_BODY = 4096


def make_handler(engine: Engine, port: int):
    hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    origins = {f"http://{h}" for h in hosts}

    class H(BaseHTTPRequestHandler):
        server_version = "RansomGuard"

        def log_message(self, fmt, *a):
            log.debug(fmt, *a)

        def _send(self, code, body: bytes, ctype):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; img-src 'self' data:")
            self.end_headers()
            self.wfile.write(body)

        def _json(self, code, obj):
            self._send(code, json.dumps(obj, default=list).encode(), "application/json; charset=utf-8")

        def _guard(self):
            if (self.headers.get("Host") or "").lower() not in hosts:
                self._json(403, {"error": "Forbidden host header"})
                return False
            return True

        def _run(self, fn):
            try:
                fn()
            except EngineError as e:
                self._json(e.status, {"error": str(e)})
            except Exception:  # noqa: BLE001
                log.exception("Unhandled error")
                self._json(500, {"error": "Internal error. See the console window."})

        def do_GET(self):  # noqa: N802
            if not self._guard():
                return
            path = self.path.split("?", 1)[0]
            if path in ("/", "/index.html"):
                return self._run(lambda: self._send(200, (config.STATIC_DIR / "index.html").read_bytes(), "text/html; charset=utf-8"))
            if path == "/api/state":
                return self._run(lambda: self._json(200, engine.state()))
            self._json(404, {"error": "Not found"})

        def do_POST(self):  # noqa: N802
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                n = -1
            if n < 0 or n > MAX_BODY:
                self.close_connection = True
                return self._json(413, {"error": "Request body too large"})
            raw = self.rfile.read(n) if n else b""
            if not self._guard():
                return
            o = self.headers.get("Origin")
            if (o and o not in origins) or self.headers.get("X-Requested-With") != "ransomguard":
                return self._json(403, {"error": "Cross-site request blocked"})
            path = self.path.split("?", 1)[0]

            def go():
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    raise EngineError("Body must be JSON")
                if not isinstance(body, dict):
                    raise EngineError("Body must be a JSON object")
                if path == "/api/monitor":
                    if body.get("running") is True:
                        if not engine.cfg["folders"]:
                            raise EngineError("Add a folder to protect first.", 409)
                        engine.start()
                    elif body.get("running") is False:
                        engine.stop()
                    else:
                        raise EngineError("'running' must be true or false")
                elif path == "/api/folders":
                    engine.add_folder(body.get("path"))
                    if not engine.running:
                        engine.start()
                elif path == "/api/pick-folder":
                    from .pick import pick_folder_subprocess
                    return self._json(200, {"path": pick_folder_subprocess()})
                elif path == "/api/folders/remove":
                    engine.remove_folder(str(body.get("path", "")))
                elif path == "/api/settings":
                    engine.update_settings(body)
                elif path == "/api/contain":
                    engine.contain(body.get("id"))
                elif path == "/api/restore":
                    iid = body.get("id")
                    if not isinstance(iid, int):
                        raise EngineError("'id' is required")
                    return self._json(200, engine.restore(iid))
                else:
                    return self._json(404, {"error": "Not found"})
                self._json(200, engine.state())
            self._run(go)

    return H


def serve(engine: Engine, port: int = config.DEFAULT_PORT) -> ThreadingHTTPServer:
    srv = ThreadingHTTPServer((config.HOST, port), make_handler(engine, port))
    srv.daemon_threads = True
    return srv
