"""Web-Dienst für SecurityFeed.

Stellt die erzeugte Seite bereit und erlaubt das Auslösen eines Abrufs:

  GET  /         – die erzeugte index.html
  GET  /status   – JSON: letzter erfolgreicher Abruf, läuft gerade?, letzter Fehler
  POST /refresh  – stößt einen Abruf im Hintergrund an (Antwort kommt sofort)

Zusätzlich läuft täglich zur konfigurierten Zeit automatisch ein Abruf.
Optional per HTTP-Basic-Auth geschützt (SECURITYFEED_USER / SECURITYFEED_PASS).
"""

import base64
import json
import os
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

import config
import db

_lock = threading.Lock()
_state = {"last_fetch": None, "running": False, "last_error": None}


def _do_update():
    try:
        import main
        main.run()
        with _lock:
            _state["last_fetch"] = datetime.now(timezone.utc).isoformat(
                timespec="seconds"
            )
            _state["last_error"] = None
    except Exception as exc:  # noqa: BLE001 – Dienst soll weiterlaufen
        with _lock:
            _state["last_error"] = f"{type(exc).__name__}: {exc}"
    finally:
        with _lock:
            _state["running"] = False


def _start_update():
    """Startet einen Abruf im Hintergrund, falls nicht schon einer läuft."""
    with _lock:
        if _state["running"]:
            return False
        _state["running"] = True
    threading.Thread(target=_do_update, daemon=True).start()
    return True


def _next_run_delay(hour, minute):
    now = datetime.now()
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target += timedelta(days=1)
    return (target - now).total_seconds()


def _scheduler_loop():
    while True:
        time.sleep(_next_run_delay(config.SCHEDULE_HOUR, config.SCHEDULE_MINUTE))
        _start_update()


_LOADING_HTML = """<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="5"><title>SecurityFeed</title>
<style>body{font-family:ui-rounded,system-ui,sans-serif;background:#fbf7f9;color:#463b42;
display:flex;height:100vh;align-items:center;justify-content:center;margin:0}
.box{text-align:center;background:#fff;padding:36px 44px;border-radius:20px;
box-shadow:0 6px 22px rgba(170,140,155,.15)}</style></head>
<body><div class="box"><h1>SecurityFeed</h1>
<p>Die Seite wird gerade erzeugt …<br>sie lädt automatisch neu.</p></div></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    def _authorized(self):
        if not config.AUTH_USER:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, pwd = base64.b64decode(header[6:]).decode().split(":", 1)
                if user == config.AUTH_USER and pwd == config.AUTH_PASS:
                    return True
            except Exception:  # noqa: BLE001
                pass
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="SecurityFeed"')
        self.end_headers()
        return False

    def _send(self, code, body, ctype):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):  # noqa: N802 – Teil des http.server-Protokolls
        if not self._authorized():
            return
        path = urlparse(self.path).path
        if path == "/status":
            with _lock:
                payload = dict(_state)
            self._send(200, json.dumps(payload), "application/json; charset=utf-8")
            return
        try:
            with open(os.path.join(config.DATA_DIR, "index.html"), "rb") as f:
                data = f.read()
        except OSError:
            self._send(200, _LOADING_HTML, "text/html; charset=utf-8")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):  # noqa: N802 – Teil des http.server-Protokolls
        if not self._authorized():
            return
        path = urlparse(self.path).path
        if path == "/refresh":
            started = _start_update()
            self._send(200, json.dumps({"started": started}),
                       "application/json; charset=utf-8")
            return
        self._send(404, "not found", "text/plain; charset=utf-8")

    def log_message(self, *args):
        pass  # Zugriffslog im Container stumm schalten


def serve():
    db.init_db()
    _start_update()  # initialer Abruf im Hintergrund
    threading.Thread(target=_scheduler_loop, daemon=True).start()

    httpd = ThreadingHTTPServer(("0.0.0.0", config.PORT), _Handler)
    print(f"SecurityFeed läuft auf Port {config.PORT} (http://<host>:{config.PORT})")
    httpd.serve_forever()


if __name__ == "__main__":
    serve()
