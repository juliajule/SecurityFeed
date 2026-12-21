"""Web-Dienst für SecurityFeed.

Liefert die erzeugte Seite aus und erlaubt das Auslösen eines Abrufs:

  GET  /         – die erzeugte index.html
  GET  /status   – JSON: letzter erfolgreicher Abruf, läuft gerade?, letzter Fehler
  POST /refresh  – stößt einen Abruf im Hintergrund an. Verlangt den Header
                   "X-Requested-With: SecurityFeed" (einfacher CSRF-Schutz) und
                   hält einen Mindestabstand ein (Cooldown).

Zusätzlich läuft täglich zur konfigurierten Zeit automatisch ein Abruf.

Sicherheit: Der Dienst verarbeitet keine Benutzereingaben (keine Query-Parameter,
kein Request-Body, kein dateibasierter Pfad aus der Anfrage). Für den
Internet-Betrieb TLS und Zugriffskontrolle über eine WAF/einen Reverse-Proxy
davor setzen; dieser Dienst spricht nur HTTP. Optional app-eigener Basic-Auth
über SECURITYFEED_USER / SECURITYFEED_PASS.
"""

import base64
import hmac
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
_state = {
    "last_fetch": None,
    "running": False,
    "last_error": None,
    "last_refresh_started": None,
}

_SECURITY_HEADERS = (
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
)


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


def _start_update(force=False):
    """Startet einen Abruf im Hintergrund.

    Rückgabe: "started", "running" (läuft schon) oder "cooldown" (zu früh).
    """
    with _lock:
        if _state["running"]:
            return "running"
        if not force and _state["last_refresh_started"]:
            try:
                last = datetime.fromisoformat(_state["last_refresh_started"])
            except (TypeError, ValueError):
                last = None
            if last is not None:
                elapsed = (datetime.now(timezone.utc) - last).total_seconds()
                if elapsed < config.REFRESH_COOLDOWN_SECONDS:
                    return "cooldown"
        _state["running"] = True
        _state["last_refresh_started"] = datetime.now(timezone.utc).isoformat(
            timespec="seconds"
        )
    threading.Thread(target=_do_update, daemon=True).start()
    return "started"


def _next_run_delay(hour, minute):
    now = datetime.now()
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target += timedelta(days=1)
    return (target - now).total_seconds()


def _scheduler_loop():
    while True:
        time.sleep(_next_run_delay(config.SCHEDULE_HOUR, config.SCHEDULE_MINUTE))
        _start_update(force=True)


_LOADING_HTML = """<!DOCTYPE html><html lang="de"><head><meta charset="utf-8">
<meta http-equiv="refresh" content="5"><title>SecurityFeed</title>
<style>body{font-family:ui-rounded,system-ui,sans-serif;background:#fbf7f9;color:#463b42;
display:flex;height:100vh;align-items:center;justify-content:center;margin:0}
.box{text-align:center;background:#fff;padding:36px 44px;border-radius:20px;
box-shadow:0 6px 22px rgba(170,140,155,.15)}</style></head>
<body><div class="box"><h1>SecurityFeed</h1>
<p>Die Seite wird gerade erzeugt …<br>sie lädt automatisch neu.</p></div></body></html>"""


class _Handler(BaseHTTPRequestHandler):
    # Begrenzt die Lebensdauer hängender Verbindungen (Slow-Client-Schutz).
    timeout = 15

    def _authorized(self):
        if not config.AUTH_USER:
            return True
        header = self.headers.get("Authorization", "")
        if header.startswith("Basic "):
            try:
                user, pwd = base64.b64decode(header[6:]).decode("utf-8").split(":", 1)
            except Exception:  # noqa: BLE001 – kaputter Header
                user = pwd = ""
            ok = hmac.compare_digest(
                user.encode("utf-8"), config.AUTH_USER.encode("utf-8")
            ) and hmac.compare_digest(
                pwd.encode("utf-8"), config.AUTH_PASS.encode("utf-8")
            )
            if ok:
                return True
        self.send_response(401)
        self.send_header("WWW-Authenticate", 'Basic realm="SecurityFeed", charset="UTF-8"')
        for key, value in _SECURITY_HEADERS:
            self.send_header(key, value)
        self.end_headers()
        return False

    def _write(self, code, data, ctype):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        for key, value in _SECURITY_HEADERS:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _send(self, code, body, ctype):
        self._write(code, body.encode("utf-8"), ctype)

    def do_GET(self):  # noqa: N802 – Teil des http.server-Protokolls
        if not self._authorized():
            return
        path = urlparse(self.path).path
        if path == "/status":
            with _lock:
                payload = dict(_state)
            self._send(200, json.dumps(payload), "application/json; charset=utf-8")
            return
        # Für alle anderen Pfade wird ausschließlich die feste index.html
        # ausgeliefert – der Anfragepfad wird nie für Dateizugriffe verwendet.
        try:
            with open(os.path.join(config.DATA_DIR, "index.html"), "rb") as f:
                data = f.read()
        except OSError:
            self._send(200, _LOADING_HTML, "text/html; charset=utf-8")
            return
        self._write(200, data, "text/html; charset=utf-8")

    def do_POST(self):  # noqa: N802 – Teil des http.server-Protokolls
        if not self._authorized():
            return
        path = urlparse(self.path).path
        if path == "/refresh":
            # CSRF-Schutz: Header, den HTML-Formulare nicht setzen können.
            if self.headers.get("X-Requested-With") != "SecurityFeed":
                self._send(403, json.dumps({"error": "forbidden"}),
                           "application/json; charset=utf-8")
                return
            status = _start_update()
            code = 429 if status == "cooldown" else 200
            self._send(code, json.dumps({"status": status}),
                       "application/json; charset=utf-8")
            return
        self._send(404, "not found", "text/plain; charset=utf-8")

    def log_message(self, *args):
        pass  # Zugriffslog im Container stumm schalten


def serve():
    db.init_db()
    _start_update(force=True)  # initialer Abruf im Hintergrund
    threading.Thread(target=_scheduler_loop, daemon=True).start()

    httpd = ThreadingHTTPServer((config.HOST, config.PORT), _Handler)
    print(f"SecurityFeed läuft auf {config.HOST}:{config.PORT}")
    httpd.serve_forever()


if __name__ == "__main__":
    serve()
