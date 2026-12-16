"""Einstiegspunkt für den Docker-Betrieb.

Startet die Seite als kleinen Dienst:
  - führt den Abruf beim Start sofort aus (damit die Seite nicht leer startet),
  - wiederholt ihn täglich zur konfigurierten Uhrzeit,
  - stellt die erzeugte index.html über HTTP bereit.

Nur die Seite wird ausgeliefert, nie die SQLite-Datei.
"""

import os
import threading
import time
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import config
import db


class _Handler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 – Teil des http.server-Protokolls
        path = os.path.join(config.DATA_DIR, "index.html")
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            self.send_error(404, "noch keine Seite erzeugt")
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass  # Zugriffslog im Container stumm schalten


def _next_run_delay(hour, minute):
    now = datetime.now()
    target = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if target <= now:
        target += timedelta(days=1)
    return (target - now).total_seconds()


def _scheduler_loop():
    import main
    while True:
        time.sleep(_next_run_delay(config.SCHEDULE_HOUR, config.SCHEDULE_MINUTE))
        try:
            main.run()
        except Exception as exc:  # noqa: BLE001 – Dienst soll weiterlaufen
            print(f"Lauf fehlgeschlagen: {exc}")


def serve():
    db.init_db()

    import main
    try:
        main.run()
    except Exception as exc:  # noqa: BLE001 – Seite trotzdem ausliefern
        print(f"Initialer Lauf fehlgeschlagen: {exc}")

    threading.Thread(target=_scheduler_loop, daemon=True).start()

    httpd = ThreadingHTTPServer(("0.0.0.0", config.PORT), _Handler)
    print(f"SecurityFeed läuft auf http://localhost:{config.PORT}")
    httpd.serve_forever()


if __name__ == "__main__":
    serve()
