# SecurityFeed

Eine kleine, selbst gehostete Tagesübersicht für IT-Sicherheitsmeldungen.
Kein Server, keine Datenbank-Engine: ein Python-Skript, eine SQLite-Datei und
eine erzeugte HTML-Seite.

Die Seite zeigt morgens das Wichtigste, vorgefiltert nach festen Regeln, mit
Suchfeld und Datumsauswahl (heute / gestern / 7 Tage / alles).

## Einrichtung

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

## Verwendung

```bash
# alles: Quellen abrufen, einordnen, Seite bauen
.venv/bin/python main.py

# nur die Seite aus der vorhandenen Datenbank neu bauen
.venv/bin/python main.py --render

# Beispieldaten anlegen (ohne Netzwerk), um die Seite sofort zu sehen
.venv/bin/python main.py --demo
```

Danach einfach `index.html` im Browser öffnen (Doppelklick genügt – es läuft
kein Server).

Für den täglichen Lauf reicht ein Cron-/Launchd-Eintrag, z. B.:

```cron
30 6 * * *  cd /pfad/zu/SecurityFeed && .venv/bin/python main.py
```

## Als Dienst betreiben (Refresh-Knopf + Zugriff von anderen Geräten)

Für den Zugriff von anderen Geräten und einen „Aktualisieren“-Knopf auf der
Seite läuft SecurityFeed als kleiner Web-Dienst (`serve.py`):

- liefert die Seite aus,
- `GET /status` – letzter erfolgreicher Abruf, läuft gerade?, letzter Fehler,
- `POST /refresh` – stößt einen Abruf im Hintergrund an,
- führt zusätzlich täglich (Standard 06:30) automatisch einen Abruf aus.

Direkt starten:

```bash
.venv/bin/python serve.py      # http://localhost:8000
```

Oder per Docker:

```bash
 docker compose up -d --build
```

Danach erreichbar unter `http://localhost:8000` bzw. von anderen Geräten im
Netz unter `http://<IP-des-Rechners>:8000`. Daten (SQLite + Seite) liegen im
Verzeichnis `data/` und bleiben erhalten. Ausgeliefert wird nur die Seite,
nie die SQLite-Datei.

Einstellbar über Umgebungsvariablen (siehe `docker-compose.yml`):

| Variable | Bedeutung |
|----------|-----------|
| `SECURITYFEED_PORT` | Port (Standard 8000) |
| `SECURITYFEED_SCHEDULE_HOUR` / `_MINUTE` | täglicher Abruf (Standard 6:30) |
| `SECURITYFEED_USER` / `SECURITYFEED_PASS` | optionaler Basic-Auth-Schutz |
| `NVD_API_KEY` | optionaler NVD-Key |

**Sicherheit beim Deployment:** Im eigenen (W)LAN ist der offene Betrieb meist
okay. Sobald die Seite **aus dem Internet** erreichbar ist, unbedingt
`SECURITYFEED_USER`/`SECURITYFEED_PASS` setzen und über **HTTPS** ausliefern
(z. B. Reverse-Proxy wie Caddy/nginx oder ein Tunnel wie Tailscale/Cloudflare).
Basic Auth über reines HTTP überträgt das Passwort unverschlüsselt.

### Nur einmalig die Seite bauen (ohne Server)

```bash
docker run --rm -v "$PWD/data:/app/data" securityfeed python main.py
```

Dann `data/index.html` im Browser öffnen.

## Wichtig: anpassen

Alles Persönliche steht in `config.py`:

- **`APPLICATIONS`** – eure eigene Anwendungsliste mit Schlagworten. Ein
  Treffer in Titel/Zusammenfassung einer Meldung ergibt „Betrifft uns“.
  Die Beispielwerte ersetzen.
- **`SOURCES`** – die Quellen (CERT-Bund/WID, CISA KEV, Microsoft MSRC,
  AWS Bulletins, heise Security Alerts, BleepingComputer, EPSS). Über das
  optionale Feld `produkt` werden Hersteller-Feeds automatisch als
  „Betrifft uns“ markiert (z. B. Microsoft MSRC → „Betrifft uns: Microsoft“).
  Feed-URLs ändern sich gelegentlich – bei Ausfall erscheint die Quelle oben
  rot, es geht aber nichts verloren.
- **`NVD_API_KEY`** – optional, aber empfohlen. Wird aus der Umgebungsvariable
  `NVD_API_KEY` gelesen (nie in den Code eintragen). Ohne Key ist der
  CVSS-Abruf stark gedrosselt (~6 s pro CVE), mit Key ~10× schneller. Es
  werden nur noch unbekannte Scores geladen, und zwar nur für „akute“ CVE
  (in KEV, hoher EPSS oder betrifft uns).
- **`RETENTION_DAYS`** – Meldungen älter als N Tage werden beim Lauf entfernt
  (Standard 14, `0` = nie aufräumen).
- **`NEW_WINDOW_HOURS`** – als „neu“ gilt, was in den letzten N Stunden
  erstmals abgerufen wurde (Standard 24).

## So funktioniert die Einordnung

| Kategorie | Regel |
|-----------|-------|
| Sofort ansehen | betrifft uns **und** (kritisch **oder** aktiv ausgenutzt) |
| Wichtig | aktiv ausgenutzt **oder** sehr kritisch, auch ohne Treffer bei uns |
| Updates | neu in CISA KEV, Patch/Update erwähnt |
| Rest | alles Weitere (eingeklappt) |

Signale:

- **Aktiv ausgenutzt** → CISA KEV
- **Ausnutzung wahrscheinlich** → EPSS-Score (Schwellwert in `config.py`)
- **Schweregrad** → CVSS (aus Advisory, KEV-Zuordnung oder NVD-Cache)
- **Betrifft uns** → eure Anwendungsliste

Bei jeder Meldung steht der Grund als Badge dabei. Meldungen zur selben CVE
werden zu einer Karte zusammengefasst. Innerhalb eines Abschnitts stehen
**neue** Meldungen oben und tragen ein „neu“-Badge. Der Datumsfilter
(Heute/Gestern/7 Tage/Alles) wirkt strikt – „Heute“ zeigt nur, was heute
datiert ist. Meldungen älter als `RETENTION_DAYS` (Standard 14 Tage) werden
beim Lauf entfernt.

Oben auf der Seite steht für jede Quelle, wann sie zuletzt **erfolgreich**
abgerufen wurde. Schlägt eine Quelle fehl, erscheint sie rot – so sieht ein
ausgefallener Feed nicht wie ein ruhiger Tag aus.

## Struktur

- `config.py` – Anwendungen, Quellen, Schwellenwerte
- `db.py` – SQLite-Schema und Zugriff
- `fetchers.py` – Abruf der Quellen (RSS/Atom, KEV-JSON, EPSS-CSV)
- `enrich.py` – Anreicherung und Einordnung (CVE/KEV/EPSS/CVSS/Anwendungen)
- `render.py` – erzeugt `index.html`
- `main.py` – Einstiegspunkt

## Spätere Idee (noch nicht umgesetzt)

Eine KI-Bewertung als zusätzliche Signalquelle, wenn die festen Regeln nicht
reichen. Dafür ist die Struktur vorbereitet (Gründe sind als Liste gespeichert).