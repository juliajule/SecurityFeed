"""Konfiguration für SecurityFeed.

Hier wird alles angepasst: Quellen, Schwellenwerte und – ganz wichtig –
die Liste eurer eigenen Anwendungen. Der Rest des Programms muss dafür
nicht angefasst werden.
"""

import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Daten und erzeugte Seite können in ein eigenes Verzeichnis (z. B. ein Docker-
# Volume) gelegt werden. Standard: neben dem Code.
DATA_DIR = os.environ.get("SECURITYFEED_DATA_DIR", BASE_DIR)
os.makedirs(DATA_DIR, exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "securityfeed.sqlite")
OUTPUT_HTML = os.path.join(DATA_DIR, "index.html")

# Nur für den Server-/Docker-Betrieb (serve.py) relevant.
# Bind-Adresse: hinter einem Reverse-Proxy auf 127.0.0.1 setzen, damit die
# App nicht direkt aus dem Internet erreichbar ist.
HOST = os.environ.get("SECURITYFEED_HOST", "0.0.0.0")
PORT = int(os.environ.get("SECURITYFEED_PORT", "8000"))
SCHEDULE_HOUR = int(os.environ.get("SECURITYFEED_SCHEDULE_HOUR", "6"))
SCHEDULE_MINUTE = int(os.environ.get("SECURITYFEED_SCHEDULE_MINUTE", "30"))

# Optionaler HTTP-Basic-Auth-Schutz für den Web-Dienst (leer = kein Schutz).
# Empfohlen, sobald die Seite aus dem Internet erreichbar ist.
AUTH_USER = os.environ.get("SECURITYFEED_USER", "")
AUTH_PASS = os.environ.get("SECURITYFEED_PASS", "")

# Mindestabstand zwischen manuellen Refresh-Aufrufen (Sekunden), gegen Missbrauch.
REFRESH_COOLDOWN_SECONDS = int(os.environ.get("SECURITYFEED_REFRESH_COOLDOWN", "60"))

# ---------------------------------------------------------------------------
# Schwellenwerte für die Einordnung
# ---------------------------------------------------------------------------

# Ab diesem EPSS-Score (Wahrscheinlichkeit 0..1) gilt eine Lücke als
# "Ausnutzung wahrscheinlich". 0.6 ist ein üblicher, eher vorsichtiger Wert.
EPSS_EXPLOIT_LIKELY = 0.6

# CVSS-Schweregrade (Base Score v3.x).
CVSS_CRITICAL = 9.0
CVSS_HIGH = 7.0

# KEV-Einträge der letzten N Tage gelten als "Neu in CISA KEV".
KEV_RECENT_DAYS = 14

# Meldungen, deren Datum älter als N Tage ist, werden beim Lauf entfernt
# (0 = nie aufräumen).
RETENTION_DAYS = 14

# Als "neu" gilt eine Meldung, wenn sie in den letzten N Stunden erstmals
# abgerufen wurde.
NEW_WINDOW_HOURS = 24

# ---------------------------------------------------------------------------
# NVD-Anreicherung (CVSS-Score für CVE ohne bekannten Score)
# ---------------------------------------------------------------------------

# Ohne API-Key erlaubt die NVD-API nur wenige Anfragen pro 30 s. Die Abfrage
# ist deshalb gedrosselt und pro Lauf auf MAX_NVD_CVES begrenzt. Bereits
# ermittelte Scores werden in der Datenbank gecacht und nie erneut geladen.
NVD_ENABLED = True
# Der API-Key kommt aus der Umgebungsvariable NVD_API_KEY, damit er nie im
# Code/Repository landet. Optional, erhöht das Rate-Limit deutlich (empfohlen).
NVD_API_KEY = os.environ.get("NVD_API_KEY", "")
NVD_MAX_CVES_PER_RUN = 50

# CVSS wird nur für "akute" CVE über die (langsame) NVD-API geladen, damit der
# Tageslauf schnell bleibt: CVE in CISA KEV, oder mit EPSS ab diesem Wert, oder
# die euch konkret betreffen. Alle übrigen CVE bekommen keinen CVSS-Score.
NVD_MIN_EPSS = 0.1

# ---------------------------------------------------------------------------
# Anwendungsliste – "Betrifft uns"-Abgleich
# ---------------------------------------------------------------------------
# Jede Anwendung hat Schlagworte, die (ohne Groß-/Kleinschreibung) in Titel
# und Zusammenfassung einer Meldung gesucht werden. Ein Treffer => "Betrifft
# uns". Je präziser die Schlagworte, desto weniger Fehlalarme.
#
# Der Abgleich nutzt Wortgrenzen: "aws" schlägt also nicht in "flaws" an,
# "sap" nicht in "isap". Kurze, mehrdeutige Begriffe (z. B. "exchange",
# "cortex") sind bewusst mit spezifischen Produktnamen kombiniert.
APPLICATIONS = [
    {"name": "Citrix", "keywords": ["citrix", "netscaler", "citrix adc", "citrix gateway", "xenapp", "xendesktop", "citrix workspace"]},
    {"name": "AWS", "keywords": ["aws", "amazon web services", "amazon ec2", "amazon s3", "amazon eks", "amazon lambda", "amazon rds"]},
    {"name": "Docker", "keywords": ["docker", "docker engine", "docker desktop", "containerd"]},
    {"name": "SAP", "keywords": ["sap", "sap netweaver", "sap hana", "sap businessobjects", "sap gui", "sap abap"]},
    {"name": "Microsoft Exchange", "keywords": ["exchange", "exchange server", "outlook on the web"]},
    {"name": "Microsoft Entra ID", "keywords": ["entra", "microsoft entra", "entra id", "azure active directory", "azure ad"]},
    {"name": "Microsoft Windows Server", "keywords": ["windows server", "windows server 2019", "windows server 2022", "windows server 2025"]},
    {"name": "Microsoft 365 / Office", "keywords": ["microsoft 365", "office 365", "sharepoint", "microsoft teams"]},
    {"name": "Cortex (Palo Alto)", "keywords": ["cortex xdr", "cortex xsoar", "cortex xsiam", "cortex xpanse", "palo alto cortex"]},
]

# ---------------------------------------------------------------------------
# Quellen
# ---------------------------------------------------------------------------
# kind: "rss"  -> RSS- oder Atom-Feed
#       "kev"  -> CISA Known Exploited Vulnerabilities (JSON)
#       "epss" -> EPSS-Scoreliste (CSV, gzip)
#
# Optional "produkt": der Hersteller, zu dem ein Hersteller-Feed gehört.
# Meldungen aus einem solchen Feed werden automatisch als "Betrifft uns"
# markiert (z. B. Microsoft MSRC -> "Betrifft uns: Microsoft").
#
# Hinweis: Feed-URLs ändern sich gelegentlich. Stimmt eine URL nicht mehr,
# markiert das Programm die Quelle als fehlerhaft (siehe Statusleiste oben
# auf der Seite) – es bricht aber nicht ab und behält alte Daten.
SOURCES = [
    {
        "key": "certbund",
        "name": "CERT-Bund",
        "kind": "rss",
        "url": "https://wid.cert-bund.de/content/public/securityAdvisory/rss",
    },
    {
        "key": "cisa_kev",
        "name": "CISA KEV",
        "kind": "kev",
        "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    },
    {
        "key": "microsoft_msrc",
        "name": "Microsoft MSRC",
        "kind": "rss",
        "url": "https://api.msrc.microsoft.com/update-guide/rss",
        "produkt": "Microsoft",
    },
    {
        "key": "aws_bulletins",
        "name": "AWS Bulletins",
        "kind": "rss",
        "url": "https://aws.amazon.com/security/security-bulletins/rss/feed/",
        "produkt": "AWS",
    },
    {
        "key": "heise_alerts",
        "name": "heise Security Alerts",
        "kind": "rss",
        "url": "https://www.heise.de/security/rss/alert-news-atom.xml",
    },
    {
        "key": "bleepingcomputer",
        "name": "BleepingComputer",
        "kind": "rss",
        "url": "https://www.bleepingcomputer.com/feed/",
    },
    {
        "key": "epss",
        "name": "EPSS (FIRST)",
        "kind": "epss",
        "url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
    },
]

# Stichworte, die auf ein Update/einen Patch hindeuten (für die Kategorie
# "Updates"). Groß-/Kleinschreibung egal.
PATCH_KEYWORDS = [
    "patch", "patched", "update", "upgrade", "fix", "fixed", "hotfix",
    "sicherheitsupdate", "aktualisierung", "behoben", "gepatcht", "workaround",
]

# Stichworte für Zero-Day-Meldungen. Treffer => "immer sichtbar" und mindestens
# Kategorie "Wichtig". Groß-/Kleinschreibung egal.
ZERO_DAY_KEYWORDS = [
    "zero-day", "zero day", "0-day", "0day", "zeroday",
]
