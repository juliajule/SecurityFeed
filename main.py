"""Einstiegspunkt für SecurityFeed.

Verwendung:
    python3 main.py            # alles: Quellen abrufen, einordnen, Seite bauen
    python3 main.py --demo     # Beispieldaten anlegen und Seite bauen (ohne Netz)
    python3 main.py --render   # nur die Seite aus der vorhandenen DB neu bauen
"""

import sys
from datetime import datetime, timedelta, timezone

import config
import db
import enrich
import render


def run():
    print("== Quellen abrufen ==")
    db.init_db()
    db.ensure_sources()
    import fetchers
    fetchers.fetch_all()

    if config.RETENTION_DAYS:
        print("== Alte Meldungen entfernen ==")
        removed = db.prune_old_items(config.RETENTION_DAYS)
        print(f"{removed} Meldung(en) älter als {config.RETENTION_DAYS} Tage entfernt")

    print("== Einordnen ==")
    n = enrich.classify()
    print(f"{n} Meldungen eingeordnet")

    print("== Seite erzeugen ==")
    out = render.render()
    print(f"Fertig: {out}")


def seed_demo():
    """Legt Beispieldaten an, damit man die Seite ohne Netzwerk sieht."""
    db.init_db()
    db.ensure_sources()

    now = datetime.now(timezone.utc)
    demo_items = [
        {
            "source_key": "bleepingcomputer", "guid": "demo-1",
            "title": "Critical RCE in Microsoft Exchange actively exploited",
            "url": "https://example.com/1",
            "summary": "A critical remote code execution flaw (CVE-2024-12345) in "
                       "Microsoft Exchange is being actively exploited in the wild.",
            "published": now.isoformat(),
        },
        {
            "source_key": "heise_alerts", "guid": "demo-2",
            "title": "Microsoft Exchange: Angreifer nutzen Lücke CVE-2024-12345 aus",
            "url": "https://example.com/2",
            "summary": "Für die Exchange-Lücke CVE-2024-12345 ist nun ein Patch verfügbar.",
            "published": (now - timedelta(hours=3)).isoformat(),
        },
        {
            "source_key": "cisa_kev", "guid": "kev:CVE-2024-12345",
            "title": "CVE-2024-12345 – Microsoft Exchange",
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "summary": "In CISA KEV aufgenommen.",
            "published": (now - timedelta(days=1)).isoformat(),
            "in_kev": 1, "kev_date_added": (now - timedelta(days=1)).strftime("%Y-%m-%d"),
        },
        {
            "source_key": "bleepingcomputer", "guid": "demo-3",
            "title": "High-severity Fortinet FortiGate vulnerability disclosed",
            "url": "https://example.com/3",
            "summary": "Fortinet has patched CVE-2024-99999, a high-severity flaw in FortiOS.",
            "published": (now - timedelta(days=2)).isoformat(),
        },
        {
            "source_key": "heise_alerts", "guid": "demo-4",
            "title": "Google Chrome: Sicherheitsupdate schließt mehrere Lücken",
            "url": "https://example.com/4",
            "summary": "Chrome 120 behebt mehrere Schwachstellen, darunter CVE-2024-55555.",
            "published": (now - timedelta(days=3)).isoformat(),
        },
        {
            "source_key": "bleepingcomputer", "guid": "demo-5",
            "title": "Researchers publish details on low-impact Linux bug",
            "url": "https://example.com/5",
            "summary": "A minor information disclosure issue with limited impact.",
            "published": (now - timedelta(days=8)).isoformat(),
        },
    ]
    for it in demo_items:
        item = {
            "source_key": it["source_key"], "guid": it["guid"],
            "title": it["title"], "url": it["url"], "summary": it["summary"],
            "published": it["published"], "fetched": now.isoformat(),
            "cve": None, "cvss": None, "epss": None,
            "in_kev": it.get("in_kev", 0),
            "kev_date_added": it.get("kev_date_added"),
            "affects_us": 0, "app_matches": None,
            "priority": None, "reasons": None, "must_see": 0,
        }
        db.upsert_item(item)

    # Beispiel-Enrichment-Snapshots, damit KEV/EPSS/CVSS sichtbar werden.
    db.replace_kev([
        {"cve": "CVE-2024-12345", "vendor_project": "Microsoft", "product": "Exchange",
         "vuln_name": "Exchange RCE", "date_added": (now - timedelta(days=1)).strftime("%Y-%m-%d"),
         "due_date": (now + timedelta(days=20)).strftime("%Y-%m-%d")},
    ])
    db.replace_epss([
        {"cve": "CVE-2024-12345", "score": 0.91, "percentile": 0.98},
        {"cve": "CVE-2024-99999", "score": 0.42, "percentile": 0.71},
    ])
    db.set_cvss_cache("CVE-2024-12345", 9.8, "critical")
    db.set_cvss_cache("CVE-2024-99999", 8.1, "high")

    # Meldungen als "nicht eingeordnet" markieren, damit classify sie bearbeitet.
    conn = db._connect()
    conn.execute("UPDATE items SET priority = NULL, reasons = NULL")
    conn.commit()
    conn.close()

    print(f"{len(demo_items)} Demo-Meldungen angelegt")
    config.NVD_ENABLED = False  # Demo soll ohne Netzwerk auskommen
    enrich.classify()
    out = render.render()
    print(f"Fertig: {out}")


def main():
    if "--demo" in sys.argv:
        seed_demo()
    elif "--render" in sys.argv:
        db.init_db()
        out = render.render()
        print(f"Fertig: {out}")
    else:
        run()


if __name__ == "__main__":
    main()
