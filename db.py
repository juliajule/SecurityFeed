"""SQLite-Zugriff und Schema.

Es gibt bewusst keinen Datenbankserver – nur eine Datei (securityfeed.sqlite).
Gesammelte Meldungen werden nie gelöscht, nur neu eingefügt oder aktualisiert.
Enrichment-Snapshots (EPSS, KEV) dürfen ersetzt werden, sie sind keine Meldungen.
"""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import config


def _connect():
    conn = sqlite3.connect(config.DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def now_iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def init_db():
    conn = _connect()
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS sources (
            id INTEGER PRIMARY KEY,
            key TEXT UNIQUE NOT NULL,
            name TEXT NOT NULL,
            kind TEXT NOT NULL,
            url TEXT,
            last_success TEXT,
            last_error TEXT,
            enabled INTEGER NOT NULL DEFAULT 1
        );

        CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_key TEXT NOT NULL,
            guid TEXT NOT NULL,
            title TEXT,
            url TEXT,
            summary TEXT,
            published TEXT,
            fetched TEXT,
            cve TEXT,
            cvss REAL,
            epss REAL,
            in_kev INTEGER NOT NULL DEFAULT 0,
            kev_date_added TEXT,
            affects_us INTEGER NOT NULL DEFAULT 0,
            app_matches TEXT,
            priority TEXT,
            reasons TEXT,
            must_see INTEGER NOT NULL DEFAULT 0,
            UNIQUE(source_key, guid)
        );
        CREATE INDEX IF NOT EXISTS idx_items_published ON items(published);
        CREATE INDEX IF NOT EXISTS idx_items_cve ON items(cve);
        CREATE INDEX IF NOT EXISTS idx_items_priority ON items(priority);

        -- Snapshot des CISA-KEV-Katalogs (wird ersetzt, nicht gelöscht).
        CREATE TABLE IF NOT EXISTS kev (
            cve TEXT PRIMARY KEY,
            vendor_project TEXT,
            product TEXT,
            vuln_name TEXT,
            date_added TEXT,
            due_date TEXT
        );

        -- Snapshot der EPSS-Scores (wird ersetzt, nicht gelöscht).
        CREATE TABLE IF NOT EXISTS epss (
            cve TEXT PRIMARY KEY,
            score REAL,
            percentile REAL
        );

        -- Cache für CVSS-Scores aus der NVD (nie erneut laden).
        CREATE TABLE IF NOT EXISTS cvss_cache (
            cve TEXT PRIMARY KEY,
            cvss REAL,
            severity TEXT,
            attempted_at TEXT
        );

        -- Metadaten (z. B. Schema-Version).
        CREATE TABLE IF NOT EXISTS meta (
            key TEXT PRIMARY KEY,
            value TEXT
        );
        """
    )

    # Versionierte Migration.
    SCHEMA_VERSION = 2
    cols = {row[1] for row in conn.execute("PRAGMA table_info(items)")}
    if "must_see" not in cols:
        conn.execute(
            "ALTER TABLE items ADD COLUMN must_see INTEGER NOT NULL DEFAULT 0"
        )

    row = conn.execute(
        "SELECT value FROM meta WHERE key = 'schema_version'"
    ).fetchone()
    version = int(row[0]) if row else 0
    if version < SCHEMA_VERSION:
        # Bestehende Meldungen einmalig neu einordnen (z. B. für must_see).
        conn.execute("UPDATE items SET priority = NULL, reasons = NULL")
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (str(SCHEMA_VERSION),),
        )

    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Quellen
# ---------------------------------------------------------------------------

def ensure_sources():
    conn = _connect()
    keys = [s["key"] for s in config.SOURCES]
    for s in config.SOURCES:
        conn.execute(
            """
            INSERT INTO sources (key, name, kind, url, enabled)
            VALUES (?, ?, ?, ?, 1)
            ON CONFLICT(key) DO UPDATE SET
                name = excluded.name,
                kind = excluded.kind,
                url = excluded.url,
                enabled = 1
            """,
            (s["key"], s["name"], s["kind"], s.get("url")),
        )
    # Quellen deaktivieren, die nicht mehr in der Konfiguration stehen.
    if keys:
        conn.execute(
            "UPDATE sources SET enabled = 0 WHERE key NOT IN ({})".format(
                ",".join("?" * len(keys))
            ),
            keys,
        )
    conn.commit()
    conn.close()


def mark_source_success(key):
    conn = _connect()
    conn.execute(
        "UPDATE sources SET last_success = ?, last_error = NULL WHERE key = ?",
        (now_iso(), key),
    )
    conn.commit()
    conn.close()


def mark_source_error(key, message):
    conn = _connect()
    conn.execute(
        "UPDATE sources SET last_error = ? WHERE key = ?",
        (message[:500], key),
    )
    conn.commit()
    conn.close()


def get_sources_status():
    conn = _connect()
    rows = conn.execute(
        "SELECT key, name, kind, last_success, last_error FROM sources "
        "WHERE enabled = 1 ORDER BY name"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_source_names():
    """Alle jemals bekannten Quellnamen (auch inaktive), für die Anzeige."""
    conn = _connect()
    rows = conn.execute("SELECT key, name FROM sources").fetchall()
    conn.close()
    return {r["key"]: r["name"] for r in rows}


# ---------------------------------------------------------------------------
# Meldungen
# ---------------------------------------------------------------------------

def upsert_item(item):
    """Fügt eine Meldung ein oder aktualisiert sie. Gibt True zurück, wenn neu."""
    conn = _connect()
    cur = conn.execute(
        "SELECT id FROM items WHERE source_key = ? AND guid = ?",
        (item["source_key"], item["guid"]),
    )
    existing = cur.fetchone()
    is_new = existing is None

    conn.execute(
        """
        INSERT INTO items (
            source_key, guid, title, url, summary, published, fetched, cve,
            cvss, epss, in_kev, kev_date_added, affects_us, app_matches,
            priority, reasons, must_see
        ) VALUES (
            :source_key, :guid, :title, :url, :summary, :published, :fetched,
            :cve, :cvss, :epss, :in_kev, :kev_date_added, :affects_us,
            :app_matches, :priority, :reasons, :must_see
        )
        ON CONFLICT(source_key, guid) DO UPDATE SET
            title = excluded.title,
            url = excluded.url,
            summary = excluded.summary,
            published = excluded.published
        """,
        item,
    )
    conn.commit()
    conn.close()
    return is_new


def get_items_without_enrichment():
    """Alle Meldungen, die (noch) nicht eingeordnet wurden."""
    conn = _connect()
    rows = conn.execute(
        "SELECT * FROM items WHERE priority IS NULL OR reasons IS NULL"
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_all_items():
    conn = _connect()
    rows = conn.execute("SELECT * FROM items").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def prune_old_items(days):
    """Entfernt Meldungen, deren Datum älter als `days` Tage ist.

    Maßgeblich ist das Veröffentlichungsdatum (Fallback: Abrufdatum).
    Gibt die Anzahl gelöschter Meldungen zurück. days <= 0 => nichts tun.
    """
    if not days or days <= 0:
        return 0
    cutoff = (datetime.now(timezone.utc) - timedelta(days=days)).isoformat(
        timespec="seconds"
    )
    conn = _connect()
    cur = conn.execute(
        "DELETE FROM items "
        "WHERE datetime(COALESCE(published, fetched)) < datetime(?)",
        (cutoff,),
    )
    deleted = cur.rowcount
    conn.commit()
    conn.close()
    return deleted


def set_enrichment(item_id, cve, cvss, epss, in_kev, kev_date_added,
                   affects_us, app_matches, priority, reasons, must_see):
    conn = _connect()
    conn.execute(
        """
        UPDATE items SET
            cve = ?, cvss = ?, epss = ?, in_kev = ?, kev_date_added = ?,
            affects_us = ?, app_matches = ?, priority = ?, reasons = ?,
            must_see = ?
        WHERE id = ?
        """,
        (
            cve, cvss, epss, in_kev, kev_date_added,
            affects_us, json.dumps(app_matches, ensure_ascii=False),
            priority, json.dumps(reasons, ensure_ascii=False),
            must_see,
            item_id,
        ),
    )
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Enrichment-Snapshots (KEV, EPSS, CVSS-Cache)
# ---------------------------------------------------------------------------

def replace_kev(rows):
    conn = _connect()
    conn.execute("DELETE FROM kev")
    conn.executemany(
        """
        INSERT INTO kev (cve, vendor_project, product, vuln_name, date_added, due_date)
        VALUES (:cve, :vendor_project, :product, :vuln_name, :date_added, :due_date)
        """,
        rows,
    )
    conn.commit()
    conn.close()


def get_kev_map():
    conn = _connect()
    rows = conn.execute("SELECT * FROM kev").fetchall()
    conn.close()
    return {r["cve"]: dict(r) for r in rows}


def replace_epss(rows):
    conn = _connect()
    conn.execute("DELETE FROM epss")
    conn.executemany(
        "INSERT INTO epss (cve, score, percentile) VALUES (:cve, :score, :percentile)",
        rows,
    )
    conn.commit()
    conn.close()


def get_epss_map():
    conn = _connect()
    rows = conn.execute("SELECT * FROM epss").fetchall()
    conn.close()
    return {r["cve"]: r["score"] for r in rows}


def get_cvss_cache():
    conn = _connect()
    rows = conn.execute("SELECT * FROM cvss_cache").fetchall()
    conn.close()
    return {r["cve"]: dict(r) for r in rows}


def set_cvss_cache(cve, cvss, severity):
    conn = _connect()
    conn.execute(
        """
        INSERT INTO cvss_cache (cve, cvss, severity, attempted_at)
        VALUES (?, ?, ?, ?)
        ON CONFLICT(cve) DO UPDATE SET cvss = excluded.cvss,
            severity = excluded.severity, attempted_at = excluded.attempted_at
        """,
        (cve, cvss, severity, now_iso()),
    )
    conn.commit()
    conn.close()
