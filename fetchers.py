"""Abruf der Quellen.

Jede Quelle wird einzeln in try/except abgerufen. Ein Fehler setzt nur den
Status der Quelle (last_error), bricht aber den Lauf nicht ab und löscht
keine vorhandenen Daten.
"""

import csv
import gzip
import io
import json
from datetime import datetime, timezone

import feedparser
import requests

import config
import db

UA = {"User-Agent": "Mozilla/5.0 (SecurityFeed/1.0; +https://localhost)"}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _struct_to_dt(st):
    """feedparser liefert struct_time (UTC) – daraus ein ISO-Zeitstempel."""
    if not st:
        return None
    try:
        return datetime.fromtimestamp(
            __import__("time").mktime(st), tz=timezone.utc
        ).isoformat(timespec="seconds")
    except (ValueError, OverflowError):
        return None


def fetch_rss(source):
    resp = requests.get(source["url"], headers=UA, timeout=30)
    resp.raise_for_status()
    feed = feedparser.parse(resp.content)

    count = 0
    for entry in feed.entries:
        guid = entry.get("id") or entry.get("link") or entry.get("title")
        if not guid:
            continue
        published = _struct_to_dt(
            entry.get("published_parsed") or entry.get("updated_parsed")
        )
        item = {
            "source_key": source["key"],
            "guid": guid[:500],
            "title": (entry.get("title") or "")[:1000],
            "url": entry.get("link") or "",
            "summary": _clean_summary(entry.get("summary") or entry.get("description")),
            "published": published or _now(),
            "fetched": _now(),
            "cve": None, "cvss": None, "epss": None,
            "in_kev": 0, "kev_date_added": None,
            "affects_us": 0, "app_matches": None,
            "priority": None, "reasons": None, "must_see": 0,
        }
        db.upsert_item(item)
        count += 1
    return count


def _clean_summary(raw):
    if not raw:
        return ""
    try:
        from feedparser import _sanitizeHTML  # interne, aber bequeme Reinigung
        return _sanitizeHTML(raw, "utf-8")[:4000]
    except Exception:
        # Fallback: HTML-Tags grob entfernen.
        import re
        text = re.sub(r"<[^>]+>", " ", raw)
        text = re.sub(r"\s+", " ", text).strip()
        return text[:4000]


def fetch_kev(source):
    resp = requests.get(source["url"], headers=UA, timeout=30)
    resp.raise_for_status()
    data = resp.json()

    rows = []
    for v in data.get("vulnerabilities", []):
        cve = (v.get("cveID") or "").strip().upper()
        if not cve:
            continue
        rows.append({
            "cve": cve,
            "vendor_project": v.get("vendorProject") or "",
            "product": v.get("product") or "",
            "vuln_name": v.get("vulnerabilityName") or "",
            "date_added": v.get("dateAdded") or "",
            "due_date": v.get("dueDate") or "",
        })
    db.replace_kev(rows)

    # Neu aufgenommene KEV-Einträge als Meldungen anlegen (für "Updates").
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc) - timedelta(days=config.KEV_RECENT_DAYS)
    recent = 0
    for r in rows:
        try:
            added = datetime.fromisoformat(r["date_added"]).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            added = None
        if added is None or added < cutoff:
            continue
        title = f"{r['cve']} – {r['product'] or r['vuln_name'] or 'KEV-Eintrag'}"
        item = {
            "source_key": source["key"],
            "guid": "kev:" + r["cve"],
            "title": title[:1000],
            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            "summary": (f"{r['vuln_name'] or ''} ({r['vendor_project'] or ''}) "
                        f"– in CISA KEV aufgenommen am {r['date_added']}.")[:4000],
            "published": r["date_added"],
            "fetched": _now(),
            "cve": r["cve"], "cvss": None, "epss": None,
            "in_kev": 1, "kev_date_added": r["date_added"],
            "affects_us": 0, "app_matches": None,
            "priority": None, "reasons": None, "must_see": 0,
        }
        db.upsert_item(item)
        recent += 1
    return len(rows), recent


def fetch_epss(source):
    resp = requests.get(source["url"], headers=UA, timeout=120)
    resp.raise_for_status()
    with gzip.open(io.BytesIO(resp.content), "rt", encoding="utf-8") as f:
        # Kommentar-/Metadatenzeilen (beginnen mit "#") überspringen.
        lines = (line for line in f if not line.lstrip().startswith("#"))
        reader = csv.DictReader(lines)
        rows = []
        for row in reader:
            cve = (row.get("cve") or "").strip().upper()
            if not cve:
                continue
            try:
                score = float(row.get("epss") or 0)
                percentile = float(row.get("percentile") or 0)
            except ValueError:
                continue
            rows.append({"cve": cve, "score": score, "percentile": percentile})
    db.replace_epss(rows)
    return len(rows)


def fetch_all():
    """Ruft alle Quellen ab und aktualisiert deren Status."""
    db.init_db()
    db.ensure_sources()

    for source in config.SOURCES:
        key = source["key"]
        kind = source["kind"]
        try:
            if kind == "rss":
                n = fetch_rss(source)
                db.mark_source_success(key)
                print(f"[ok] {source['name']}: {n} Einträge")
            elif kind == "kev":
                total, recent = fetch_kev(source)
                db.mark_source_success(key)
                print(f"[ok] {source['name']}: {total} im Katalog, {recent} neu")
            elif kind == "epss":
                n = fetch_epss(source)
                db.mark_source_success(key)
                print(f"[ok] {source['name']}: {n} Scores")
            else:
                raise ValueError(f"Unbekannter Quellentyp: {kind}")
        except Exception as exc:  # noqa: BLE001 – Einzelquelle darf nicht abbrechen
            db.mark_source_error(key, f"{type(exc).__name__}: {exc}")
            print(f"[fehler] {source['name']}: {type(exc).__name__}: {exc}")
