"""Anreicherung und Einordnung.

Schritte:
1. CVE-Kennung aus Text ziehen.
2. Abgleich mit KEV (aktiv ausgenutzt), EPSS (Ausnutzung wahrscheinlich),
   CVSS-Cache/NVD (Schweregrad) und der eigenen Anwendungsliste (betrifft uns).
3. Priorität und nachvollziehbare Gründe bestimmen.
"""

import re
import time
from datetime import datetime, timedelta, timezone

import requests

import config
import db

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)

SEVERITY_LABEL = {
    "critical": "Kritisch",
    "high": "Hoch",
    "medium": "Mittel",
    "low": "Niedrig",
}

PRIORITY_RANK = {"immediate": 0, "important": 1, "update": 2, "rest": 3}


def extract_cves(text):
    """Gibt die (normalisierten, eindeutigen) CVE-Kennungen eines Textes zurück."""
    if not text:
        return []
    found = {m.upper() for m in CVE_RE.findall(text)}
    return sorted(found)


def primary_cve(cves):
    return cves[0] if cves else None


def severity_from_cvss(score):
    if score is None:
        return None
    if score >= config.CVSS_CRITICAL:
        return "critical"
    if score >= config.CVSS_HIGH:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def match_applications(text):
    if not text:
        return []
    lower = text.lower()
    hits = []
    for app in config.APPLICATIONS:
        for kw in app.get("keywords", []):
            if not kw:
                continue
            # Wortgrenze, damit z. B. "aws" nicht in "flaws" anschlägt.
            pattern = r"(?<![a-z0-9])" + re.escape(kw.lower()) + r"(?![a-z0-9])"
            if re.search(pattern, lower):
                hits.append(app["name"])
                break
    return hits


def _has_patch_keyword(text):
    if not text:
        return False
    lower = text.lower()
    return any(kw.lower() in lower for kw in config.PATCH_KEYWORDS)


def _has_zero_day_keyword(text):
    if not text:
        return False
    lower = text.lower()
    return any(kw.lower() in lower for kw in config.ZERO_DAY_KEYWORDS)


def _cve_needs_cvss(cve, text, kev_map, epss_map):
    """Lohnt sich eine (langsame) NVD-Abfrage für diese CVE?

    Nur "akute" CVE: in CISA KEV, mit hohem EPSS oder die uns konkret
    betreffen. So bleibt der Tageslauf schnell, auch bei großen Feeds
    wie Microsoft MSRC.
    """
    if cve in kev_map:
        return True
    score = epss_map.get(cve)
    if score is not None and score >= config.NVD_MIN_EPSS:
        return True
    return bool(match_applications(text))


def _is_recent_kev(kev_date_added):
    if not kev_date_added:
        return False
    try:
        added = datetime.fromisoformat(kev_date_added).replace(tzinfo=timezone.utc)
    except (ValueError, TypeError):
        return False
    cutoff = datetime.now(timezone.utc) - timedelta(days=config.KEV_RECENT_DAYS)
    return added >= cutoff


def fetch_cvss_from_nvd(cves_missing):
    """Ermittelt CVSS-Base-Scores für fehlende CVE über die NVD-API.

    Stark gedrosselt (Rate-Limit ohne Key) und pro Lauf begrenzt. Ergebnisse
    werden gecacht und nie erneut geladen.
    """
    if not config.NVD_ENABLED:
        return {}
    batch = cves_missing[: config.NVD_MAX_CVES_PER_RUN]
    if not batch:
        return {}
    if config.NVD_API_KEY:
        print(f"  NVD: lade CVSS für {len(batch)} CVE ...")
    else:
        print(f"  NVD: lade CVSS für {len(batch)} CVE (~6 s pro CVE ohne API-Key, "
              f"ca. {len(batch) * 6} s) ...")
    headers = {"User-Agent": "SecurityFeed/1.0"}
    if config.NVD_API_KEY:
        headers["apiKey"] = config.NVD_API_KEY

    results = {}
    for cve in batch:
        url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"
        try:
            resp = requests.get(url, headers=headers, timeout=30)
            resp.raise_for_status()
            data = resp.json()
            vulns = data.get("vulnerabilities", [])
            score = None
            if vulns:
                metrics = vulns[0].get("cve", {}).get("metrics", {})
                for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
                    for m in metrics.get(key, []):
                        data2 = m.get("cvssData", {})
                        if data2.get("baseScore") is not None:
                            score = float(data2["baseScore"])
                            break
                    if score is not None:
                        break
            sev = severity_from_cvss(score)
            results[cve] = score
            db.set_cvss_cache(cve, score, sev)
        except Exception:  # noqa: BLE001 – einzelne Abfrage darf fehlschlagen
            db.set_cvss_cache(cve, None, None)
        # Rate-Limit ohne Key: ~5 Anfragen / 30 s. Konservativ warten.
        if not config.NVD_API_KEY:
            time.sleep(6.2)
    print("  NVD: fertig.")
    return results


def classify():
    """Reichert alle noch nicht eingeordneten Meldungen an und setzt Priorität."""
    db.init_db()

    kev_map = db.get_kev_map()
    epss_map = db.get_epss_map()
    cvss_cache = db.get_cvss_cache()
    source_product = {s["key"]: s.get("produkt") for s in config.SOURCES}

    items = db.get_items_without_enrichment()

    # Fehlende CVSS-Scores über NVD ergänzen (nur akute CVE, einmalig pro CVE).
    cves_missing = set()
    for it in items:
        text = (it.get("title") or "") + " " + (it.get("summary") or "")
        cves = extract_cves(text)
        if not cves and it.get("cve"):
            cves = [it["cve"]]
        for c in cves:
            if c not in cvss_cache and _cve_needs_cvss(c, text, kev_map, epss_map):
                cves_missing.add(c)
    if cves_missing:
        fetch_cvss_from_nvd(sorted(cves_missing))
        cvss_cache = db.get_cvss_cache()

    for it in items:
        text = (it.get("title") or "") + " " + (it.get("summary") or "")
        cves = extract_cves(text)
        if not cves and it.get("cve"):
            cves = [it["cve"]]
        cve = primary_cve(cves)

        in_kev = 0
        kev_date_added = it.get("kev_date_added")
        if cve and cve in kev_map:
            in_kev = 1
            kev_date_added = kev_map[cve].get("date_added")

        epss = it.get("epss")
        if cve and cve in epss_map:
            epss = epss_map[cve]

        cvss = it.get("cvss")
        if cve and cve in cvss_cache and cvss_cache[cve].get("cvss") is not None:
            cvss = cvss_cache[cve]["cvss"]

        severity = severity_from_cvss(cvss)

        app_matches = match_applications(text)
        # Hersteller-Feed (z. B. Microsoft MSRC, AWS Bulletins) => "Betrifft uns".
        produkt = source_product.get(it.get("source_key"))
        if produkt and produkt not in app_matches:
            app_matches.append(produkt)
        affects_us = 1 if app_matches else 0

        # Gründe sammeln.
        reasons = []
        if in_kev:
            reasons.append("Aktiv ausgenutzt (CISA KEV)")
        if epss is not None and epss >= config.EPSS_EXPLOIT_LIKELY:
            reasons.append(f"Ausnutzung wahrscheinlich (EPSS {epss:.2f})")
        if severity and cvss is not None:
            reasons.append(f"{SEVERITY_LABEL[severity]} (CVSS {cvss:.1f})")
        for app in app_matches:
            reasons.append(f"Betrifft uns: {app}")
        if _is_recent_kev(kev_date_added):
            reasons.append("Neu in CISA KEV")
        if _has_patch_keyword(text):
            reasons.append("Patch/Update erwähnt")
        zero_day = _has_zero_day_keyword(text)
        if zero_day:
            reasons.append("Zero-Day erwähnt")

        # Priorität bestimmen.
        critical = severity == "critical"
        is_update = _is_recent_kev(kev_date_added) or _has_patch_keyword(text)

        # "Immer sichtbar": Zero-Day, kürzlich in KEV oder kritisch (CVSS >= 9).
        must_see = 1 if (zero_day or _is_recent_kev(kev_date_added) or critical) else 0

        if affects_us and (in_kev or critical or zero_day):
            priority = "immediate"
        elif in_kev or critical or zero_day:
            priority = "important"
        elif is_update:
            priority = "update"
        else:
            priority = "rest"

        db.set_enrichment(
            it["id"], cve, cvss, epss, in_kev, kev_date_added,
            affects_us, app_matches, priority, reasons, must_see,
        )
    return len(items)
