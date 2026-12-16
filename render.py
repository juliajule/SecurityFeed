"""Erzeugt die statische HTML-Seite (index.html).

Die Seite ist eigenständig: Daten werden als JSON eingebettet, Suche und
Datumsfilter laufen im Browser. Es wird kein Server benötigt – einfach die
Datei im Browser öffnen.
"""

import json
from datetime import datetime

import config
import db
from enrich import PRIORITY_RANK, SEVERITY_LABEL, severity_from_cvss

SECTION_ORDER = ["immediate", "important", "update", "rest"]

SECTION_TITLES = {
    "immediate": "Sofort ansehen",
    "important": "Wichtig",
    "update": "Updates",
    "rest": "Rest",
}

SECTION_HINTS = {
    "immediate": "betrifft eure Anwendungen und ist kritisch oder wird aktiv ausgenutzt",
    "important": "aktiv ausgenutzt oder sehr kritisch, auch ohne Treffer bei euch",
    "update": "Neues zu Bekanntem (z. B. neu in CISA KEV, Patch verfügbar)",
    "rest": "alles Weitere",
}

BADGE_COLORS = {
    "critical": "#b91c1c",
    "high": "#c2410c",
    "medium": "#b45309",
    "low": "#4d7c0f",
    "none": "#6b7280",
}


def _build_groups(items):
    groups = {}
    for it in items:
        cve = it.get("cve")
        key = cve if cve else f"item-{it['id']}"
        g = groups.setdefault(
            key,
            {
                "key": key,
                "cve": cve,
                "priority": "rest",
                "title": "",
                "date": "",
                "cvss": None,
                "epss": None,
                "in_kev": False,
                "affects_us": False,
                "must_see": False,
                "reasons": [],
                "items": [],
            },
        )
        # Priorität = höchste (niedrigster Rank) innerhalb der Gruppe.
        rank = PRIORITY_RANK.get(it.get("priority") or "rest", 3)
        cur_rank = PRIORITY_RANK.get(g["priority"], 3)
        if rank < cur_rank:
            g["priority"] = it.get("priority") or "rest"

        if it.get("cvss") is not None and (
            g["cvss"] is None or it["cvss"] > g["cvss"]
        ):
            g["cvss"] = it["cvss"]
        if it.get("epss") is not None and (
            g["epss"] is None or it["epss"] > g["epss"]
        ):
            g["epss"] = it["epss"]
        if it.get("in_kev"):
            g["in_kev"] = True
        if it.get("affects_us"):
            g["affects_us"] = True
        if it.get("must_see"):
            g["must_see"] = True

        date = it.get("published") or it.get("fetched") or ""
        if date > g["date"]:
            g["date"] = date

        # Titel bevorzugt aus KEV- oder kritischen Meldungen.
        if not g["title"]:
            g["title"] = it.get("title") or (cve or "")

        if it.get("reasons"):
            try:
                rs = json.loads(it["reasons"])
            except (TypeError, ValueError):
                rs = []
            for r in rs:
                if r not in g["reasons"]:
                    g["reasons"].append(r)

        g["items"].append({
            "source": _source_name(it),
            "title": it.get("title") or "",
            "url": it.get("url") or "",
            "date": date,
            "summary": it.get("summary") or "",
        })

    groups = list(groups.values())
    for g in groups:
        g["severity"] = severity_from_cvss(g["cvss"])
        g["items"].sort(key=lambda x: x["date"], reverse=True)
    return groups


_source_names = None


def _source_name(item):
    global _source_names
    if _source_names is None:
        _source_names = {s["key"]: s["name"] for s in config.SOURCES}
        # Auch historische (inzwischen inaktive) Quellen namentlich anzeigen.
        _source_names.update(db.get_all_source_names())
    return _source_names.get(item.get("source_key"), item.get("source_key") or "?")


def _sort_key(g):
    # Nach Schweregrad (kritisch zuerst), dann Datum.
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}
    return (sev_order.get(g["severity"], 4), g["date"])


def _partition(groups):
    by_section = {s: [] for s in SECTION_ORDER}
    for g in groups:
        section = g["priority"] if g["priority"] in by_section else "rest"
        by_section[section].append(g)
    for s in SECTION_ORDER:
        by_section[s].sort(key=_sort_key, reverse=True)
    return by_section


def _json_embed(obj):
    # < durch \u003c ersetzen, damit </script> nicht den JSON-Block beendet.
    return json.dumps(obj, ensure_ascii=False).replace("<", "\\u003c")


def render():
    db.init_db()
    items = db.get_all_items()
    groups = _build_groups(items)
    by_section = _partition(groups)

    sources = db.get_sources_status()

    payload = {
        "generated": datetime.now().astimezone().isoformat(timespec="seconds"),
        "sources": sources,
        "sections": [
            {
                "key": s,
                "title": SECTION_TITLES[s],
                "hint": SECTION_HINTS[s],
                "groups": by_section[s],
            }
            for s in SECTION_ORDER
        ],
    }

    html = _HTML_TEMPLATE.replace("__DATA__", _json_embed(payload))
    with open(config.OUTPUT_HTML, "w", encoding="utf-8") as f:
        f.write(html)
    return config.OUTPUT_HTML


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecurityFeed – Tagesübersicht</title>
<style>
  :root { color-scheme: light dark; }
  * { box-sizing: border-box; }
  body {
    margin: 0; font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    background: #f5f6f8; color: #1a1d21; line-height: 1.45;
  }
  header {
    background: #101828; color: #fff; padding: 18px 22px;
    border-bottom: 3px solid #2563eb;
  }
  header h1 { margin: 0; font-size: 20px; }
  header .generated { color: #a8b3c5; font-size: 12px; margin-top: 2px; }
  .wrap { max-width: 960px; margin: 0 auto; padding: 16px; }

  .status {
    background: #fff; border: 1px solid #e3e6ea; border-radius: 8px;
    padding: 12px 14px; margin-bottom: 16px;
  }
  .status h2 { margin: 0 0 8px; font-size: 13px; color: #475467; }
  .status ul { list-style: none; margin: 0; padding: 0; display: flex; flex-wrap: wrap; gap: 8px; }
  .status li {
    font-size: 12px; border-radius: 6px; padding: 4px 8px;
    background: #eef2f6; color: #344054;
  }
  .status li.ok { background: #e7f6ec; color: #0c6a37; }
  .status li.err { background: #fdecec; color: #b42318; }
  .status li .time { opacity: .7; margin-left: 4px; }

  .toolbar {
    display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 16px;
    align-items: center;
  }
  .toolbar input[type=search] {
    flex: 1 1 240px; padding: 9px 12px; border: 1px solid #d0d5dd;
    border-radius: 8px; font-size: 14px;
  }
  .toolbar .dates { display: flex; gap: 6px; flex-wrap: wrap; }
  .toolbar button {
    padding: 8px 12px; border: 1px solid #d0d5dd; background: #fff;
    border-radius: 8px; cursor: pointer; font-size: 13px;
  }
  .toolbar button.active { background: #2563eb; color: #fff; border-color: #2563eb; }

  section { margin-bottom: 18px; }
  section > .head {
    display: flex; align-items: baseline; gap: 10px; flex-wrap: wrap;
    cursor: pointer; padding: 6px 2px;
  }
  section h2 { margin: 0; font-size: 17px; }
  section .hint { color: #667085; font-size: 12px; }
  section .count { margin-left: auto; font-size: 12px; color: #667085; white-space: nowrap; }
  section .toggle { font-size: 13px; color: #2563eb; }
  section.collapsed .items { display: none; }

  .card {
    background: #fff; border: 1px solid #e3e6ea; border-radius: 8px;
    padding: 12px 14px; margin-bottom: 10px;
  }
  .card.affects { border-left: 4px solid #b42318; }
  .card.kev { border-left: 4px solid #d97706; }
  .card .top { display: flex; align-items: flex-start; gap: 8px; flex-wrap: wrap; }
  .card .title { font-weight: 600; font-size: 15px; }
  .card a.title { color: inherit; text-decoration: none; }
  .card a.title:hover { text-decoration: underline; }
  .card .cve { font-family: ui-monospace, monospace; font-size: 12px; color: #2563eb; font-weight: 600; }
  .card .date { color: #667085; font-size: 12px; }
  .badges { display: flex; flex-wrap: wrap; gap: 6px; margin: 8px 0 0; }
  .badge { font-size: 11px; border-radius: 999px; padding: 2px 9px; color: #fff; }
  .badge.sev { font-weight: 700; }
  .badge.reason { background: #eef2f6; color: #344054; border: 1px solid #d0d5dd; }
  .badge.kev { background: #d97706; }
  .badge.affects { background: #b42318; }
  .badge.mustsee { background: #7c3aed; }
  .sources { margin-top: 8px; border-top: 1px solid #eef0f2; padding-top: 8px; }
  .src { font-size: 12px; margin-bottom: 6px; }
  .src .sname { color: #667085; }
  .src a { color: #2563eb; text-decoration: none; }
  .src a:hover { text-decoration: underline; }
  .empty { color: #98a2b3; font-size: 13px; padding: 4px 2px; }
  @media (prefers-color-scheme: dark) {
    body { background: #0f1115; color: #e5e7eb; }
    .card, .status, .toolbar button, .toolbar input { background: #1a1d23; border-color: #2a2f37; color: #e5e7eb; }
    .badge.reason { background: #242a33; color: #c7cdd6; border-color: #333a44; }
    .card .date, .status h2, section .hint, .section .count { color: #9aa4b2; }
    header { background: #0b0e13; }
  }
</style>
</head>
<body>
<header>
  <h1>SecurityFeed</h1>
  <div class="generated">erzeugt am <span id="generated"></span></div>
</header>
<div class="wrap">
  <div class="status">
    <h2>Quellenstatus (letzter erfolgreicher Abruf)</h2>
    <ul id="sources"></ul>
  </div>

  <div class="toolbar">
    <input type="search" id="search" placeholder="Suchen (CVE, Produkt, Text…)">
    <div class="dates" id="dates">
      <button data-range="today">Heute</button>
      <button data-range="yesterday">Gestern</button>
      <button data-range="7d" class="active">7 Tage</button>
      <button data-range="all">Alles</button>
    </div>
  </div>

  <div id="sections"></div>
</div>

<script>
const DATA = __DATA__;
const SECTION_LABELS = { immediate:"Sofort ansehen", important:"Wichtig", update:"Updates", rest:"Rest" };
const SEV_LABEL = { critical:"Kritisch", high:"Hoch", medium:"Mittel", low:"Niedrig", none:"–" };

let range = "7d";
let query = "";

function esc(s){ return (s==null?"":String(s)).replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function fmtTime(iso){
  if(!iso) return "nie";
  try { const d = new Date(iso); return d.toLocaleString("de-DE", {dateStyle:"short", timeStyle:"short"}); }
  catch(e){ return iso; }
}
function dateOnly(iso){ return (iso||"").slice(0,10); }

function inRange(g){
  if(g.must_see) return true;  // "Immer sichtbar" ignoriert den Datumsfilter
  if(range === "all") return true;
  const d = dateOnly(g.date);
  if(!d) return false;
  const today = dateOnly(new Date().toISOString());
  if(range === "today") return d === today;
  if(range === "yesterday"){
    const y = new Date(); y.setDate(y.getDate()-1);
    return d === dateOnly(y.toISOString());
  }
  // 7 Tage
  const week = new Date(); week.setDate(week.getDate()-7);
  return new Date(d) >= new Date(dateOnly(week.toISOString()));
}

function matches(g){
  if(!query) return true;
  const hay = (g.cve + " " + g.title + " " +
    g.items.map(i=>i.title+" "+i.summary).join(" ")).toLowerCase();
  return hay.includes(query.toLowerCase());
}

function renderSources(){
  const el = document.getElementById("sources");
  el.innerHTML = "";
  for(const s of DATA.sources){
    const li = document.createElement("li");
    const ok = !s.last_error;
    li.className = ok ? "ok" : "err";
    const label = ok ? "ok" : "Fehler";
    li.textContent = `${s.name}: ${label}`;
    if(s.last_success){
      const t = document.createElement("span"); t.className = "time";
      t.textContent = fmtTime(s.last_success);
      li.appendChild(t);
    }
    if(s.last_error){ li.title = s.last_error; }
    el.appendChild(li);
  }
}

function render(){
  document.getElementById("generated").textContent = fmtTime(DATA.generated);
  renderSources();

  const sec = document.getElementById("sections");
  sec.innerHTML = "";
  for(const s of DATA.sections){
    const visible = s.groups.filter(g => inRange(g) && matches(g));
    const section = document.createElement("section");
    section.dataset.key = s.key;
    if(s.key === "rest") section.classList.add("collapsed");

    const head = document.createElement("div");
    head.className = "head";
    head.innerHTML =
      `<h2>${esc(s.title)}</h2>` +
      `<span class="hint">${esc(s.hint)}</span>` +
      `<span class="count">${visible.length} Meldung(en)</span>` +
      `<span class="toggle">${s.key==="rest"?"einblenden":"ausblenden"}</span>`;
    head.addEventListener("click", () => {
      section.classList.toggle("collapsed");
      head.querySelector(".toggle").textContent =
        section.classList.contains("collapsed") ? "einblenden" : "ausblenden";
    });
    section.appendChild(head);

    const items = document.createElement("div");
    items.className = "items";
    if(visible.length === 0){
      items.innerHTML = `<div class="empty">keine Meldungen in diesem Zeitraum</div>`;
    }
    for(const g of visible){
      items.appendChild(card(g));
    }
    section.appendChild(items);
    sec.appendChild(section);
  }
}

function card(g){
  const el = document.createElement("div");
  el.className = "card" + (g.affects_us ? " affects" : "") + (g.in_kev ? " kev" : "");

  const top = document.createElement("div");
  top.className = "top";
  const link = (g.items[0] && g.items[0].url) || "";
  const title = link
    ? `<a class="title" href="${esc(link)}" target="_blank" rel="noopener">${esc(g.title)}</a>`
    : `<span class="title">${esc(g.title)}</span>`;
  top.innerHTML =
    title +
    (g.cve ? `<span class="cve">${esc(g.cve)}</span>` : "") +
    `<span class="date">${fmtTime(g.date)}</span>`;
  el.appendChild(top);

  const badges = document.createElement("div");
  badges.className = "badges";
  if(g.cvss != null){
    const b = document.createElement("span");
    b.className = "badge sev";
    b.style.background = BADGE_COLOR[g.severity || "none"] || "#6b7280";
    b.textContent = `${SEV_LABEL[g.severity||"none"]} · CVSS ${g.cvss.toFixed(1)}`;
    badges.appendChild(b);
  }
  if(g.epss != null){
    const b = document.createElement("span");
    b.className = "badge sev";
    b.style.background = g.epss >= 0.6 ? "#9333ea" : "#6b7280";
    b.textContent = `EPSS ${(g.epss*100).toFixed(1)}%`;
    badges.appendChild(b);
  }
  if(g.in_kev){
    const b = document.createElement("span");
    b.className = "badge kev"; b.textContent = "CISA KEV";
    badges.appendChild(b);
  }
  if(g.affects_us){
    const b = document.createElement("span");
    b.className = "badge affects"; b.textContent = "Betrifft uns";
    badges.appendChild(b);
  }
  if(g.must_see){
    const b = document.createElement("span");
    b.className = "badge mustsee"; b.textContent = "★ Immer sichtbar";
    badges.appendChild(b);
  }
  for(const r of g.reasons){
    const b = document.createElement("span");
    b.className = "badge reason"; b.textContent = r;
    badges.appendChild(b);
  }
  el.appendChild(badges);

  if(g.items.length > 1){
    const sources = document.createElement("div");
    sources.className = "sources";
    for(const it of g.items){
      const row = document.createElement("div");
      row.className = "src";
      const t = it.url
        ? `<a href="${esc(it.url)}" target="_blank" rel="noopener">${esc(it.title)}</a>`
        : esc(it.title);
      row.innerHTML = `<span class="sname">${esc(it.source)} · ${fmtTime(it.date)}</span> — ${t}`;
      sources.appendChild(row);
    }
    el.appendChild(sources);
  }
  return el;
}

const BADGE_COLOR = { critical:"#b91c1c", high:"#c2410c", medium:"#b45309", low:"#4d7c0f", none:"#6b7280" };

document.getElementById("search").addEventListener("input", e => { query = e.target.value; render(); });
document.getElementById("dates").addEventListener("click", e => {
  const b = e.target.closest("button"); if(!b) return;
  document.querySelectorAll("#dates button").forEach(x => x.classList.remove("active"));
  b.classList.add("active"); range = b.dataset.range; render();
});

render();
</script>
</body>
</html>
"""
