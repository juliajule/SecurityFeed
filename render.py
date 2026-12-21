"""Erzeugt die statische HTML-Seite (index.html).

Die Seite ist eigenständig: Daten werden als JSON eingebettet, Suche und
Datumsfilter laufen im Browser. Es wird kein Server benötigt – einfach die
Datei im Browser öffnen.
"""

import json
import os
from datetime import datetime, timedelta, timezone

import config
import db
from enrich import PRIORITY_RANK, severity_from_cvss

SECTION_ORDER = ["immediate", "important", "update", "rest"]

SECTION_TITLES = {
    "immediate": "Sofort ansehen",
    "important": "Wichtig",
    "update": "Updates",
    "rest": "Rest",
}

SECTION_HINTS = {
    "immediate": "betrifft eure Anwendungen und ist kritisch oder wird aktiv ausgenutzt",
    "important": "aktiv ausgenutzt oder sehr kritisch",
    "update": "Neues zu Bekanntem (z. B. neu in CISA KEV, Patch verfügbar)",
    "rest": "alles Weitere",
}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "none": 4}


def _is_new(fetched_iso):
    """Wurde die Meldung in den letzten NEW_WINDOW_HOURS erstmals abgerufen?"""
    if not fetched_iso:
        return False
    try:
        f = datetime.fromisoformat(fetched_iso)
    except (TypeError, ValueError):
        return False
    if f.tzinfo is None:
        f = f.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - f) <= timedelta(
        hours=config.NEW_WINDOW_HOURS
    )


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
                "is_new": False,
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
        if _is_new(it.get("fetched")):
            g["is_new"] = True

        date = it.get("published") or it.get("fetched") or ""
        if date > g["date"]:
            g["date"] = date

        # Titel bevorzugt aus der ersten Meldung.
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


def _partition(groups):
    by_section = {s: [] for s in SECTION_ORDER}
    for g in groups:
        section = g["priority"] if g["priority"] in by_section else "rest"
        by_section[section].append(g)
    for s in SECTION_ORDER:
        # Zuerst neueste zuerst ...
        by_section[s].sort(key=lambda g: g.get("date") or "", reverse=True)
        # ... dann stabil: neue zuerst, danach Schweregrad (kritisch zuerst).
        by_section[s].sort(
            key=lambda g: (
                0 if g.get("is_new") else 1,
                SEV_ORDER.get(g["severity"], 4),
            )
        )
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
    # Atomar schreiben, damit beim gleichzeitigen Ausliefern keine halbe Seite
    # ausgeliefert wird.
    tmp = config.OUTPUT_HTML + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(html)
    os.replace(tmp, config.OUTPUT_HTML)
    return config.OUTPUT_HTML


_HTML_TEMPLATE = r"""<!DOCTYPE html>
<html lang="de">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SecurityFeed · Tagesübersicht</title>
<style>
  :root{
    --bg:#fbf7f9;
    --card:#ffffff;
    --text:#463b42;
    --muted:#a08f98;
    --line:#f3e7ed;
    --rose:#c86e8a;
    --rose-bg:#fbe8ef;
    --lav:#8f7bc0;
    --lav-bg:#f1ecfa;
    --sage:#6f9b7d;
    --sage-bg:#e9f3ec;
    --peach:#c07a55;
    --peach-bg:#fbeee5;
    --gold:#b08d3e;
    --gold-bg:#f9f1dc;
    --shadow:0 6px 22px rgba(170,140,155,.12);
  }
  *{ box-sizing:border-box; }
  body{
    margin:0;
    font-family: ui-rounded, "SF Pro Rounded", "Nunito", system-ui, -apple-system,
                 "Segoe UI", sans-serif;
    background:var(--bg); color:var(--text); line-height:1.5;
    -webkit-font-smoothing:antialiased;
  }
  header{
    background:linear-gradient(135deg,#fdf1f6 0%,#f4effb 100%);
    padding:24px 22px; border-bottom:1px solid var(--line);
  }
  .headrow{
    max-width:980px; margin:0 auto; display:flex; align-items:center;
    justify-content:space-between; gap:16px; flex-wrap:wrap;
  }
  header h1{ margin:0; font-size:23px; font-weight:800; letter-spacing:.3px; color:#5a4a53; }
  header .tagline{ color:var(--rose); font-size:13px; margin-top:3px; font-weight:600; }
  .refreshbox{ display:flex; align-items:center; gap:12px; }
  #refresh{
    padding:10px 18px; border:none; border-radius:999px; cursor:pointer;
    font-size:13px; font-weight:700; color:#fff; font-family:inherit;
    background:linear-gradient(135deg,#e79bb4,#c98bbf);
    box-shadow:0 4px 14px rgba(200,110,138,.30); transition:all .15s ease;
  }
  #refresh:hover{ transform:translateY(-1px); box-shadow:0 6px 18px rgba(200,110,138,.38); }
  #refresh:disabled{ opacity:.65; cursor:default; transform:none; }
  .refreshbox .last{ font-size:12px; color:var(--muted); text-align:right; line-height:1.35; }
  .refreshbox .last span{ color:var(--text); font-weight:600; }
  .wrap{ max-width:980px; margin:0 auto; padding:22px 16px 48px; }

  .status{
    background:var(--card); border:1px solid var(--line); border-radius:20px;
    padding:16px 20px; margin-bottom:18px; box-shadow:var(--shadow);
  }
  .status h2{
    margin:0 0 10px; font-size:11px; font-weight:700; letter-spacing:.08em;
    text-transform:uppercase; color:var(--muted);
  }
  .status ul{ list-style:none; margin:0; padding:0; display:flex; flex-wrap:wrap; gap:8px; }
  .status li{ font-size:12px; border-radius:999px; padding:5px 13px; background:var(--lav-bg); color:var(--lav); font-weight:600; }
  .status li.ok{ background:var(--sage-bg); color:var(--sage); }
  .status li.err{ background:var(--rose-bg); color:var(--rose); }
  .status li .time{ opacity:.75; margin-left:6px; font-weight:400; }

  .toolbar{ display:flex; flex-wrap:wrap; gap:10px; margin-bottom:22px; align-items:center; }
  .toolbar input[type=search]{
    flex:1 1 240px; padding:11px 18px; border:1px solid var(--line);
    border-radius:999px; font-size:14px; background:var(--card); color:var(--text);
    box-shadow:var(--shadow); outline:none;
  }
  .toolbar input[type=search]:focus{ border-color:#ecc4d4; }
  .toolbar .dates{ display:flex; gap:8px; flex-wrap:wrap; }
  .toolbar button{
    padding:9px 17px; border:1px solid var(--line); background:var(--card);
    border-radius:999px; cursor:pointer; font-size:13px; color:var(--muted);
    font-weight:600; transition:all .15s ease;
  }
  .toolbar button:hover{ border-color:#ecc4d4; color:var(--rose); }
  .toolbar button.active{
    background:linear-gradient(135deg,#e79bb4,#c98bbf); color:#fff;
    border-color:transparent; box-shadow:0 4px 14px rgba(200,110,138,.28);
  }

  section{ margin-bottom:24px; }
  section > .head{ display:flex; align-items:baseline; gap:10px; flex-wrap:wrap; cursor:pointer; padding:8px 4px; }
  section h2{ margin:0; font-size:16px; font-weight:700; color:#5a4a53; display:flex; align-items:center; gap:9px; }
  section h2::before{
    content:""; width:9px; height:9px; border-radius:50%; background:var(--rose);
    display:inline-block; flex:0 0 auto;
  }
  section[data-key=important] h2::before{ background:var(--peach); }
  section[data-key=update] h2::before{ background:var(--lav); }
  section[data-key=rest] h2::before{ background:var(--muted); }
  section .hint{ color:var(--muted); font-size:12px; }
  section .count{
    margin-left:auto; font-size:12px; color:var(--lav); background:var(--lav-bg);
    padding:2px 11px; border-radius:999px; white-space:nowrap; font-weight:600;
  }
  section .toggle{ font-size:12px; color:var(--rose); font-weight:600; }
  section.collapsed .items{ display:none; }

  .card{
    background:var(--card); border:1px solid var(--line); border-radius:18px;
    padding:16px 18px; margin-bottom:12px; box-shadow:var(--shadow);
    transition:transform .12s ease, box-shadow .12s ease;
  }
  .card:hover{ transform:translateY(-1px); box-shadow:0 10px 28px rgba(170,140,155,.16); }
  .card.affects{ border-left:4px solid #e79bb4; }
  .card.kev{ border-left:4px solid #d9a05a; }
  .card.isnew{ background:linear-gradient(180deg,#fffafc 0%,#ffffff 55%); }
  .card .top{ display:flex; align-items:flex-start; gap:10px; flex-wrap:wrap; }
  .card .title{ font-weight:700; font-size:15px; color:#4a3d45; }
  .card a.title{ color:inherit; text-decoration:none; }
  .card a.title:hover{ color:var(--rose); }
  .card .cve{ font-size:12px; color:var(--lav); font-weight:700; background:var(--lav-bg); padding:1px 9px; border-radius:999px; }
  .card .date{ color:var(--muted); font-size:12px; margin-left:auto; }
  .badges{ display:flex; flex-wrap:wrap; gap:6px; margin-top:11px; }
  .badge{ font-size:11px; border-radius:999px; padding:3px 11px; font-weight:700; }
  .badge.sev{ color:#fff; }
  .badge.reason{ background:var(--sage-bg); color:var(--sage); }
  .badge.kev{ background:var(--gold-bg); color:var(--gold); }
  .badge.affects{ background:var(--rose-bg); color:var(--rose); }
  .badge.new{ background:linear-gradient(135deg,#f2a2bd,#c9a3e8); color:#fff; box-shadow:0 3px 10px rgba(200,110,138,.28); }
  .sources{ margin-top:13px; border-top:1px solid var(--line); padding-top:11px; }
  .src{ font-size:12px; margin-bottom:6px; color:var(--muted); }
  .src .sname{ color:var(--muted); font-weight:700; }
  .src a{ color:var(--lav); text-decoration:none; }
  .src a:hover{ text-decoration:underline; }
  .empty{ color:var(--muted); font-size:13px; padding:6px 4px; font-style:italic; }
</style>
</head>
<body>
<header>
  <div class="headrow">
    <div class="brand">
      <h1>SecurityFeed</h1>
      <div class="tagline">Deine tägliche Sicherheits-Übersicht</div>
    </div>
    <div class="refreshbox">
      <button id="refresh" title="Quellen jetzt neu abrufen">↻ Aktualisieren</button>
      <div class="last">Zuletzt aktualisiert<br><span id="lastfetch">–</span></div>
    </div>
  </div>
</header>
<div class="wrap">
  <div class="status">
    <h2>Quellen · letzter erfolgreicher Abruf</h2>
    <ul id="sources"></ul>
  </div>

  <div class="toolbar">
    <input type="search" id="search" placeholder="Suchen (CVE, Produkt, Stichwort …)">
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
const SEV_LABEL = { critical:"Kritisch", high:"Hoch", medium:"Mittel", low:"Niedrig", none:"–" };
const BADGE_COLOR = { critical:"#c05a72", high:"#c07a55", medium:"#b08d3e", low:"#6f9b7d", none:"#a08f98" };

let range = "7d";
let query = "";
const SERVED = location.protocol === "http:" || location.protocol === "https:";

function esc(s){ return (s==null?"":String(s)).replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])); }

function fmtTime(iso){
  if(!iso) return "nie";
  try { const d = new Date(iso);
    if(isNaN(d)) return iso;
    return d.toLocaleString("de-DE", {dateStyle:"short", timeStyle:"short"});
  } catch(e){ return iso; }
}

// Lokales Kalenderdatum (YYYY-MM-DD). Reine Datumsstrings bleiben unverändert.
function localDate(iso){
  if(!iso) return "";
  if(iso.length === 10) return iso;
  const d = new Date(iso);
  if(isNaN(d)) return iso.slice(0,10);
  const y = d.getFullYear();
  const m = String(d.getMonth()+1).padStart(2,"0");
  const day = String(d.getDate()).padStart(2,"0");
  return `${y}-${m}-${day}`;
}

function inRange(g){
  if(range === "all") return true;
  if(!g.date) return false;
  if(range === "today"){
    return localDate(g.date) === localDate(new Date().toISOString());
  }
  if(range === "yesterday"){
    const y = new Date(); y.setDate(y.getDate()-1);
    return localDate(g.date) === localDate(y.toISOString());
  }
  // 7 Tage
  const week = new Date(); week.setDate(week.getDate()-7);
  const d = new Date(g.date);
  return !isNaN(d) && d >= week;
}

function matches(g){
  if(!query) return true;
  const hay = ((g.cve||"") + " " + g.title + " " +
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
    li.textContent = `${s.name}: ${ok ? "ok" : "Fehler"}`;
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
      `<span class="count">${visible.length}</span>` +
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
  el.className = "card" + (g.affects_us ? " affects" : "") +
                 (g.in_kev ? " kev" : "") + (g.is_new ? " isnew" : "");

  const top = document.createElement("div");
  top.className = "top";
  const rawLink = (g.items[0] && g.items[0].url) || "";
  // Nur http(s)-Links als <a> rendern (kein javascript:/data: aus Feeds).
  const link = /^https?:\/\//i.test(rawLink) ? rawLink : "";
  const title = link
    ? `<a class="title" href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(g.title)}</a>`
    : `<span class="title">${esc(g.title)}</span>`;
  top.innerHTML =
    title +
    (g.cve ? `<span class="cve">${esc(g.cve)}</span>` : "") +
    `<span class="date">${fmtTime(g.date)}</span>`;
  el.appendChild(top);

  const badges = document.createElement("div");
  badges.className = "badges";
  if(g.is_new){
    const b = document.createElement("span");
    b.className = "badge new"; b.textContent = "neu";
    badges.appendChild(b);
  }
  if(g.cvss != null){
    const b = document.createElement("span");
    b.className = "badge sev";
    b.style.background = BADGE_COLOR[g.severity || "none"] || "#a08f98";
    b.textContent = `${SEV_LABEL[g.severity||"none"]} · CVSS ${g.cvss.toFixed(1)}`;
    badges.appendChild(b);
  }
  if(g.epss != null){
    const b = document.createElement("span");
    b.className = "badge sev";
    b.style.background = g.epss >= 0.6 ? "#9b7fc4" : "#c9bcc4";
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
      const srcUrl = /^https?:\/\//i.test(it.url || "") ? it.url : "";
      const t = srcUrl
        ? `<a href="${esc(srcUrl)}" target="_blank" rel="noopener noreferrer">${esc(it.title)}</a>`
        : esc(it.title);
      row.innerHTML = `<span class="sname">${esc(it.source)} · ${fmtTime(it.date)}</span> — ${t}`;
      sources.appendChild(row);
    }
    el.appendChild(sources);
  }
  return el;
}

document.getElementById("search").addEventListener("input", e => { query = e.target.value; render(); });
document.getElementById("dates").addEventListener("click", e => {
  const b = e.target.closest("button"); if(!b) return;
  document.querySelectorAll("#dates button").forEach(x => x.classList.remove("active"));
  b.classList.add("active"); range = b.dataset.range; render();
});

// --- Aktualisieren (nur im Server-Betrieb sinnvoll) ---
const btn = document.getElementById("refresh");
const lastEl = document.getElementById("lastfetch");
lastEl.textContent = fmtTime(DATA.generated);

function setBusy(busy){
  btn.disabled = busy;
  btn.textContent = busy ? "läuft …" : "↻ Aktualisieren";
}

async function pollUntilDone(){
  for(let i=0;i<900;i++){
    await new Promise(r=>setTimeout(r,2000));
    try{
      const r = await fetch("/status", {cache:"no-store"});
      const st = await r.json();
      if(!st.running){ location.reload(); return; }
    }catch(e){ /* weiter warten */ }
  }
  setBusy(false);
}

async function loadStatus(){
  try{
    const r = await fetch("/status", {cache:"no-store"});
    if(!r.ok) return;
    const st = await r.json();
    if(st.last_fetch) lastEl.textContent = fmtTime(st.last_fetch);
    if(st.running){ setBusy(true); pollUntilDone(); }
  }catch(e){ /* kein Server */ }
}

if(SERVED){
  btn.addEventListener("click", async () => {
    setBusy(true);
    try{ await fetch("/refresh", {method:"POST", headers:{"X-Requested-With":"SecurityFeed"}}); }catch(e){}
    pollUntilDone();
  });
  loadStatus();
} else {
  btn.style.display = "none";  // Aktualisieren nur im Server-Betrieb
}

render();
</script>
</body>
</html>
"""
