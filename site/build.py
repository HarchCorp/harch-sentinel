#!/usr/bin/env python3
"""Harch Sentinel — static site generator.

Reads the published data snapshot (data/) and renders the public site
(dist/ by default; an optional argument selects another output
directory — Vercel builds to public/, GitHub Pages to dist/).
Deterministic: same data in, same bytes out. No external
dependencies. The build NEVER fetches the network — the data snapshot
is committed to git and produced by the ingestion pipeline.
"""
from __future__ import annotations

import datetime as dt
import glob
import html
import json
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DATA = os.path.join(REPO, "data")
OUT = os.path.join(REPO, "dist")

# Deployment base path / origin are configurable so one build can serve a
# root domain (Vercel custom domain) or a GitHub Pages project subpath:
#   BASE_PATH=/harch-sentinel SITE_ORIGIN=https://harchcorp.github.io/harch-sentinel
BASE = os.environ.get("BASE_PATH", "").rstrip("/")
ORIGIN = os.environ.get("SITE_ORIGIN", "https://sentinel.harchsecurity.tech").rstrip("/")
EDITION = dt.date.today().isoformat()


def u(path: str) -> str:
    """Prefix a root-absolute path with the deployment base ("" by default)."""
    return BASE + path

# ------------------------------------------------------------------ io


def esc(s) -> str:
    return html.escape(str(s if s is not None else ""), quote=True)


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def W(path, content):
    full = os.path.join(OUT, path)
    os.makedirs(os.path.dirname(full), exist_ok=True)
    with open(full, "w", encoding="utf-8") as f:
        f.write(content)


# ------------------------------------------------------------------ data


def load_records():
    recs = []
    for p in sorted(glob.glob(os.path.join(DATA, "records", "*.json"))):
        recs.append(load_json(p))
    return recs


def parse_reports():
    """data/reports/*.md -> [{slug, fm, body_html}] with lite markdown."""
    out = []
    fm_re = re.compile(r"^---\s*\n(.*?)\n---\s*\n(.*)$", re.S)
    for p in sorted(glob.glob(os.path.join(DATA, "reports", "*.md"))):
        text = open(p, encoding="utf-8").read()
        m = fm_re.match(text)
        if not m:
            continue
        fm = {}
        cur_key = None
        for line in m.group(1).splitlines():
            top = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
            if top:
                cur_key = top.group(1)
                val = top.group(2).strip().strip('"')
                fm[cur_key] = val
            elif re.match(r"^\s+-\s", line) and cur_key:
                fm.setdefault("_list_" + cur_key, []).append(
                    line.strip()[2:].strip())
        out.append({"slug": os.path.basename(p)[:-3], "fm": fm,
                    "body_html": md_lite(m.group(2))})
    return out


def md_lite(text: str) -> str:
    """Minimal markdown: h2/h3, paragraphs, lists, bold, links, hr, blockquote."""
    lines = text.split("\n")
    out, buf, mode = [], [], None  # mode: None|p|ul

    def flush():
        nonlocal buf, mode
        if not buf:
            return
        joined = " ".join(buf)
        if mode == "ul":
            out.append("<ul>" + "".join(f"<li>{inline(b)}</li>" for b in buf) + "</ul>")
        else:
            out.append(f"<p>{inline(joined)}</p>")
        buf, mode = [], None

    def inline(s):
        s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
        s = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)",
                   r'<a href="\2" rel="noopener">\1</a>', s)
        s = re.sub(r"\[([^\]]+)\]\((/[^)]+)\)",
                   '<a href="' + BASE + '\\2/">\\1</a>', s)
        return s

    for ln in lines:
        s = ln.strip()
        if not s:
            flush()
            continue
        if s.startswith("### "):
            flush(); out.append(f"<h3>{inline(s[4:])}</h3>"); continue
        if s.startswith("## "):
            flush(); out.append(f"<h2>{inline(s[3:])}</h2>"); continue
        if s in ("---", "***"):
            flush(); out.append("<hr>"); continue
        if s.startswith("> "):
            flush(); out.append(f'<div class="callout">{inline(s[2:])}</div>'); continue
        if s.startswith("- "):
            if mode != "ul":
                flush(); mode = "ul"
            buf.append(s[2:]); continue
        if mode != "p":
            flush(); mode = "p"
        buf.append(s)
    flush()
    return "\n".join(out)


# ------------------------------------------------------------------ layout

NAV = [
    ("/", "Overview"),
    ("/vulnerabilities/", "Vulnerabilities"),
    ("/advisories/", "Advisories"),
    ("/observatory/", "Morocco Observatory"),
    ("/reports/", "Reports"),
    ("/publications/", "Research Watch"),
    ("/sources/", "Sources"),
    ("/methodology/", "Methodology"),
    ("/about/", "About"),
]

CLASS_CHIP = {
    "source-confirmed": "confirmed",
    "corroborated": "corroborated",
    "assessment": "assessment",
    "unverified": "unverified",
}

BUCKET_CHIP = {"CRITICAL": "crit", "HIGH": "high", "ELEVATED": "elevated"}


def chips_html(rec):
    c = [f'<span class="chip {CLASS_CHIP.get(rec["classification"], "")}">'
         f'{esc(rec["classification"])}</span>']
    if rec.get("exploited"):
        c.append('<span class="chip kev">CISA KEV · exploited</span>')
    if rec.get("cvss") is not None:
        sev = ("CRITICAL" if rec["cvss"] >= 9 else
               "HIGH" if rec["cvss"] >= 7 else
               "MEDIUM" if rec["cvss"] >= 4 else "LOW")
        c.append(f'<span class="chip">{sev} · CVSS {rec["cvss"]:g}</span>')
    if rec.get("region"):
        c.append(f'<span class="chip">{esc(" ".join(rec["region"]))}</span>')
    return " ".join(c)


def src_name(rec):
    return {"cisa-kev": "CISA KEV", "nvd": "NVD", "cert-fr": "CERT-FR",
            "dgssi-ma": "DGSSI Maroc", "cisco-talos": "Cisco Talos",
            "harch-observatory": "Harch Observatory"}.get(
                rec["provenance"]["name"], rec["provenance"]["name"])


def layout(title, body, active="/", extra_head=""):
    nav = "".join(
        f'<a href="{u(href)}"{" aria-current=\"page\"" if href == active else ""}>{label}</a>'
        for href, label in NAV)
    stats = load_json(os.path.join(DATA, "stats.json")) if os.path.exists(
        os.path.join(DATA, "stats.json")) else {}
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}</title>
<meta name="description" content="Harch Sentinel — cyber threat intelligence with traceable sources: vulnerability intelligence, advisories, Morocco Cyber Observatory and research reports.">
<link rel="icon" type="image/svg+xml" href="{u("/assets/favicon.svg")}">
<link rel="alternate" type="application/rss+xml" title="Harch Sentinel feed" href="{u("/feed.xml")}">
<link rel="stylesheet" href="{u("/assets/main.css")}">
{extra_head}
</head>
<body>
<div class="topbar"><div class="container">
<span class="edition">EDITION {EDITION} · UTC</span>
<span class="chip-open">OPEN-SOURCE INTELLIGENCE · EVERY CLAIM SOURCED</span>
</div></div>
<header class="brandbar"><div class="container">
<div class="wordmark">HARCH SENTINEL<span class="mark">.</span></div>
<p class="brand-sub">Cyber Threat Intelligence &amp; Research Division — Harch Security.
We collect, verify, structure and analyze public information on digital threats,
with a dedicated observatory for Morocco and North Africa.</p>
<div class="brand-meta">
<span><b>Daily</b> automated collection · 06:30 UTC</span>
<span><b>{stats.get("sources", 0)}</b> registered sources</span>
<span><b>Every record</b> traceable to its source</span>
</div>
</div></header>
<nav class="mainnav"><div class="container">{nav}</div></nav>
<main>
{body}
</main>
<footer class="site"><div class="container">
<div>
<div class="f-brand">HARCH SENTINEL</div>
<p class="f-note">An independent research product of Harch Security. All content is
built from openly licensed public sources, with per-record provenance, retrieval
timestamps and explicit confidence classification. Nothing is invented.</p>
<p class="f-note">This product uses data from the NVD API but is not endorsed or
certified by the NVD. CISA KEV data: CC0. CERT-FR content: Etalab 2.0.</p>
</div>
<div><h4>Intelligence</h4><ul>
<li><a href="{u("/vulnerabilities/")}">Vulnerabilities</a></li>
<li><a href="{u("/advisories/")}">Advisories</a></li>
<li><a href="{u("/observatory/")}">Morocco Observatory</a></li>
<li><a href="{u("/reports/")}">Reports</a></li>
</ul></div>
<div><h4>Standards</h4><ul>
<li><a href="{u("/sources/")}">Source register</a></li>
<li><a href="{u("/methodology/")}">Methodology</a></li>
<li><a href="{u("/search/")}">Search</a></li>
</ul></div>
<div><h4>Organization</h4><ul>
<li><a href="{u("/about/")}">About &amp; contact</a></li>
<li><a href="https://harchsecurity.tech">Harch Security</a></li>
<li><a href="{u("/feed.xml")}">RSS feed</a></li>
</ul></div>
</div></footer>
<div class="legalbar"><div class="container">
<span>© {dt.date.today().year} HARCH SECURITY — HARCH SENTINEL RESEARCH</span>
<span>DEFENSIVE RESEARCH ONLY · PUBLIC SOURCES ONLY</span>
</div></div>
<script src="{u("/assets/app.js")}"></script>
</body>
</html>"""


def section(kicker, title, lede, inner, alt=False):
    cls = ' class="section alt"' if alt else ' class="section"'
    lede_html = f'<p class="lede">{esc(lede)}</p>' if lede else ""
    return (f'<section{cls}><div class="container">'
            f'<div class="section-head"><p class="kicker">{esc(kicker)}</p>'
            f"<h2>{esc(title)}</h2>{lede_html}</div>{inner}</div></section>")


# ------------------------------------------------------------------ pages


def _clip(text: str, n: int = 64) -> str:
    """Clip at word boundary with an ellipsis."""
    text = " ".join(text.split())
    if len(text) <= n:
        return text
    cut = text[:n]
    if " " in cut:
        cut = cut[:cut.rfind(" ")]
    return cut.strip(" ,;:—-") + "…"


def page_index(recs, reports):
    vulns = sorted([r for r in recs if r["rtype"] == "vulnerability"],
                   key=lambda r: (-r["priority"], r["provenance"]["published"]))
    top = vulns[:8]
    advis = sorted([r for r in recs if r["rtype"] == "advisory"],
                   key=lambda r: r["provenance"]["published"], reverse=True)[:6]
    obs = sorted([r for r in recs if r["rtype"] == "development"],
                 key=lambda r: r["provenance"]["published"], reverse=True)[:3]
    stats = load_json(os.path.join(DATA, "stats.json"))

    stats_html = "".join(
        f'<div class="stat"><div class="v">{v}<span class="u">{u}</span></div>'
        f'<div class="k">{k}</div></div>' for v, u, k in [
            (stats.get("total", 0), "", "records · all sourced"),
            (stats.get("exploited", 0), "", "exploited in the wild"),
            (stats.get("vulnerabilities", 0), "", "vulnerability records"),
            (stats.get("advisories", 0), "", "advisories tracked"),
            (stats.get("developments", 0), "", "Morocco observatory items"),
        ])

    watch_items = "".join(
        f'<li><span class="wp-id">{esc(r["rec_id"])}</span>'
        f'<a href="{u("/vulnerabilities/" + r["rec_id"] + "/")}">{_clip(r["title"].split(" — ", 1)[-1])}</a>'
        f'<span class="chip {BUCKET_CHIP.get(r.get("_bucket", "WATCH"), "watch")}">{r["priority"]}</span></li>'
        for r in top[:5])
    latest_kev = sorted([r for r in recs if r.get("exploited") and r.get("kev_date_added")],
                        key=lambda r: r["kev_date_added"], reverse=True)[:1]
    latest_add = ("latest KEV addition: " + latest_kev[0]["kev_date_added"]) if latest_kev else ""

    top_rows = "".join(
        f'<tr data-kev="{int(r["exploited"])}">'
        f'<td class="num"><a href="{u("/vulnerabilities/" + r["rec_id"] + "/")}">{esc(r["rec_id"])}</a></td>'
        f'<td class="cell-title"><a href="{u("/vulnerabilities/" + r["rec_id"] + "/")}">{esc(r["title"][:110])}</a>'
        f'<span class="sub">{esc(", ".join(r.get("products", [])[:3]) or src_name(r))}</span></td>'
        f'<td>{"<b>" + format(r["cvss"], "g") + "</b>" if r.get("cvss") is not None else "—"}</td>'
        f'<td><span class="chip {BUCKET_CHIP.get(r.get("_bucket", "WATCH"), "watch")}">'
        f'{esc(r.get("_bucket", "WATCH"))} · {r["priority"]}</span></td>'
        f'<td class="date">{esc(r["provenance"]["published"])}</td></tr>'
        for r in top)

    advis_rows = "".join(
        f'<tr><td class="num">{esc(r["rec_id"])}</td>'
        f'<td class="cell-title"><a href="{esc(r["provenance"]["url"])}" rel="noopener">{esc(r["title"][:100])}</a>'
        f'<span class="sub">{src_name(r)}</span></td>'
        f'<td><span class="chip {CLASS_CHIP.get(r["classification"], "")}">{esc(r["classification"])}</span></td>'
        f'<td class="date">{esc(r["provenance"]["published"])}</td></tr>'
        for r in advis)

    obs_cards = "".join(
        f'<div class="card"><div class="card-top">'
        f'<span class="chip {CLASS_CHIP.get(r["classification"], "")}">{esc(r["classification"])}</span>'
        f'<span class="card-meta">{esc(r["provenance"]["published"])}</span></div>'
        f'<h3><a href="{u("/observatory/")}">{esc(r["title"][:90])}</a></h3>'
        f'<p>{esc(r["summary"][:170])}…</p></div>'
        for r in obs)

    report_html = ""
    if reports:
        rp = reports[0]
        report_html = section(
            "LATEST RESEARCH", "Reports",
            "Analytical products — every conclusion traceable to its sources.",
            f'<div class="cards"><div class="card">'
            f'<div class="card-top"><span class="chip">{esc(rp["fm"].get("id", "REPORT"))}</span>'
            f'<span class="card-meta">{esc(rp["fm"].get("date", ""))}</span></div>'
            f'<h3><a href="{u("/reports/" + rp["slug"] + "/")}">{esc(rp["fm"].get("title", rp["slug"]))}</a></h3>'
            f'<p>{esc(rp["fm"].get("summary", ""))}</p>'
            f'<div class="card-meta">Reviewed: {esc(rp["fm"].get("review", ""))}</div></div></div>')

    body = f"""
<section class="section"><div class="container">
<div class="hero-grid">
<div>
<div class="section-head"><p class="kicker">THE PICTURE TODAY</p>
<h2>What matters now, and where every fact comes from</h2>
<p class="lede">Harch Sentinel continuously ingests openly licensed intelligence —
CISA's exploited-vulnerability catalog, NIST's vulnerability database, the CERT-FR
and Moroccan DGSSI advisory streams, and vendor research — then verifies,
classifies and ranks it with a transparent methodology.</p></div>
<div class="stats">{stats_html}</div>
</div>
<aside class="watch-panel">
<div class="wp-head"><span>TODAY'S WATCH</span><span>TOP 5 · SCORE</span></div>
<ul>{watch_items}</ul>
<div class="wp-foot">{esc(latest_add)}</div>
</aside>
</div>
</div></section>
{section("PRIORITY QUEUE — DECOMPOSABLE", "Highest-priority vulnerabilities",
         "Ranked by the documented scoring model: exploitation evidence, severity, recency, remediation guidance. Every score decomposes into its reasons on the record page.",
         f'<table class="grid"><thead><tr><th>ID</th><th>Vulnerability</th><th>CVSS</th><th>Priority</th><th class="hide-sm">Published</th></tr></thead>'
         f"<tbody>{top_rows}</tbody></table>"
         f'<p style="margin-top:14px"><a class="btn" href="{u("/vulnerabilities/")}">All vulnerability intelligence →</a></p>')}
{section("ADVISORY STREAM", "Latest national advisories",
         "CERT-FR (ANSSI) and DGSSI Maroc — the two most regionally relevant national CERT streams.",
         f'<table class="grid"><thead><tr><th>Ref</th><th>Advisory</th><th>Class</th><th class="hide-sm">Date</th></tr></thead>'
         f"<tbody>{advis_rows}</tbody></table>"
         f'<p style="margin-top:14px"><a class="btn" href="{u("/advisories/")}">All advisories →</a></p>', alt=True)}
{section("MOROCCO CYBER OBSERVATORY", "Documented developments in Morocco",
         "Institutional, regulatory and incident developments — only what public sources document, with explicit confidence labels.",
         f'<div class="cards">{obs_cards}</div>'
         f'<p style="margin-top:14px"><a class="btn" href="{u("/observatory/")}">Enter the observatory →</a></p>')}
{report_html}"""
    return layout("Harch Sentinel — Cyber Threat Intelligence & Research", body, "/")


def page_vulns(recs):
    vulns = sorted([r for r in recs if r["rtype"] == "vulnerability"],
                   key=lambda r: (-r["priority"], r["provenance"]["published"]))
    def _vuln_row(r):
        detail = r.get("_detail")
        id_cell = (f'<td class="num"><a href="{u("/vulnerabilities/" + r["rec_id"] + "/")}">'
                   f'{esc(r["rec_id"])}</a></td>') if detail else \
                  (f'<td class="num">{esc(r["rec_id"])}</td>')
        title_link = (f'<a href="{u("/vulnerabilities/" + r["rec_id"] + "/")}">'
                      f'{esc(r["title"][:120])}</a>') if detail else \
                     (f'<a href="{esc(r["provenance"]["url"])}" rel="noopener">'
                      f'{esc(r["title"][:120])}</a>')
        return (f'<tr data-search="{esc(r["rec_id"] + " " + r["title"] + " " + " ".join(r.get("products", [])))}"'
                f' data-kev="{int(r["exploited"])}" data-bucket="{r.get("_bucket", "WATCH")}">'
                + id_cell
                + f'<td class="cell-title">' + title_link
                + f'<span class="sub">{esc(" · ".join(r.get("products", [])[:4]) or src_name(r))}</span></td>'
                f'<td class="num">{format(r["cvss"], "g") if r.get("cvss") is not None else "—"}</td>'
                f'<td>{("<b>YES</b>" if r["exploited"] else "no")}</td>'
                f'<td><span class="chip {BUCKET_CHIP.get(r.get("_bucket", "WATCH"), "watch")}">'
                f'{esc(r.get("_bucket", "WATCH"))} · {r["priority"]}</span></td>'
                f'<td class="date">{esc(r["provenance"]["published"])}</td></tr>')

    rows = "".join(_vuln_row(r) for r in vulns)
    kev_n = sum(1 for r in vulns if r["exploited"])
    body = section(
        "VULNERABILITY INTELLIGENCE", "Vulnerabilities, ranked by evidence",
        f"{len(vulns)} records from NVD (7-day window, HIGH/CRITICAL) merged with the CISA KEV "
        f"catalog ({kev_n} confirmed exploited in the wild). Priority follows the published "
        "scoring model — open any record to see its score decomposed.",
        f"""<div class="controls">
<input type="search" id="q" placeholder="Filter by CVE, product, vendor…" aria-label="Filter vulnerabilities">
<button class="filter-pill" data-filter="kev" aria-pressed="false">EXPLOITED (KEV) ONLY</button>
<button class="filter-pill" data-filter="crit" aria-pressed="false">CRITICAL + HIGH PRIORITY</button>
<span class="count-note" id="count-note"></span>
</div>
<table class="grid" id="filter-table">
<thead><tr><th>CVE</th><th>Vulnerability</th><th>CVSS</th><th>KEV</th><th>Priority</th><th class="hide-sm">Published</th></tr></thead>
<tbody>{rows}</tbody></table>""")
    return layout("Vulnerabilities — Harch Sentinel", body, "/vulnerabilities/")


def page_vuln_detail(rec):
    r = rec
    reasons = "".join(f"<li>{esc(w)}</li>" for w in r.get("priority_reasons", []))
    refs = "".join(f'<li><a href="{esc(u)}" rel="noopener">{esc(u[:100])}</a></li>'
                   for u in r.get("references", []))
    products = esc(" · ".join(r.get("products", []))) or "—"
    remediation = esc(r["remediation"]) if r.get("remediation") else \
        "No consolidated remediation guidance in the ingested sources — see references."
    prov = r["provenance"]
    corr = "".join(
        f'<div class="kv"><div class="k">corroboration</div><div>'
        f'<a href="{esc(c.get("url", ""))}" rel="noopener">{esc(c.get("name", ""))}</a>'
        f'{(" — " + esc(c.get("note", ""))) if c.get("note") else ""}</div></div>'
        for c in r.get("corroboration", []))
    body = f"""
<section><div class="container">
<div class="detail-head">
<div class="chips">{chips_html(r)}</div>
<h1>{esc(r["title"])}</h1>
<p class="meta">{esc(r["rec_id"])} · source: {esc(prov["name"])} · published {esc(prov["published"])} · retrieved {esc(prov["retrieved_at"])} · classification: {esc(r["classification"])}</p>
</div>
<div class="section" style="border-top:none;padding-top:20px">
<div class="prose">
<p>{esc(r["summary"])}</p>
</div>
</div>
<div class="kv">
<div class="k">priority</div><div><b>{r["priority"]}/100</b> — {esc(r.get("_bucket", "WATCH"))}</div>
<div class="k">score decomposition</div><div><ul style="margin-left:18px">{reasons or "<li>—</li>"}</ul></div>
<div class="k">CVSS</div><div>{(format(r["cvss"], "g") + " (v" + r.get("cvss_version", "?") + ")") if r.get("cvss") is not None else "not published in ingested sources"}</div>
<div class="k">vector</div><div class="num">{esc(r.get("cvss_vector") or "—")}</div>
<div class="k">exploited in the wild</div><div>{"<b>YES — CISA KEV</b> (added " + esc(r.get("kev_date_added") or "?") + (", federal remediation due " + esc(r.get("kev_due") or "?") if r.get("kev_due") else "") + ")" if r["exploited"] else "not listed in KEV"}</div>
<div class="k">ransomware use</div><div>{("known" if r.get("ransomware_use") else ("unknown" if r.get("ransomware_use") is not None else "—"))}</div>
<div class="k">affected products</div><div>{products}</div>
<div class="k">remediation</div><div>{remediation}</div>
{corr}
</div>
<div class="section" style="border-top:none">
<h3 style="font-family:var(--mono);font-size:12px;letter-spacing:.1em;text-transform:uppercase;color:var(--ink-soft);margin-bottom:10px">References</h3>
<ul class="prose" style="margin-left:18px">{refs or "<li>—</li>"}</ul>
<p style="margin-top:18px"><a class="btn" href="{u("/vulnerabilities/")}">← All vulnerabilities</a></p>
</div>
</div></section>"""
    return layout(f"{r['rec_id']} — Harch Sentinel", body, "/vulnerabilities/")


def page_advisories(recs):
    advis = sorted([r for r in recs if r["rtype"] == "advisory"],
                   key=lambda r: r["provenance"]["published"], reverse=True)
    rows = "".join(
        f'<tr data-search="{esc(r["rec_id"] + " " + r["title"] + " " + src_name(r))}">'
        f'<td class="num">{esc(r["rec_id"])}</td>'
        f'<td class="cell-title"><a href="{esc(r["provenance"]["url"])}" rel="noopener">{esc(r["title"][:110])}</a>'
        f'<span class="sub">{src_name(r)}</span></td>'
        f'<td><span class="chip {CLASS_CHIP.get(r["classification"], "")}">{esc(r["classification"])}</span></td>'
        f'<td class="date">{esc(r["provenance"]["published"])}</td>'
        f'<td class="hide-sm"><a href="{esc(r["provenance"]["url"])}" rel="noopener">source ↗</a></td></tr>'
        for r in advis)
    body = section(
        "ADVISORY STREAM", "National CERT advisories",
        f"{len(advis)} items aggregated from CERT-FR (ANSSI, France) and DGSSI (Morocco) — "
        "the two most regionally relevant state advisories. Titles link to the source.",
        f'<div class="controls"><input type="search" id="q" placeholder="Filter advisories…" aria-label="Filter advisories"><span class="count-note" id="count-note"></span></div>'
        f'<table class="grid" id="filter-table"><thead><tr><th>Reference</th><th>Advisory</th>'
        f'<th>Class</th><th class="hide-sm">Date</th><th class="hide-sm">Source</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>")
    return layout("Advisories — Harch Sentinel", body, "/advisories/")


def page_publications(recs):
    pubs = sorted([r for r in recs if r["rtype"] == "publication"],
                  key=lambda r: r["provenance"]["published"], reverse=True)
    cards = "".join(
        f'<div class="card"><div class="card-top">'
        f'<span class="card-meta">{esc(r["provenance"]["published"])}</span></div>'
        f'<h3><a href="{esc(r["provenance"]["url"])}" rel="noopener">{esc(r["title"])}</a></h3>'
        f'<p>{esc(r["summary"])}</p>'
        f'<div class="card-meta">{src_name(r)} · bibliographic indexing only</div></div>'
        for r in pubs)
    body = section(
        "RESEARCH WATCH", "Vendor & lab research, indexed",
        "Research publications from established labs. Copyrighted content stays at "
        "the source — we index the bibliographic line (title, link, date) only.",
        f'<div class="cards">{cards}</div>')
    return layout("Research Watch — Harch Sentinel", body, "/publications/")


def page_observatory(recs):
    obs = sorted([r for r in recs if r["rtype"] == "development"],
                 key=lambda r: r["provenance"]["published"], reverse=True)
    groups = [
        ("Incidents — publicly documented", "incident"),
        ("Institutional & regulatory", "regulation"),
        ("Regional context", "regional"),
    ]
    sections = []
    for title, key in groups:
        items = [r for r in obs if key in r.get("tags", [])]
        if not items:
            continue
        tl = "".join(
            f'<div class="tl-item{" tl-incident" if key == "incident" else ""}">'
            f'<span class="tl-date">{esc(r["provenance"]["published"])} · {src_name(r)}</span>'
            f'<h3><a href="{esc(r["provenance"]["url"])}" rel="noopener">{esc(r["title"])}</a></h3>'
            f'<p>{esc(r["summary"])}</p>'
            f'<div class="chips">{chips_html(r)}</div>'
            f'{("<p class=\"footnote\">Research note: " + esc(r["review_note"]) + "</p>") if r.get("review_note") else ""}'
            f'<p><a href="{esc(r["provenance"]["url"])}" rel="noopener">Source ↗</a>'
            f'{"".join(" · <a href=\"" + esc(c.get("url", "")) + "\" rel=\"noopener\">" + esc(c.get("name", "corroboration")) + " ↗</a>" for c in r.get("corroboration", []))}</p>'
            f"</div>"
            for r in items)
        sections.append(section(
            "MOROCCO CYBER OBSERVATORY" if key == "regulation" else
            "MOROCCO CYBER OBSERVATORY", title,
            "", f'<div class="timeline">{tl}</div>',
            alt=(key == "incident")))
    intro = section(
        "MOROCCO CYBER OBSERVATORY", "Morocco: the documented picture",
        "A dedicated research section covering publicly documented cybersecurity developments "
        "in Morocco — institutional, regulatory, incidents and regional context. We do not claim "
        "access to private Moroccan infrastructure, government systems or confidential incident "
        "data. Items carry explicit confidence labels; disputed facts say so.",
        '<div class="callout"><b>Honesty rules.</b> Incidents appear here only when documented by '
        "credible press or research. Attribution is never asserted beyond what sources state, and "
        "official responses are included when reported.</div>")
    return layout("Morocco Cyber Observatory — Harch Sentinel",
                  intro + "".join(sections), "/observatory/")


def page_reports(reports):
    cards = "".join(
        f'<div class="card"><div class="card-top">'
        f'<span class="chip">{esc(rp["fm"].get("id", "REPORT"))}</span>'
        f'<span class="card-meta">{esc(rp["fm"].get("date", ""))}</span></div>'
        f'<h3><a href="{u("/reports/" + rp["slug"] + "/")}">{esc(rp["fm"].get("title", rp["slug"]))}</a></h3>'
        f'<p>{esc(rp["fm"].get("summary", ""))}</p>'
        f'<div class="card-meta">Author: {esc(rp["fm"].get("author", ""))} · Review: {esc(rp["fm"].get("review", ""))}</div></div>'
        for rp in reports)
    body = section(
        "RESEARCH PUBLICATIONS", "Reports",
        "Analytical products. Every published conclusion is traceable to its underlying "
        "sources, reviewed for factual accuracy, and signed off before release.",
        f'<div class="cards">{cards or "<p>No reports published yet.</p>"}</div>')
    return layout("Reports — Harch Sentinel", body, "/reports/")


def page_report_detail(rp):
    fm = rp["fm"]
    body = f"""
<section><div class="container">
<div class="detail-head">
<div class="chips"><span class="chip">{esc(fm.get("id", "REPORT"))}</span>
<span class="chip confirmed">reviewed</span></div>
<h1>{esc(fm.get("title", rp["slug"]))}</h1>
<p class="meta">{esc(fm.get("date", ""))} · author: {esc(fm.get("author", ""))} ·
review signoff: {esc(fm.get("review", ""))} · classification of record: {esc(fm.get("classification", "mixed"))}</p>
</div>
<div class="section" style="border-top:none;padding-top:24px">
<div class="prose">
{rp["body_html"]}
</div>
<p style="margin-top:26px"><a class="btn" href="{u("/reports/")}">← All reports</a></p>
</div>
</div></section>"""
    return layout(f"{fm.get('title', rp['slug'])} — Harch Sentinel", body, "/reports/")


def page_sources(register):
    rows = "".join(
        f'<tr><td class="num">{esc(s["id"])}</td>'
        f'<td class="cell-title"><b>{esc(s["name"])}</b><span class="sub">{esc(s["publisher"])}</span></td>'
        f'<td>{esc(s["what"])}</td>'
        f'<td>{esc(s["frequency"])}</td>'
        f'<td>{esc(s["reliability"])}</td>'
        f'<td><a href="{esc(s.get("license_url") or s["url"])}" rel="noopener">{esc(s["license_id"])}</a></td></tr>'
        for s in register["sources"])
    body = section(
        "SOURCE REGISTER", "Every source, its license and its rating",
        "Harch Sentinel ingests only openly licensed or public-domain sources, within "
        "their terms. This register is the complete list — nothing else feeds the product.",
        f'<table class="grid"><thead><tr><th>ID</th><th>Source</th><th>Provides</th>'
        f'<th class="hide-sm">Cadence</th><th class="hide-sm">Rating</th><th>License</th></tr></thead>'
        f"<tbody>{rows}</tbody></table>"
        '<div class="callout" style="margin-top:18px"><b>Attribution notices.</b> '
        "This product uses data from the NVD API but is not endorsed or certified by "
        "the NVD. CISA KEV data is CC0. CERT-FR content is under Etalab 2.0. Talos "
        "article bodies are copyrighted and never republished — bibliographic indexing only.",
        "")
    return layout("Sources — Harch Sentinel", body, "/sources/")


def page_methodology(limitations):
    lims = "".join(f"<li>{esc(l)}</li>" for l in limitations.get("limitations", []))
    lim_html = (f"<p>Current collection limitations (reported honestly, never faked):</p>"
                f"<ul>{lims}</ul>") if lims else "<p>No source limitations recorded at the last run.</p>"
    body = f"""
<section><div class="container">
<div class="section-head"><p class="kicker">METHODOLOGY</p>
<h2>How every record earns its place</h2>
<p class="lede">Sentinel's value is traceability. These are the exact rules the pipeline
enforces — code, not promises.</p></div>
<div class="prose">
<h2>Provenance model — four levels</h2>
<p>Every record carries one of four classifications:</p>
<ul>
<li><b>source-confirmed</b> — stated by the publishing source itself (e.g. a CVE entry in NVD).</li>
<li><b>corroborated</b> — stated by at least two independent publishers (e.g. NVD + CISA KEV, or two major outlets).</li>
<li><b>assessment</b> — Harch Sentinel's analytical judgment; always carries the supporting basis and is marked as derived.</li>
<li><b>unverified</b> — single non-primary source; carries an explicit note of what verification is pending.</li>
</ul>
<h2>Priority scoring — decomposable</h2>
<p>Vulnerabilities are ranked 0–100 by a published formula:
<b>+30</b> exploitation in the wild (CISA KEV) ·
<b>+25/+18/+8</b> CVSS ≥ 9 / ≥ 7 / ≥ 4 ·
<b>+15</b> exploitation confirmed but no CVSS published ·
<b>+15/+10/+5</b> published ≤ 7 / ≤ 30 / ≤ 90 days ago ·
<b>+5</b> remediation guidance available ·
<b>+10</b> documented regional relevance (evidence-based, never assumed).
Buckets: CRITICAL ≥ 80, HIGH ≥ 60, ELEVATED ≥ 40, WATCH otherwise. Open any
vulnerability record to see its score decomposed into reasons.</p>
<h2>The publishing workflow</h2>
<ol>
<li><b>Ingest</b> — scheduled pipeline pulls the registered sources; a failing source is recorded as a limitation, never faked.</li>
<li><b>Normalize</b> — deduplication and merge (e.g. NVD × KEV on the same CVE become one corroborated record).</li>
<li><b>Validate</b> — a provenance gate rejects any record without source, URL, dates and a legal classification; reports require review sign-off.</li>
<li><b>Publish</b> — the validated snapshot is committed; the site renders from it deterministically.</li>
</ol>
<h2>Editorial rules</h2>
<ul>
<li>No fabricated intelligence, statistics, incidents, attribution or sources — ever.</li>
<li>Generated summaries are never presented as verified facts; they are marked derived.</li>
<li>Copyrighted material is never republished — titles and links only.</li>
<li>Defensive research only: no scanning, no exploitation, no surveillance; vulnerability content stays remediation-focused.</li>
</ul>
<h2>Limitations</h2>
{lim_html}
</div>
</div></section>"""
    return layout("Methodology — Harch Sentinel", body, "/methodology/")


def page_about():
    body = f"""
<section><div class="container">
<div class="section-head"><p class="kicker">ABOUT</p>
<h2>An intelligence capability, not a dashboard</h2></div>
<div class="prose">
<p><b>Harch Sentinel</b> is the Cyber Threat Intelligence &amp; Research division of
<a href="https://harchsecurity.tech">Harch Security</a>. Its mission: collect, verify,
structure and analyze publicly available cybersecurity intelligence — initially focused
on Morocco, North Africa and the international threat landscape — and turn it into
products a security team can actually act on.</p>
<h2>What this is</h2>
<ul>
<li>A research product with real, traceable data — every record carries its source, license, retrieval timestamp and confidence classification.</li>
<li>A Morocco-focused observatory built on documented public facts only.</li>
<li>An editorial line: analytical products (reports, briefs) where every conclusion is traceable to its sources.</li>
</ul>
<h2>What this is not</h2>
<ul>
<li>Not a feed of invented incidents or decorative numbers.</li>
<li>Not a claim of access to private infrastructure, government systems or confidential incident data.</li>
<li>Not an offensive tool: strictly defensive, remediation-focused research.</li>
</ul>
<h2>Contact</h2>
<p>Research contact: <a href="mailto:sentinel@harchsecurity.tech">sentinel@harchsecurity.tech</a> ·
General: <a href="https://harchsecurity.tech/en/contact">harchsecurity.tech</a>.</p>
</div>
</div></section>"""
    return layout("About — Harch Sentinel", body, "/about/")


def page_search():
    idx_path = os.path.join(DATA, "index.json")
    if os.path.exists(idx_path):
        idx_items = json.load(open(idx_path, encoding="utf-8"))
        for it in idx_items:
            if str(it.get("u", "")).startswith("/"):
                it["u"] = BASE + it["u"]
        idx = json.dumps(idx_items, ensure_ascii=False,
                         separators=(",", ":")).replace("</", "<\\/")
    else:
        idx = "[]"
    body = f"""
<section><div class="container">
<div class="section-head"><p class="kicker">SEARCH</p>
<h2>Search the intelligence base</h2>
<p class="lede">Full-text search across every record — vulnerabilities, advisories,
observatory items and publications. Client-side, instant, no tracking.</p></div>
<div class="controls"><input type="search" id="global-q" placeholder="CVE, product, source, region…" style="min-width:340px" aria-label="Search all records"></div>
<table class="grid"><thead><tr><th>ID</th><th>Record</th><th>Severity</th><th>Classification</th><th class="hide-sm">Date</th></tr></thead>
<tbody id="global-results"><tr><td colspan="5" class="count-note">Loading…</td></tr></tbody></table>
<script type="application/json" id="sentinel-index">{idx}</script>
</div></section>"""
    return layout("Search — Harch Sentinel", body, "/search/",
                  extra_head=f"<script defer src=\"{u('/assets/app.js')}\"></script>")


def page_404():
    body = f"""<section><div class="container" style="padding:80px 22px">
<h1 style="font-family:var(--serif);font-size:44px">404 — signal lost</h1>
<p style="margin-top:14px;color:var(--ink-soft)">The page you requested does not exist.</p>
<p style="margin-top:18px"><a class="btn solid" href="{u("/")}">Back to the overview</a></p>
</div></section>"""
    return layout("404 — Harch Sentinel", body)


# ------------------------------------------------------------------ feeds


def build_feed(recs):
    items = sorted(recs, key=lambda r: r["provenance"]["published"], reverse=True)[:30]

    def xesc(s):
        return esc(s)

    entries = "".join(
        f"<item><title>{xesc(r['title'][:120])}</title>"
        f"<link>{ORIGIN}{('/vulnerabilities/' + r['rec_id'] + '/') if r['rtype'] == 'vulnerability' and r.get('cve') else ''}</link>"
        f"<guid>{xesc(r['rec_id'])}</guid>"
        f"<pubDate>{xesc(r['provenance']['published'])}</pubDate>"
        f"<description>{xesc(r['summary'][:280])}</description></item>"
        for r in items)
    return f"""<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel>
<title>Harch Sentinel — Cyber Threat Intelligence</title>
<link>{ORIGIN}</link>
<description>Traceable threat intelligence: vulnerabilities, advisories, Morocco observatory, research. A Harch Security research product.</description>
<language>en</language>
{entries}
</channel></rss>"""


def build_sitemap(recs, reports):
    urls = ["/", "/vulnerabilities/", "/advisories/", "/observatory/",
            "/reports/", "/publications/", "/sources/", "/methodology/",
            "/about/", "/search/"]
    urls += [f"/vulnerabilities/{r['rec_id']}/" for r in recs
             if r["rtype"] == "vulnerability" and r.get("_detail")]
    urls += [f"/reports/{rp['slug']}/" for rp in reports]
    today = dt.date.today().isoformat()
    body = "".join(
        f"<url><loc>{ORIGIN}{p}</loc><lastmod>{today}</lastmod></url>" for p in urls)
    return ('<?xml version="1.0" encoding="UTF-8"?>'
            f'<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{body}</urlset>')


# ------------------------------------------------------------------ main


def main(out=None):
    """Render the site.

    `out` overrides the default dist/ output directory. Vercel passes
    "public": under the Python framework preset Vercel serves public/
    as static; under the "Other" preset vercel.json outputDirectory
    points there too — one committed build, both presets served.
    """
    global OUT
    if out:
        OUT = os.path.abspath(out)
    recs = load_records()
    for r in recs:
        r["_bucket"] = ("CRITICAL" if r["priority"] >= 80 else
                        "HIGH" if r["priority"] >= 60 else
                        "ELEVATED" if r["priority"] >= 40 else "WATCH")
    vulns = sorted([r for r in recs if r["rtype"] == "vulnerability"],
                   key=lambda r: (-r["priority"], r["provenance"]["published"]))
    for r in vulns:
        r["_detail"] = True  # every vulnerability gets a full provenance page

    register = load_json(os.path.join(DATA, "sources.json"))
    lim_path = os.path.join(DATA, "limitations.json")
    limitations = load_json(lim_path) if os.path.exists(lim_path) else {}
    reports = parse_reports()

    # pages
    W("index.html", page_index(recs, reports))
    W("vulnerabilities/index.html", page_vulns(recs))
    for r in vulns:
        if r.get("_detail"):
            W(f"vulnerabilities/{r['rec_id']}/index.html", page_vuln_detail(r))
    W("advisories/index.html", page_advisories(recs))
    W("publications/index.html", page_publications(recs))
    W("observatory/index.html", page_observatory(recs))
    W("reports/index.html", page_reports(reports))
    for rp in reports:
        W(f"reports/{rp['slug']}/index.html", page_report_detail(rp))
    W("sources/index.html", page_sources(register))
    W("methodology/index.html", page_methodology(limitations))
    W("about/index.html", page_about())
    W("search/index.html", page_search())
    W("404.html", page_404())
    W("feed.xml", build_feed(recs))
    W("sitemap.xml", build_sitemap(recs, reports))
    W("robots.txt", f"User-agent: *\nAllow: /\nSitemap: {ORIGIN}/sitemap.xml\n")

    # assets
    dst = os.path.join(OUT, "assets")
    os.makedirs(dst, exist_ok=True)
    shutil.copyfile(os.path.join(HERE, "design", "main.css"),
                    os.path.join(dst, "main.css"))
    shutil.copyfile(os.path.join(HERE, "design", "app.js"),
                    os.path.join(dst, "app.js"))
    shutil.copyfile(os.path.join(HERE, "design", "favicon.svg"),
                    os.path.join(dst, "favicon.svg"))
    fdir = os.path.join(dst, "fonts")
    os.makedirs(fdir, exist_ok=True)
    for f in glob.glob(os.path.join(HERE, "design", "fonts", "*.woff2")):
        shutil.copyfile(f, os.path.join(fdir, os.path.basename(f)))
    fonts_css = "\n".join(
        f"""@font-face {{
  font-family: '{fam}';
  font-style: normal;
  font-weight: {w};
  src: url('{BASE}/assets/fonts/{fname}.woff2') format('woff2');
}}"""
        for fam, w, fname in [
            ("Source Serif 4", "500", "SourceSerif4-500-normal"),
            ("Source Serif 4", "600", "SourceSerif4-600-normal"),
            ("Source Serif 4", "700", "SourceSerif4-700-normal"),
            ("Archivo", "400", "Archivo-400-normal"),
            ("Archivo", "500", "Archivo-500-normal"),
            ("Archivo", "600", "Archivo-600-normal"),
            ("Archivo", "700", "Archivo-700-normal"),
            ("IBM Plex Mono", "400", "IBMPlexMono-400-normal"),
            ("IBM Plex Mono", "500", "IBMPlexMono-500-normal"),
            ("IBM Plex Mono", "600", "IBMPlexMono-600-normal"),
        ])
    W("assets/fonts.css", fonts_css)
    # prepend fonts import into main.css copy
    css = open(os.path.join(HERE, "design", "main.css"), encoding="utf-8").read()
    W("assets/main.css", fonts_css + "\n\n" + css)

    # summary
    n_pages = len(glob.glob(os.path.join(OUT, "**", "*.html"), recursive=True))
    print(f"build OK: {n_pages} pages, {len(recs)} records, "
          f"{len(reports)} reports, {sum(1 for r in recs if r['exploited'])} KEV")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else None)
