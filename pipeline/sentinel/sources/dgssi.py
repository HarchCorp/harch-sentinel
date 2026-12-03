"""DGSSI Maroc — Bulletins de sécurité (national CSIRT publications).

Source: https://www.dgssi.gov.ma/fr/bulletins/ — the official advisory
stream of Morocco's national cybersecurity authority (maCERT operates
under DGSSI). French-language titles are quoted verbatim.

The page embeds an archive "ticker" of bulletins (date + link + title).
We ingest the most recent `limit` items. The site serves slow at times;
failures are reported as SourceUnavailable and recorded as a limitation
— never faked.
"""
from __future__ import annotations

import datetime as dt
import re

from ..http import fetch
from ..records import IntelRecord, Provenance, utcnow

PAGE_URL = "https://www.dgssi.gov.ma/fr/bulletins/"
SOURCE_ID = "dgssi-ma"
BASE = "https://www.dgssi.gov.ma"

_ITEM = re.compile(
    r'<div class="num-loi">([^<]+)</div></div>'
    r'<div class="col-8[^"]*"><a href="([^"]+)">([^<]+)</a>',
    re.S,
)


def _fr_date_to_iso(d: str) -> str:
    # "03/12/2026" (DD/MM/YYYY) -> "2026-12-03"
    m = re.match(r"(\d{1,2})/(\d{1,2})/(\d{4})", d.strip())
    if m:
        return f"{m.group(3)}-{int(m.group(2)):02d}-{int(m.group(1)):02d}"
    return ""


def ingest(limit: int = 25) -> list[IntelRecord]:
    html = fetch(PAGE_URL, timeout=90)
    items = _ITEM.findall(html)
    if not items:
        raise ValueError(
            "DGSSI bulletin structure changed — no ticker items parsed "
            f"(page length {len(html)}); update the adapter pattern")
    out, seen = [], set()
    for date_s, url, title in items:
        url = url.strip()
        title = " ".join(title.split())
        if not url.startswith("http"):
            url = BASE + url
        if url in seen:
            continue
        seen.add(url)
        slug = re.sub(r"[^a-z0-9]+", "-", url.lower()).strip("-")[-60:]
        out.append(IntelRecord(
            rec_id="DGSSI-" + slug,
            rtype="advisory",
            title=title,
            summary="Bulletin de sécurité publié par la DGSSI (Maroc) — "
                    "suivre le lien source pour le détail complet.",
            summary_origin="derived",
            provenance=Provenance(
                name=SOURCE_ID,
                url=url,
                published=_fr_date_to_iso(date_s),
                retrieved_at=utcnow(),
                license_id="dgssi-terms",
            ),
            classification="source-confirmed",
            tags=["dgssi", "morocco", "bulletin", "fr"],
            region=["MA"],
            references=[url, PAGE_URL],
        ))
        if len(out) >= limit:
            break
    return out
