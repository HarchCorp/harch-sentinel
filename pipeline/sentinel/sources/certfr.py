"""CERT-FR (ANSSI, France) — national CERT advisories and alerts.

Feed: https://www.cert.cyber.gouv.fr/feed/ (RSS 2.0, 40 items).
License: Etalab 2.0 (open license) unless third-party IP is noted.
The most regionally relevant state-CERT feed for francophone North Africa.
"""
from __future__ import annotations

import re
import datetime as dt

from .. import rss
from ..http import fetch
from ..records import IntelRecord, Provenance, utcnow
from .ids import slug_rec_id

FEED_URL = "https://www.cert.cyber.gouv.fr/feed/"
SOURCE_ID = "cert-fr"

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}


def _pubdate_to_iso(pub: str) -> str:
    # "Mon, 12 Oct 2026 00:00:00 +0000" -> "2026-10-12"
    m = re.search(r"(\d{1,2})\s+([A-Za-z]{3})\s+(\d{4})", pub)
    if m and m.group(2) in _MONTHS:
        return f"{m.group(3)}-{_MONTHS[m.group(2)]:02d}-{int(m.group(1)):02d}"
    return ""


def _ref_from_link(link: str) -> str:
    # https://www.cert.cyber.gouv.fr/alerte/CERTFR-2026-ALE-012/
    m = re.search(r"(CERTFR-\d{4}-(?:ALE|AVI|ACT)-\d+)", link, re.I)
    if m:
        return m.group(1).upper()
    # Fallback for a link without the canonical reference: path-anchored
    # slug (ADR-S003) — never the host-baked whole-URL slug that made
    # DGSSI/TALOS ids unstable (chantier 51).
    return slug_rec_id("CERTFR", link)


def _kind(link: str) -> str:
    if "/alerte/" in link:
        return "alert"
    if "/avis/" in link:
        return "advisory"
    return "news"


def ingest(limit: int = 25) -> list[IntelRecord]:
    items = rss.parse_items(fetch(FEED_URL))
    out = []
    for it in items[:limit]:
        link = it.get("link", "")
        if not link:
            continue
        kind = _kind(link)
        published = _pubdate_to_iso(it.get("pubDate", ""))
        out.append(IntelRecord(
            rec_id=_ref_from_link(link),
            rtype="advisory",
            title=it.get("title", "").strip(),
            summary=(it.get("description") or "").strip()[:400],
            summary_origin="source",
            provenance=Provenance(
                name=SOURCE_ID,
                url=link,
                published=published,
                retrieved_at=utcnow(),
                license_id="etalab-2.0",
            ),
            classification="source-confirmed",
            tags=["cert-fr", kind, "france"],
            references=[link],
        ))
    return out
