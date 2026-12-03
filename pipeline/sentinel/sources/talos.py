"""Cisco Talos research blog — titles, links and dates only.

Vendor blog content is copyrighted: we index the bibliographic line
(title / link / date / categories), never the article body. Readers
follow the link to the source.
Feed: https://blog.talosintelligence.com/rss/
"""
from __future__ import annotations

import re

from .. import rss
from ..http import fetch
from ..records import IntelRecord, Provenance, utcnow
from .certfr import _pubdate_to_iso

FEED_URL = "https://blog.talosintelligence.com/rss/"
SOURCE_ID = "cisco-talos"


def ingest(limit: int = 10) -> list[IntelRecord]:
    items = rss.parse_items(fetch(FEED_URL))
    out = []
    for it in items[:limit]:
        link = it.get("link", "")
        if not link:
            continue
        slug = re.sub(r"[^a-z0-9]+", "-", link.lower()).strip("-")[-60:]
        out.append(IntelRecord(
            rec_id="TALOS-" + slug,
            rtype="publication",
            title=it.get("title", "").strip(),
            summary="Research publication by Cisco Talos — follow the source link. "
                    "Indexed bibliographic line only (copyrighted content).",
            summary_origin="derived",
            provenance=Provenance(
                name=SOURCE_ID,
                url=link,
                published=_pubdate_to_iso(it.get("pubDate", "")),
                retrieved_at=utcnow(),
                license_id="link-only",
            ),
            classification="source-confirmed",
            tags=["talos", "research"] + [c for c in [it.get("category")] if c],
            references=[link],
        ))
    return out
