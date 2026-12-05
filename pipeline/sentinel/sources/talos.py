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
from .ids import assert_unique, slug_rec_id

FEED_URL = "https://blog.talosintelligence.com/rss/"
SOURCE_ID = "cisco-talos"


def ingest(limit: int = 10) -> list[IntelRecord]:
    items = rss.parse_items(fetch(FEED_URL))
    out = []
    for it in items[:limit]:
        link = it.get("link", "")
        if not link:
            continue
        out.append(IntelRecord(
            rec_id=slug_rec_id("TALOS", link),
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
    assert_unique([r.rec_id for r in out], [r.provenance.url for r in out])
    return out
