"""Tolerant RSS 2.0 parser (stdlib only).

CERT-FR's feed contains named HTML entities (&nbsp; &hellip;) that
xml.etree refuses; we parse with regex + html.unescape instead. Good
enough for well-formed RSS 2.0, fails loudly on structural change.
"""
from __future__ import annotations

import html
import re


def parse_items(text: str) -> list[dict]:
    items = []
    for m in re.finditer(r"<item>(.*?)</item>", text, re.S):
        blk = m.group(1)
        it: dict = {}
        for f in ("title", "link", "description", "pubDate", "category", "guid"):
            fm = re.search(r"<%s[^>]*>(.*?)</%s>" % (f, f), blk, re.S)
            if fm:
                v = re.sub(r"<!\[CDATA\[(.*?)\]\]>", r"\1", fm.group(1), flags=re.S)
                it[f] = html.unescape(v).strip()
        if it.get("title") and it.get("link"):
            items.append(it)
    return items


def parse_channel_title(text: str) -> str:
    m = re.search(r"<channel>.*?<title>(.*?)</title>", text, re.S)
    return html.unescape(m.group(1)).strip() if m else ""
