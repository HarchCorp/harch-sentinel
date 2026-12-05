"""Stable rec_id derivation from a source URL (shared by adapters).

Rules (ADR-S003 — stable record identity):
- the id anchors on the URL *path*'s last segment (the CMS item slug),
  never on the host or the scheme — a host change (www. ↔ bare,
  http → https) must not fork a single id;
- the slug is normalized (lowercase, non-alphanumerics → "-") and capped
  at 120 chars (headroom: the longest slug observed to date is 101 —
  WordPress slugs this long are already exceptional; a cap change is a
  one-time migration and truncation collisions are caught by
  assert_unique below, never silent);
- fail-closed on collisions: two distinct URLs mapping to one id is an
  error, never a silent merge ("newest retrieval wins" in normalize
  would otherwise drop one bulletin without a trace).

The old derivation (slug over the WHOLE URL, last 60 chars) baked the
host into every id and truncated mid-word — ids changed wholesale on any
host/path-prefix change and two distinct items could share a truncated
tail. Fixed in chantier 51; DGSSI and TALOS records were migrated.
"""
from __future__ import annotations

import re

MAX_SLUG = 120  # longest real slug seen to date: 101 chars; headroom for CMS verbosity


def slug_rec_id(prefix: str, url: str) -> str:
    """`slug_rec_id("DGSSI", url)` -> "DGSSI-vulnerabilite-dans-apache-struts-1"."""
    path = url.split("://", 1)[-1].split("/", 1)[-1].rstrip("/")
    tail = path.rsplit("/", 1)[-1]
    slug = re.sub(r"[^a-z0-9]+", "-", tail.lower()).strip("-")[:MAX_SLUG]
    if not slug:
        raise ValueError(f"{prefix} URL has no usable path segment: {url}")
    return f"{prefix}-{slug}"


def assert_unique(ids: list[str], urls: list[str]) -> None:
    """Fail-closed collision guard: identical id from distinct URLs is an
    adapter bug (truncation collision, dedup miss) and must stop the run."""
    seen: dict[str, str] = {}
    for rid, url in zip(ids, urls):
        if rid in seen and seen[rid] != url:
            raise ValueError(
                f"rec_id collision: {rid} for both {seen[rid]} and {url} "
                "— refusing to silently merge distinct items")
        seen[rid] = url
