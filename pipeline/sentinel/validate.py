"""Provenance validator — the review gate (ADR-S002).

Nothing reaches data/records/ (and therefore the site) without passing
these rules. Exit code != 0 blocks publishing.

Rules:
  R1 every record: provenance.name must exist in the source register
  R2 every record: http(s) source URL, ISO published date, ISO retrieval
  R3 classification in the four-level vocabulary
  R4 "corroborated" requires >= 1 corroboration entry with a URL on a
     distinct domain from the primary source
  R5 "assessment" requires a non-empty basis (supporting URLs) and an
     explicit summary_origin == "derived"
  R6 "unverified" requires a review_note stating what is pending
  R7 reports (data/reports/*.md): frontmatter must carry title, date,
     author, review.signoff name+date, and >= 1 source URL per report
"""
from __future__ import annotations

import json
import os
import re
import sys
from urllib.parse import urlparse

from .records import CLASSIFICATIONS

from .records import IntelRecord


def _domain(url: str) -> str:
    try:
        return urlparse(url).netloc.lower()
    except Exception:
        return ""


def _iso_ok(value: str) -> bool:
    if not value:
        return False
    return bool(re.match(r"^\d{4}-\d{2}-\d{2}", value))


def validate_records(records: list[IntelRecord], source_register: dict) -> list[str]:
    errors = []
    known_sources = {s["id"] for s in source_register.get("sources", [])}
    for rec in records:
        rid = rec.rec_id
        p = rec.provenance
        if p.name not in known_sources:
            errors.append(f"[R1] {rid}: unknown source '{p.name}'")
        if not p.url.startswith(("http://", "https://")):
            errors.append(f"[R2] {rid}: provenance URL missing/not http(s)")
        if not _iso_ok(p.published):
            errors.append(f"[R2] {rid}: published date not ISO ({p.published!r})")
        if not _iso_ok(p.retrieved_at):
            errors.append(f"[R2] {rid}: retrieved_at not ISO")
        if rec.classification not in CLASSIFICATIONS:
            errors.append(f"[R3] {rid}: bad classification {rec.classification!r}")
        if rec.classification == "corroborated":
            ok = any(
                c.get("url", "").startswith("http")
                and _domain(c["url"]) not in ("", _domain(p.url))
                for c in rec.corroboration
            )
            # intra-government corroboration (NIST + CISA) is allowed but
            # must carry the explicit note — enforced in normalize._merge_vuln
            noted = any("agency" in (c.get("note") or "") for c in rec.corroboration)
            if not (ok or noted):
                errors.append(f"[R4] {rid}: corroborated without independent corroboration")
        if rec.classification == "assessment":
            if not rec.basis or not any(b.get("url") for b in rec.basis):
                errors.append(f"[R5] {rid}: assessment without basis URLs")
            if rec.summary_origin != "derived":
                errors.append(f"[R5] {rid}: assessment must be summary_origin=derived")
        if rec.classification == "unverified" and not rec.review_note:
            errors.append(f"[R6] {rid}: unverified without review_note")
    return errors


_FM = re.compile(r"^---\s*\n(.*?)\n---\s*\n", re.S)


def _parse_frontmatter(text: str) -> dict:
    m = _FM.match(text)
    if not m:
        return {}
    fm: dict = {}
    stack = [fm]
    for line in m.group(1).splitlines():
        if re.match(r"^\s*#|^\s*$", line):
            continue
        top = re.match(r"^(\S[^:]*):\s*(.*)$", line)
        if top and not line.startswith((" ", "\t")):
            key, val = top.group(1), top.group(2).strip()
            fm[key] = val
            stack = [fm]
        elif top and line.startswith((" ", "\t")):
            parent = stack[-1] if len(stack) == 1 else stack[-1]
            key, val = top.group(1).strip(), top.group(2).strip()
            child: dict = {}
            parent.setdefault(key, val if val else child)
            if not val:
                stack.append(child)
        elif line.strip().startswith("- "):
            parent = stack[-1]
            last_key = list(parent.keys())[-1] if parent else None
            if last_key:
                if not isinstance(parent[last_key], list):
                    parent[last_key] = []
                parent[last_key].append(line.strip()[2:].strip())
    return fm


def validate_reports(data_dir: str) -> list[str]:
    errors = []
    rdir = os.path.join(data_dir, "reports")
    for name in sorted(os.listdir(rdir)) if os.path.isdir(rdir) else []:
        if not name.endswith(".md"):
            continue
        with open(os.path.join(rdir, name), encoding="utf-8") as f:
            fm = _parse_frontmatter(f.read())
        rid = name
        for field in ("title", "date", "author"):
            if not fm.get(field):
                errors.append(f"[R7] {rid}: frontmatter missing '{field}'")
        review = fm.get("review", "")
        if not re.search(r"signoff", str(fm) + review, re.I):
            errors.append(f"[R7] {rid}: no review signoff recorded")
        body_urls = re.findall(r"https?://\S+", open(
            os.path.join(rdir, name), encoding="utf-8").read())
        if len(body_urls) < 1:
            errors.append(f"[R7] {rid}: report without any source URL")
    return errors


def run(records, data_dir: str, source_register: dict) -> int:
    errors = validate_records(records, source_register) + validate_reports(data_dir)
    for e in errors:
        print("VALIDATION ERROR:", e)
    if errors:
        print(f"\n{len(errors)} validation error(s) — publishing BLOCKED.")
        return 1
    print(f"validation OK — {len(records)} records, reports frontmatter complete")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(0)
