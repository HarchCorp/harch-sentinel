"""Publishing: score, validate, export to data/records + build inputs.

This is the end of the internal workflow: ingest -> (review) -> publish.
Everything the site renders comes from here — deterministic, diffable,
committed to git.
"""
from __future__ import annotations

import json
import os

from . import scoring
from .records import IntelRecord
from .store import Store


def publish(records: list[IntelRecord], data_dir: str, db_path: str,
            validate_fn=None) -> dict:
    # 1. score
    for rec in records:
        rec.priority, rec.priority_reasons = scoring.score(rec)
        rec.touch("published")

    # 2. validation gate
    source_register = _load_json(os.path.join(data_dir, "sources.json"))
    if validate_fn is not None:
        errors = validate_fn(records, source_register)
        if errors:
            raise RuntimeError(f"validation failed: {errors[:5]}")

    # 3. SQLite store (queryable working memory)
    store = Store(db_path)
    for rec in records:
        store.upsert(rec)
    all_recs = store.all_records()
    store.close()

    # 4. JSON truth on disk
    recs_dir = os.path.join(data_dir, "records")
    os.makedirs(recs_dir, exist_ok=True)
    for rec in all_recs:
        with open(os.path.join(recs_dir, rec.rec_id + ".json"), "w",
                  encoding="utf-8") as f:
            json.dump(rec.to_dict(), f, ensure_ascii=False, indent=1, sort_keys=True)

    # 5. search index + counts (site build inputs)
    index = [{
        "id": r.rec_id, "t": r.title, "k": r.rtype,
        "c": r.classification, "p": r.priority, "b": scoring.bucket(r.priority),
        "d": r.provenance.published, "s": r.provenance.name,
        "e": r.exploited, "cv": r.cvss, "rg": r.region,
        "u": _page_url(r),
    } for r in all_recs]
    with open(os.path.join(data_dir, "index.json"), "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False)

    stats = {
        "total": len(all_recs),
        "vulnerabilities": sum(1 for r in all_recs if r.rtype == "vulnerability"),
        "exploited": sum(1 for r in all_recs if r.exploited),
        "advisories": sum(1 for r in all_recs if r.rtype == "advisory"),
        "developments": sum(1 for r in all_recs if r.rtype == "development"),
        "publications": sum(1 for r in all_recs if r.rtype == "publication"),
        "sources": len({r.provenance.name for r in all_recs}),
    }
    with open(os.path.join(data_dir, "stats.json"), "w", encoding="utf-8") as f:
        json.dump(stats, f, ensure_ascii=False, indent=1)
    return stats


def _page_url(rec: IntelRecord) -> str:
    if rec.rtype == "vulnerability" and rec.cve:
        return f"/vulnerabilities/{rec.cve}/"
    if rec.rtype == "development":
        return "/observatory/"
    if rec.rtype == "publication":
        return "/publications/"
    return "/advisories/"


def _load_json(path: str) -> dict:
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {}
