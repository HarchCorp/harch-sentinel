"""Publishing: score, validate, export to data/records + build inputs.

This is the end of the internal workflow: ingest -> (review) -> publish.
Everything the site renders comes from here — deterministic, diffable,
committed to git.

Continuity rule (ADR-S001: JSON is the published truth): the committed
snapshot (data/records/*.json) IS the working memory. The SQLite store is a
local cache (gitignored), so every scheduled run starts cold — publish
therefore RESETS the store and seeds it from the committed snapshot before
adding this run's records. Without it, records that roll out of a source window (NVD
7-day window, CERT-FR 40-item feed, DGSSI page, Talos feed) keep their file
on disk but vanish from index.json/stats.json — the site, the search index
and the stats silently diverge (orphan files, frozen scores). The reset also
makes publish a PURE function of (snapshot, fresh records): rows left in the
cache by a previous run against a different data_dir can no longer leak into
this run's published output.

Cross-run enrichment (roadmap rank 7): a fresh record for a CVE that already
exists in the snapshot under a different source merges via
normalize.merge_cross_run (ADR-S002 rules) — a KEV arrival ENRICHES the
seeded NVD record (CVSS/summary/references retained, corroboration added)
instead of overwriting it.
"""
from __future__ import annotations

import json
import os

from . import scoring
from .normalize import merge_cross_run
from .records import IntelRecord
from .store import Store


def _load_existing(recs_dir: str) -> list[IntelRecord]:
    """Load the committed snapshot as the base of this run's store."""
    out: list[IntelRecord] = []
    if not os.path.isdir(recs_dir):
        return out
    for name in sorted(os.listdir(recs_dir)):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(recs_dir, name), encoding="utf-8") as f:
                out.append(IntelRecord.from_dict(json.load(f)))
        except Exception as e:  # a corrupt committed file must not kill the run
            print(f"  WARNING: cannot seed {name}: {type(e).__name__}: {e}")
    return out


def publish(records: list[IntelRecord], data_dir: str, db_path: str,
            validate_fn=None) -> dict:
    recs_dir = os.path.join(data_dir, "records")

    # 1. working memory: the store is rebuilt every run from the committed
    #    snapshot enriched by this run's records — never from whatever the
    #    cache happened to contain (reset first: purity over leftovers).
    #    On a shared rec_id from different sources the fresh record MERGES
    #    with the committed one (KEV-after-NVD enrichment, not overwrite).
    store = Store(db_path)
    store.reset()
    merged = merge_cross_run(_load_existing(recs_dir), records)
    for rec in merged:
        store.upsert(rec)
    all_recs = store.all_records()

    # 2. score the whole published set, so "published N day(s) ago" reasons
    #    stay fresh for every record, not just this run's
    for rec in all_recs:
        rec.priority, rec.priority_reasons = scoring.score(rec)
        rec.touch("published")
        store.upsert(rec)
    store.close()

    # 3. validation gate
    if validate_fn is not None:
        source_register = _load_json(os.path.join(data_dir, "sources.json"))
        errors = validate_fn(all_recs, source_register)
        if errors:
            raise RuntimeError(f"validation failed: {errors[:5]}")

    # 4. JSON truth on disk
    os.makedirs(recs_dir, exist_ok=True)
    for rec in all_recs:
        with open(os.path.join(recs_dir, rec.rec_id + ".json"), "w",
                  encoding="utf-8") as f:
            json.dump(rec.to_dict(), f, ensure_ascii=False, indent=1, sort_keys=True)

    # 5. search index + counts (site build inputs) — same set as the files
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
