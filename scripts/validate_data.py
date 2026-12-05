#!/usr/bin/env python3
"""Harch Sentinel — committed data snapshot validator.

Checks the published truth end-to-end, read-only, no network, stdlib only:

  1. every data/records/*.json and data/observatory/*.json parses
  2. record schema uniformity (field set, vocabularies, ISO dates,
     filename == rec_id, provenance completeness)
  3. data/index.json <-> data/records/*.json: no dangling references,
     no orphan files, per-field consistency (title/type/class/priority/
     source/date/url)
  4. data/stats.json matches reality
  5. the pipeline review gate R1–R6 (ADR-S002, pipeline/sentinel/
     validate.py) runs over every committed record — the same rules fresh
     records face at ingest time. Before chantier 49 the committed snapshot
     was only schema/index/stats-checked: a hand-edited or merge-damaged
     record could carry a provenance violation nobody would catch
     (state file finding 5).

Run it from anywhere:
    python3 scripts/validate_data.py        # exit 0 = clean, 1 = violations

CI runs it on every push/PR (see .github/workflows/ci.yml) and the daily
ingestion workflow runs it BEFORE committing a refreshed snapshot (see
.github/workflows/ingest.yml) — the exact gap that produced the 1 855
dead search links fixed in 789e064: the search index and the record
pages are written by different paths and must never diverge.
"""
from __future__ import annotations

import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
DATA = os.path.join(REPO, "data")
REC_DIR = os.path.join(DATA, "records")
OBS_DIR = os.path.join(DATA, "observatory")

EXPECTED_FIELDS = {
    "rec_id", "rtype", "title", "summary", "provenance", "classification",
    "summary_origin", "corroboration", "tags", "cve", "cvss", "cvss_version",
    "cvss_vector", "exploited", "kev_date_added", "kev_due", "ransomware_use",
    "products", "remediation", "references", "region", "priority",
    "priority_reasons", "basis", "review_note", "history",
}
PROV_FIELDS = {"name", "url", "published", "retrieved_at", "license_id"}
CLASSIFICATIONS = {"source-confirmed", "corroborated", "assessment", "unverified"}
RTYPES = {"vulnerability", "advisory", "development", "publication"}
ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}")
ISO_DT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _err(errors: list, msg: str) -> None:
    errors.append(msg)


def validate_records_dir(rec_dir: str = REC_DIR) -> tuple[dict, list]:
    """Parse + schema-check every data/records/*.json. Returns (records, errors)."""
    errors: list[str] = []
    records: dict[str, dict] = {}
    for p in sorted(glob.glob(os.path.join(rec_dir, "*.json"))):
        rid = os.path.basename(p)[:-5]
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception as e:
            _err(errors, f"PARSE FAIL {rid}.json: {e}")
            continue
        records[rid] = d

        extra = set(d) - EXPECTED_FIELDS
        missing = EXPECTED_FIELDS - set(d)
        if extra or missing:
            _err(errors, f"SCHEMA {rid}: extra={sorted(extra)} "
                         f"missing={sorted(missing)}")
            continue
        prov = d["provenance"]
        if not isinstance(prov, dict) or set(prov) != PROV_FIELDS:
            _err(errors, f"SCHEMA {rid}: provenance fields "
                         f"{sorted(set(prov) if isinstance(prov, dict) else prov)}")
            continue
        if d["classification"] not in CLASSIFICATIONS:
            _err(errors, f"VOCAB {rid}: classification={d['classification']!r}")
        if d["rtype"] not in RTYPES:
            _err(errors, f"VOCAB {rid}: rtype={d['rtype']!r}")
        if d["summary_origin"] not in ("source", "derived"):
            _err(errors, f"VOCAB {rid}: summary_origin={d['summary_origin']!r}")
        if not ISO_DATE.match(prov.get("published") or ""):
            _err(errors, f"DATE {rid}: published={prov.get('published')!r}")
        if not ISO_DT.match(prov.get("retrieved_at") or ""):
            _err(errors, f"DATE {rid}: retrieved_at={prov.get('retrieved_at')!r}")
        if not (prov.get("url") or "").startswith(("http://", "https://")):
            _err(errors, f"PROV {rid}: url={prov.get('url')!r}")
        if not isinstance(d["priority"], int) or not 0 <= d["priority"] <= 100:
            _err(errors, f"VALUE {rid}: priority={d['priority']!r}")
        if d["classification"] == "unverified" and not d.get("review_note"):
            _err(errors, f"R6 {rid}: unverified without review_note")
        if d["classification"] == "assessment" and not d.get("basis"):
            _err(errors, f"R5 {rid}: assessment without basis")
        if rid != d["rec_id"]:
            _err(errors, f"NAME {rid}: filename != rec_id {d['rec_id']!r}")
    return records, errors


def validate_observatory(obs_dir: str = OBS_DIR) -> tuple[list, list]:
    """Observatory items are partial records by design — the IntelRecord
    dataclass defaults fill the rest at ingest. Check required fields only."""
    errors: list[str] = []
    items: list[dict] = []
    required = {"rec_id", "rtype", "title", "summary", "provenance",
                "classification"}
    for p in sorted(glob.glob(os.path.join(obs_dir, "*.json"))):
        try:
            d = json.load(open(p, encoding="utf-8"))
        except Exception as e:
            _err(errors, f"PARSE FAIL {os.path.basename(p)}: {e}")
            continue
        for it in d.get("items", []):
            items.append(it)
            rid = it.get("rec_id", "?")
            missing = required - set(it)
            if missing:
                _err(errors, f"OBS SCHEMA {rid}: missing {sorted(missing)}")
                continue
            prov = it["provenance"]
            if set(prov) != PROV_FIELDS:
                _err(errors, f"OBS SCHEMA {rid}: provenance fields "
                             f"{sorted(set(prov))}")
                continue
            if not ISO_DATE.match(prov.get("published") or ""):
                _err(errors, f"OBS DATE {rid}: published={prov.get('published')!r}")
            if not ISO_DT.match(prov.get("retrieved_at") or ""):
                _err(errors, f"OBS DATE {rid}: "
                             f"retrieved_at={prov.get('retrieved_at')!r}")
            if not (prov.get("url") or "").startswith(("http://", "https://")):
                _err(errors, f"OBS PROV {rid}: url={prov.get('url')!r}")
            if it.get("classification") not in CLASSIFICATIONS:
                _err(errors, f"OBS {rid}: "
                             f"classification={it.get('classification')!r}")
            if it.get("rtype") != "development":
                _err(errors, f"OBS {rid}: rtype={it.get('rtype')!r}")
    return items, errors


def _index(idx_path: str = os.path.join(DATA, "index.json")) -> list:
    if not os.path.exists(idx_path):
        return []
    return json.load(open(idx_path, encoding="utf-8"))


def validate_index(records: dict, index: list,
                   idx_path: str = os.path.join(DATA, "index.json")) -> list:
    """index.json <-> record files: no dangling refs, no orphans,
    per-field consistency."""
    errors: list[str] = []
    if not os.path.exists(idx_path):
        if records:
            _err(errors, "MISSING data/index.json while "
                         f"{len(records)} record files exist")
        return errors
    idx_ids = [it.get("id") for it in index]
    if len(idx_ids) != len(set(idx_ids)):
        dupes = sorted({i for i in idx_ids if idx_ids.count(i) > 1})
        _err(errors, f"INDEX: duplicate entries {dupes[:5]}")

    dangling = set(idx_ids) - set(records)
    for i in sorted(dangling)[:10]:
        _err(errors, f"DANGLING index.json entry without record file: {i}")
    if len(dangling) > 10:
        _err(errors, f"DANGLING ... and {len(dangling) - 10} more")
    orphans = set(records) - set(idx_ids)
    for i in sorted(orphans)[:10]:
        _err(errors, f"ORPHAN record file not in index.json: {i}")
    if len(orphans) > 10:
        _err(errors, f"ORPHAN ... and {len(orphans) - 10} more")

    for it in index:
        d = records.get(it.get("id"))
        if not d:
            continue
        for key, want in (("t", d["title"]), ("k", d["rtype"]),
                          ("c", d["classification"]), ("p", d["priority"]),
                          ("s", d["provenance"]["name"]),
                          ("d", d["provenance"]["published"]),
                          ("e", d["exploited"])):
            if it.get(key) != want:
                _err(errors, f"INDEX MISMATCH {d['rec_id']}: "
                             f"{key}={it.get(key)!r} != {want!r}")
        if d["rtype"] == "vulnerability" and d.get("cve"):
            want_u = f"/vulnerabilities/{d['cve']}/"
            if it.get("u") != want_u:
                _err(errors, f"INDEX MISMATCH {d['rec_id']}: "
                             f"u={it.get('u')!r} != {want_u!r}")
    return errors


def validate_stats(records: dict, index_len: int,
                   stats_path: str = os.path.join(DATA, "stats.json")) -> list:
    errors: list[str] = []
    if not os.path.exists(stats_path):
        _err(errors, "MISSING data/stats.json")
        return errors
    stats = json.load(open(stats_path, encoding="utf-8"))
    real = {
        "total": len(records),
        "vulnerabilities": sum(1 for d in records.values()
                               if d["rtype"] == "vulnerability"),
        "exploited": sum(1 for d in records.values() if d.get("exploited")),
        "advisories": sum(1 for d in records.values()
                          if d["rtype"] == "advisory"),
        "developments": sum(1 for d in records.values()
                            if d["rtype"] == "development"),
        "publications": sum(1 for d in records.values()
                            if d["rtype"] == "publication"),
    }
    for k, v in real.items():
        if stats.get(k) != v:
            _err(errors, f"STATS {k}: stats.json={stats.get(k)} reality={v}")
    if stats.get("total") != index_len:
        _err(errors, f"STATS total={stats.get('total')} "
                     f"!= index entries={index_len}")
    return errors


def validate_provenance(records: dict, sources_path: str = None) -> tuple[list, int]:
    """Run the pipeline review gate R1–R6 (ADR-S002) over every committed
    record. Returns (errors, n_records_checked). Fail-closed: a missing
    register or an unimportable gate is itself an error."""
    if sources_path is None:
        sources_path = os.path.join(DATA, "sources.json")
    if not os.path.exists(sources_path):
        return [f"R-GATE: sources register missing ({sources_path}) — "
                "R1 cannot be verified"], 0
    sys.path.insert(0, os.path.join(REPO, "pipeline"))
    try:
        from sentinel.records import IntelRecord
        from sentinel.validate import validate_records as gate
    except Exception as e:  # noqa: BLE001
        return [f"R-GATE: pipeline validator not importable ({e})"], 0
    try:
        register = json.load(open(sources_path, encoding="utf-8"))
        recs = [IntelRecord.from_dict(d) for d in records.values()]
    except Exception as e:  # noqa: BLE001
        return [f"R-GATE: snapshot/register unreadable ({e})"], 0
    errors = [f"R-GATE {e}" for e in gate(recs, register)]
    return errors, len(recs)


def main() -> int:
    records, errors = validate_records_dir()
    _items, obs_errors = validate_observatory()
    errors += obs_errors
    idx_path = os.path.join(DATA, "index.json")
    index = _index(idx_path)
    errors += validate_index(records, index, idx_path)
    errors += validate_stats(records, len(index))
    gate_errors, gate_n = validate_provenance(records)
    errors += gate_errors

    by_src: dict[str, int] = {}
    for d in records.values():
        by_src[d["provenance"]["name"]] = by_src.get(
            d["provenance"]["name"], 0) + 1

    print("== harch-sentinel data snapshot validation ==")
    print(f"record files       : {len(records)}")
    print(f"index.json entries : {len(index)}")
    print(f"provenance gate    : R1–R6 over {gate_n} committed records")
    print(f"sources            : {by_src}")
    if errors:
        print(f"FAIL — {len(errors)} violation(s):")
        for e in errors[:40]:
            print("  *", e)
        if len(errors) > 40:
            print(f"  ... and {len(errors) - 40} more")
        return 1
    print("PASS — records, index and stats are consistent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
