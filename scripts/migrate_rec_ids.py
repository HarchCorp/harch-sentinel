#!/usr/bin/env python3
"""Chantier 51 — one-time snapshot migration to path-anchored rec_ids.

The old DGSSI/TALOS derivation (slug over the whole URL, last 60 chars)
baked the host into every id and truncated mid-word. This script migrates
the committed snapshot to the new stable ids (ADR-S003):

  1. for every data/records/{DGSSI,TALOS}-*.json, recompute the id with
     sources.ids.slug_rec_id from the record's own provenance.url;
  2. abort (exit 2, no writes) if any NEW id collides across distinct URLs
     or equals a non-migrated id — a manual decision is then required;
  3. rewrite rec_id inside the record JSON, git-mv the file to the new name;
  4. regenerate data/index.json entry ids (and 'u' page urls are
     unaffected: advisories/publications point to source URLs).

Idempotent: records already on the new scheme pass through untouched.
Run from the repo root:  python3 scripts/migrate_rec_ids.py
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
REC_DIR = os.path.join(REPO, "data", "records")
sys.path.insert(0, os.path.join(REPO, "pipeline"))

from sentinel.sources.ids import slug_rec_id  # noqa: E402

PREFIXES = ("DGSSI", "TALOS")


def git(*args: str) -> str:
    return subprocess.run(["git", "-C", REPO, *args], check=True,
                           capture_output=True, text=True).stdout


def main() -> int:
    files = sorted(f for f in os.listdir(REC_DIR)
                   if f.endswith(".json") and f.startswith(PREFIXES))
    plan: list[tuple[str, str, str]] = []  # (old file, new file, new id)
    new_ids: dict[str, str] = {}  # new id -> source URL (collision guard)
    other_ids: set[str] = set()  # ids of NON-migrated records (CVE-, CERTFR-, OBS-)

    for name in os.listdir(REC_DIR):
        if name.endswith(".json") and not name.startswith(PREFIXES):
            other_ids.add(name[:-5])

    for fname in files:
        path = os.path.join(REC_DIR, fname)
        d = json.load(open(path, encoding="utf-8"))
        url = d["provenance"]["url"]
        prefix = fname.split("-", 1)[0]
        new_id = slug_rec_id(prefix, url)
        if new_id in new_ids and new_ids[new_id] != url:
            print(f"ABORT: collision {new_id} between "
                  f"{new_ids[new_id]} and {url}")
            return 2
        if new_id in other_ids:
            print(f"ABORT: new id {new_id} clashes with existing "
                  f"non-migrated record")
            return 2
        new_ids[new_id] = url
        if new_id == d["rec_id"]:
            continue  # already migrated
        plan.append((fname, new_id + ".json", new_id))

    if not plan:
        print(f"Nothing to migrate ({len(files)} records already stable).")
        return 0

    print(f"Migrating {len(plan)} of {len(files)} records:")
    for old, new, nid in plan:
        path = os.path.join(REC_DIR, old)
        d = json.load(open(path, encoding="utf-8"))
        d["rec_id"] = nid
        with open(path, "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, indent=1, sort_keys=True)
        git("mv", os.path.join("data", "records", old),
            os.path.join("data", "records", new))
        print(f"  {old}\n    -> {new}")

    # index.json: swap ids for migrated records (other fields unchanged —
    # validated afterwards by scripts/validate_data.py)
    idx_path = os.path.join(REPO, "data", "index.json")
    index = json.load(open(idx_path, encoding="utf-8"))
    remap = {old[:-5]: nid for old, _new, nid in plan}
    for it in index:
        if it.get("id") in remap:
            it["id"] = remap[it["id"]]
    with open(idx_path, "w", encoding="utf-8") as f:
        json.dump(index, f, ensure_ascii=False)
    print(f"index.json: {len(remap)} ids remapped")

    # uniqueness of the final id space
    ids = [n[:-5] for n in os.listdir(REC_DIR) if n.endswith(".json")]
    assert len(ids) == len(set(ids)), "duplicate ids after migration"
    print(f"OK — {len(ids)} unique ids in the snapshot")
    return 0


if __name__ == "__main__":
    sys.exit(main())
