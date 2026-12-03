"""Morocco Cyber Observatory — curated, evidence-backed developments.

These records are authored in data/observatory/*.json by the research
team from verified public sources (every fact carries its URL). The
pipeline validates them (see validate.py) but never generates them.
Classification is set per-item according to the evidence, following
ADR-S002 — including honest "unverified" labels where warranted.
"""
from __future__ import annotations

import glob
import json
import os

from ..records import IntelRecord


def ingest(data_dir: str) -> list[IntelRecord]:
    out = []
    for path in sorted(glob.glob(os.path.join(data_dir, "observatory", "*.json"))):
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        for d in raw.get("items", []):
            rec = IntelRecord.from_dict(d)
            rec.rtype = "development"
            out.append(rec)
    return out
