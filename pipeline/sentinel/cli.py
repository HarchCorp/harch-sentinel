"""sentinel CLI — ingest / validate / publish / query / run (full cycle)."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import validate
from .http import SourceUnavailable
from .normalize import normalize
from .publish import publish
from .sources import certfr, dgssi, kev, nvd, observatory, talos

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DATA = os.path.join(REPO, "data")
DB = os.path.join(REPO, "pipeline", "intel.db")

LIMITS = {"kev": None, "nvd": None, "cert-fr": 25, "talos": 10, "dgssi": 25}


def _ingest_all(data_dir: str) -> tuple[list, list[str]]:
    """Returns (records, limitations). A failing source never blocks the
    others and never gets faked — it is recorded as a limitation."""
    records, limitations = [], []

    runners = [
        ("cisa-kev", lambda: kev.ingest(LIMITS["kev"])),
        ("nvd", lambda: nvd.ingest()),
        ("cert-fr", lambda: certfr.ingest(LIMITS["cert-fr"])),
        ("cisco-talos", lambda: talos.ingest(LIMITS["talos"])),
        ("dgssi-ma", lambda: dgssi.ingest(LIMITS["dgssi"])),
        ("observatory", lambda: observatory.ingest(data_dir)),
    ]
    for name, run in runners:
        try:
            got = run()
            records.extend(got)
            print(f"  ingested {len(got):4d} records from {name}")
        except (SourceUnavailable, ValueError, Exception) as e:  # noqa: BLE001
            limitations.append(f"{name}: {type(e).__name__}: {e}"[:180])
            print(f"  SOURCE UNAVAILABLE {name}: {e}"[:180])
    return records, limitations


def _write_limitations(data_dir: str, limitations: list[str]) -> None:
    path = os.path.join(data_dir, "limitations.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"limitations": limitations}, f, ensure_ascii=False, indent=1)


def _existing_total(data_dir: str) -> int:
    """Records already published in the committed snapshot."""
    recs = os.path.join(data_dir, "records")
    if not os.path.isdir(recs):
        return 0
    return sum(1 for n in os.listdir(recs) if n.endswith(".json"))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="sentinel")
    ap.add_argument("command", choices=["run", "validate"])
    ap.add_argument("--kev-limit", type=int, default=None,
                    help="cap KEV records (debug)")
    args = ap.parse_args(argv)

    if args.kev_limit:
        LIMITS["kev"] = args.kev_limit

    if args.command == "validate":
        reg = json.load(open(os.path.join(DATA, "sources.json"), encoding="utf-8"))
        recs = observatory.ingest(DATA)
        return validate.run(recs, DATA, reg)

    print("== Harch Sentinel pipeline ==")
    records, limitations = _ingest_all(DATA)
    _write_limitations(DATA, limitations)

    # regression guard: a total outage of the 5 external sources (network,
    # egress blocks, upstream redesigns) must fail loudly instead of
    # quietly publishing an observatory-only day. Partial outages are
    # honest limitations and do NOT block publishing.
    external = sum(1 for r in records
                   if r.provenance.name != "harch-observatory")
    if external == 0 and _existing_total(DATA) > 0:
        # ::error annotation -> the scheduled-run failure email and the
        # Actions page both state the cause (total outage), not just "job
        # failed" (roadmap rank 7: alert on total outage)
        print("::error::title=SENTINEL TOTAL OUTAGE|every external source "
              "failed while a snapshot already exists — publishing a cold "
              "day is refused; see data/limitations.json")
        print("ABORTED: every external source failed while a snapshot "
              "already exists — publishing a cold day is refused; see "
              "data/limitations.json")
        return 1

    records = normalize(records)
    print(f"  normalized -> {len(records)} unique records")

    reg = json.load(open(os.path.join(DATA, "sources.json"), encoding="utf-8"))
    errors = validate.validate_records(records, reg)
    if errors:
        for e in errors:
            print("VALIDATION ERROR:", e)
        return 1

    stats = publish(records, DATA, DB)
    print("  published:", json.dumps(stats))
    print("OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
