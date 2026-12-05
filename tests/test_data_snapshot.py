"""Committed data snapshot integrity — scripts/validate_data.py as a gate.

The search index (data/index.json), the record files (data/records/) and
the counts (data/stats.json) are written by different code paths; if they
diverge, the site serves dead search links (the exact class of the 1 855
dead links fixed in 789e064). These tests make the divergence a CI
failure.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "scripts"))

import validate_data  # noqa: E402


def _record(rid, **kw):
    d = {
        "rec_id": rid, "rtype": "advisory", "title": f"Record {rid}",
        "summary": "A valid record.", "classification": "source-confirmed",
        "summary_origin": "source", "corroboration": [], "tags": [],
        "cve": None, "cvss": None, "cvss_version": None, "cvss_vector": None,
        "exploited": False, "kev_date_added": None, "kev_due": None,
        "ransomware_use": None, "products": [], "remediation": None,
        "references": ["https://example.com/a"], "region": [],
        "priority": 15, "priority_reasons": ["published 2 day(s) ago"],
        "basis": [], "review_note": None, "history": [],
        "provenance": {
            "name": "cert-fr", "url": "https://www.cert.cyber.gouv.fr/x",
            "published": "2026-12-01", "retrieved_at": "2026-12-04T00:00:00Z",
            "license_id": "etalab-2.0"},
    }
    d.update(kw)
    return d


def test_validator_passes_on_committed_snapshot():
    """The real committed snapshot must be consistent (skipped if absent)."""
    recs_dir = os.path.join(REPO, "data", "records")
    if not os.path.isdir(recs_dir) or not os.listdir(recs_dir):
        import pytest
        pytest.skip("no data snapshot yet — run the pipeline first")
    rc = subprocess.run(
        [sys.executable, os.path.join(REPO, "scripts", "validate_data.py")],
        capture_output=True, text=True)
    assert rc.returncode == 0, rc.stdout + rc.stderr


def test_validator_catches_divergence(tmp_path):
    """Orphan record file + dangling index entry + wrong stats must all be
    reported."""
    recs = tmp_path / "records"
    recs.mkdir()
    (recs / "A.json").write_text(json.dumps(_record("A")), encoding="utf-8")
    (recs / "ORPHAN.json").write_text(
        json.dumps(_record("ORPHAN")), encoding="utf-8")  # not in index

    index = [{"id": "A", "t": "Record A", "k": "advisory",
              "c": "source-confirmed", "p": 15, "b": "WATCH",
              "d": "2026-12-01", "s": "cert-fr", "e": False, "cv": None,
              "rg": [], "u": "/advisories/"},
             {"id": "DANGLING", "t": "ghost", "k": "advisory",
              "c": "source-confirmed", "p": 15, "b": "WATCH",
              "d": "2026-12-01", "s": "cert-fr", "e": False, "cv": None,
              "rg": [], "u": "/advisories/"}]  # no file
    idx_path = str(tmp_path / "index.json")
    with open(idx_path, "w", encoding="utf-8") as f:
        json.dump(index, f)
    stats_path = str(tmp_path / "stats.json")
    with open(stats_path, "w", encoding="utf-8") as f:
        json.dump({"total": 999}, f)

    records, errors = validate_data.validate_records_dir(str(recs))
    assert not errors
    errors += validate_data.validate_index(records, index, idx_path)
    errors += validate_data.validate_stats(records, len(index), stats_path)

    joined = "\n".join(errors)
    assert "ORPHAN" in joined          # file not in index
    assert "DANGLING" in joined        # index entry without a file
    assert "STATS total=999" in joined  # counts must match reality


def test_validator_runs_provenance_gate(tmp_path):
    """The R1–R6 review gate (ADR-S002) runs over committed records: an
    unknown source id (R1) and a corroborated record without independent
    corroboration (R4) must both be caught."""
    bad_source = _record("X1")
    bad_source["provenance"] = dict(bad_source["provenance"],
                                    name="no-such-source")
    same_domain = _record("X2", classification="corroborated",
                          corroboration=[{"name": "cert-fr",
                                           "url": "https://www.cert.cyber.gouv.fr/same",
                                           "published": "2026-12-01"}])
    records = {"X1": bad_source, "X2": same_domain}
    register_path = tmp_path / "sources.json"
    register_path.write_text(json.dumps(
        {"sources": [{"id": "cert-fr"}]}), encoding="utf-8")

    errors, n = validate_data.validate_provenance(records, str(register_path))
    joined = "\n".join(errors)
    assert n == 2
    assert "[R1] X1" in joined or "R1] X1" in joined  # unknown source id
    assert "[R4] X2" in joined or "R4] X2" in joined  # no independent domain

    # a clean record against the same register passes the gate
    good = {"A": _record("A")}
    errors, n = validate_data.validate_provenance(good, str(register_path))
    assert errors == [] and n == 1

    # fail-closed: a missing register is itself an error
    errors, n = validate_data.validate_provenance(good, str(tmp_path / "absent.json"))
    assert errors and "R-GATE" in errors[0] and n == 0


def test_validator_catches_schema_drift(tmp_path):
    recs = tmp_path / "records"
    recs.mkdir()
    bad = _record("B", unknown_field="x")
    bad.pop("priority")                 # missing required field
    (recs / "B.json").write_text(json.dumps(bad), encoding="utf-8")

    vocab = _record("C")                # passes the field-set check…
    vocab["classification"] = "probably-fine"  # …but outside the vocabulary
    (recs / "C.json").write_text(json.dumps(vocab), encoding="utf-8")

    records, errors = validate_data.validate_records_dir(str(recs))
    joined = "\n".join(errors)
    assert "SCHEMA B" in joined
    assert "VOCAB C" in joined
    assert set(records) == {"B", "C"}  # both parse; the error list carries the drift
