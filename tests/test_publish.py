"""Publishing continuity — the committed snapshot is the working memory.

Regression tests for the cold-store bug: pipeline/intel.db is gitignored,
so every scheduled run starts with an empty store. publish() must seed
from data/records/*.json so that records which roll out of a source
window (NVD 7-day window, CERT-FR feed, DGSSI page) stay in the index
instead of becoming orphan files.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "pipeline"))

from conftest import make_record  # noqa: E402

from sentinel import cli  # noqa: E402
from sentinel.publish import publish  # noqa: E402
from sentinel.records import Provenance  # noqa: E402


def _sources(tmp_path):
    tmp_path.joinpath("sources.json").write_text(json.dumps({
        "sources": [{"id": "cert-fr"}, {"id": "harch-observatory"}]
    }), encoding="utf-8")
    return tmp_path


def test_cold_store_run_keeps_committed_records(tmp_path):
    """Run A publishes X; a later cold run publishes only Y — the
    snapshot must contain BOTH, and index/stats must match the files."""
    data = _sources(tmp_path)

    a = make_record(rec_id="CERTFR-2026-AVI-2001", title="Run A record")
    publish([a], str(data), str(tmp_path / "a.db"))

    b = make_record(rec_id="CERTFR-2026-AVI-2002", title="Run B record")
    stats = publish([b], str(data), str(tmp_path / "b.db"))  # cold store

    files = {p.name for p in (data / "records").glob("*.json")}
    assert files == {"CERTFR-2026-AVI-2001.json", "CERTFR-2026-AVI-2002.json"}
    index = json.loads((data / "index.json").read_text(encoding="utf-8"))
    assert {i["id"] for i in index} == {  # index matches the files exactly
        "CERTFR-2026-AVI-2001", "CERTFR-2026-AVI-2002"}
    assert stats["total"] == 2 and stats["advisories"] == 2


def test_fresh_payload_wins_on_shared_rec_id(tmp_path):
    """Same rec_id re-ingested later: the newer retrieval replaces the old
    payload (no stale duplicates)."""
    data = _sources(tmp_path)

    old = make_record(rec_id="CVE-2026-9999", rtype="advisory", title="Old")
    publish([old], str(data), str(tmp_path / "a.db"))

    fresh = make_record(rec_id="CVE-2026-9999", rtype="advisory",
                        title="Fresh title")
    fresh.provenance.retrieved_at = "2026-12-05T10:00:00Z"
    publish([fresh], str(data), str(tmp_path / "b.db"))

    rec = json.loads((data / "records" / "CVE-2026-9999.json").read_text(
        encoding="utf-8"))
    assert rec["title"] == "Fresh title"
    index = json.loads((data / "index.json").read_text(encoding="utf-8"))
    assert len(index) == 1


def test_scores_are_refreshed_for_seeded_records(tmp_path):
    """A record published long ago is re-scored on the next run, so the
    'published N day(s) ago' reasons never go stale."""
    data = _sources(tmp_path)
    old = make_record(rec_id="CERTFR-2026-AVI-2003", title="Old record")
    old.provenance.published = "2026-10-01"  # ~2 months before 'today'
    publish([old], str(data), str(tmp_path / "a.db"))

    before = json.loads(
        (data / "records" / "CERTFR-2026-AVI-2003.json").read_text(
            encoding="utf-8"))
    before_days = [r for r in before["priority_reasons"] if "day(s) ago" in r]

    publish([], str(data), str(tmp_path / "b.db"))  # cold run, no new data
    after = json.loads(
        (data / "records" / "CERTFR-2026-AVI-2003.json").read_text(
            encoding="utf-8"))
    after_days = [r for r in after["priority_reasons"] if "day(s) ago" in r]

    assert before_days and after_days  # re-scored, reason still present
    assert after["priority"] == before["priority"]  # deterministic same-day


def test_total_external_outage_aborts_run(monkeypatch, tmp_path):
    """All 5 external sources down + an existing snapshot => exit 1,
    limitations still written, nothing published."""
    data = _sources(tmp_path)
    (data / "records").mkdir()
    (data / "records" / "CERTFR-2026-AVI-2000.json").write_text(
        json.dumps(make_record(
            rec_id="CERTFR-2026-AVI-2000").to_dict()), encoding="utf-8")

    obs_only = make_record(
        rec_id="OBS-MA-099", rtype="development",
        provenance=Provenance(
            name="harch-observatory",
            url="https://example.com/obs",
            published="2026-12-04",
            retrieved_at="2026-12-04T00:00:00Z",
            license_id="harch-obs",
        ))
    monkeypatch.setattr(cli, "DATA", str(data))
    monkeypatch.setattr(cli, "DB", str(tmp_path / "t.db"))  # full isolation
    monkeypatch.setattr(cli, "_ingest_all", lambda d: ([obs_only], ["kev: down"]))

    rc = cli.main(["run"])
    assert rc == 1
    lims = json.loads((data / "limitations.json").read_text(encoding="utf-8"))
    assert lims["limitations"] == ["kev: down"]
    # the committed record was NOT republished/replaced
    assert not (data / "index.json").exists()


def test_partial_outage_still_publishes(monkeypatch, tmp_path):
    """One live external source is enough for an honest (limited) run."""
    data = _sources(tmp_path)
    (data / "records").mkdir()
    (data / "records" / "CERTFR-2026-AVI-2000.json").write_text(
        json.dumps(make_record(
            rec_id="CERTFR-2026-AVI-2000").to_dict()), encoding="utf-8")

    one_live = make_record(rec_id="CERTFR-2026-AVI-2004",
                           title="Partial outage day")
    monkeypatch.setattr(cli, "DATA", str(data))
    monkeypatch.setattr(cli, "DB", str(tmp_path / "t.db"))  # full isolation
    monkeypatch.setattr(cli, "_ingest_all",
                        lambda d: ([one_live], ["kev: down"]))

    rc = cli.main(["run"])
    assert rc == 0
    index = json.loads((data / "index.json").read_text(encoding="utf-8"))
    assert {i["id"] for i in index} == {
        "CERTFR-2026-AVI-2000", "CERTFR-2026-AVI-2004"}
    lims = json.loads((data / "limitations.json").read_text(encoding="utf-8"))
    assert lims["limitations"] == ["kev: down"]
