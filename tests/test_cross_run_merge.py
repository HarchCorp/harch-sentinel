"""Cross-run merge (roadmap rank 7) — a fresh record ENRICHES the committed
record it overlaps instead of overwriting it.

The motivating defect: a CVE enters KEV after it left the NVD 7-day
window. Within one run, normalize() merges NVD×KEV; across runs the fresh
KEV record upserted straight over the seeded NVD record (same
rec_id = the CVE) — the NVD CVSS/summary/references were lost.

Also covers the store-purity regression (CI run 47362687892): publish()
must be a pure function of (committed snapshot, fresh records) — rows left
in the shared SQLite cache by a previous run against a different data_dir
must never leak into this run's published output.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(REPO, "pipeline"))

from conftest import make_record  # noqa: E402

from sentinel.normalize import merge_cross_run  # noqa: E402
from sentinel.publish import publish  # noqa: E402
from sentinel.records import Provenance  # noqa: E402


def _sources(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    tmp_path.joinpath("sources.json").write_text(json.dumps({
        "sources": [{"id": "nvd"}, {"id": "cisa-kev"}]
    }), encoding="utf-8")
    return tmp_path


def _prov(name, url, retrieved_at="2026-12-04T10:00:00Z"):
    return Provenance(name=name, url=url, published="2026-11-30",
                      retrieved_at=retrieved_at, license_id="x")


def _nvd(cve="CVE-2026-0001", cvss=8.1, retrieved="2026-12-03T10:00:00Z",
         summary=None):
    return make_record(
        rec_id=cve, rtype="vulnerability", cve=cve, cvss=cvss,
        cvss_vector="AV:N/AC:L", summary=summary,
        references=["https://nvd.nist.gov/vuln/detail/" + cve],
        provenance=_prov("nvd", "https://nvd.nist.gov/vuln/detail/" + cve,
                         retrieved))


def _kev(cve="CVE-2026-0001", retrieved="2026-12-05T10:00:00Z"):
    return make_record(
        rec_id=cve, rtype="vulnerability", cve=cve, exploited=True,
        kev_date_added="2026-12-05", kev_due="2026-12-26",
        ransomware_use="",
        provenance=_prov("cisa-kev", "https://www.cisa.gov/kev", retrieved))


class TestMergeCrossRun:
    def test_kev_after_nvd_enriches_not_overwrites(self):
        seeded = [_nvd(cvss=9.8, summary="NVD description")]
        fresh = [_kev()]           # NVD window has rolled off by now
        out = merge_cross_run(seeded, fresh)
        assert len(out) == 1
        r = out[0]
        assert r.exploited is True
        assert r.cvss == 9.8                       # NVD data RETAINED
        assert r.summary == "NVD description"      # not blanked by KEV
        assert r.classification == "corroborated"
        assert r.corroboration[0]["name"] == "cisa-kev"
        assert r.kev_date_added == "2026-12-05"    # KEV specifics added
        assert r.kev_due == "2026-12-26"

    def test_nvd_after_kev_enriches_not_overwrites(self):
        # reverse arrival order: NVD publishes after the KEV entry exists
        seeded = [_kev()]
        fresh = [_nvd(cvss=7.5, summary="late NVD description",
                      retrieved="2026-12-06T10:00:00Z")]
        out = merge_cross_run(seeded, fresh)
        assert len(out) == 1
        r = out[0]
        assert r.cvss == 7.5                       # fresh NVD data used
        assert r.summary == "late NVD description"
        assert r.exploited is True                  # KEV flag retained
        assert r.classification == "corroborated"
        assert r.kev_date_added == "2026-12-05"    # KEV specifics retained

    def test_repeated_kev_over_already_merged_seeded(self):
        # idempotence direction: seeded is already corroborated, the same
        # KEV record arrives again — NVD payload must survive
        seeded = merge_cross_run([_nvd(cvss=9.1)], [_kev()])
        out = merge_cross_run(seeded, [_kev(retrieved="2026-12-06T10:00:00Z")])
        assert len(out) == 1
        assert out[0].cvss == 9.1
        assert out[0].exploited is True
        assert out[0].classification == "corroborated"

    def test_same_source_newest_retrieval_wins(self):
        seeded = [_nvd(cvss=6.0)]
        fresh = [_nvd(cvss=7.0, retrieved="2026-12-06T10:00:00Z")]
        out = merge_cross_run(seeded, fresh)
        assert len(out) == 1
        assert out[0].cvss == 7.0

    def test_disjoint_records_are_added(self):
        seeded = [_nvd("CVE-2026-0001")]
        fresh = [make_record(rec_id="CERTFR-2026-AVI-2004")]
        out = merge_cross_run(seeded, fresh)
        assert {r.rec_id for r in out} == {"CVE-2026-0001",
                                           "CERTFR-2026-AVI-2004"}

    def test_non_vuln_cross_source_fresher_payload_wins(self):
        # unchanged upsert semantics for rec_id collisions that are not
        # same-CVE vulnerability pairs
        seeded = [make_record(rec_id="ALERT-1", title="old")]
        fresh = make_record(rec_id="ALERT-1", title="new",
                            provenance=_prov("other", "https://x/1"))
        out = merge_cross_run(seeded, [fresh])
        assert len(out) == 1
        assert out[0].title == "new"


class TestPublishCrossRun:
    def test_publish_kev_after_nvd_enriches_the_snapshot(self, tmp_path):
        data = _sources(tmp_path)
        # run A: the CVE is in the NVD 7-day window
        publish([_nvd(cvss=9.8, summary="Buffer overflow in gateway")],
                str(data), str(tmp_path / "a.db"))
        # run B (cold store): the NVD window rolled off, KEV added the CVE
        publish([_kev(retrieved="2026-12-06T10:00:00Z")],
                str(data), str(tmp_path / "b.db"))

        rec = json.loads((data / "records" / "CVE-2026-0001.json").read_text(
            encoding="utf-8"))
        assert rec["cvss"] == 9.8                        # NVD data kept
        assert rec["summary"] == "Buffer overflow in gateway"
        assert rec["exploited"] is True                   # KEV enrichment
        assert rec["classification"] == "corroborated"
        assert rec["corroboration"][0]["name"] == "cisa-kev"
        index = json.loads((data / "index.json").read_text(encoding="utf-8"))
        assert [i["id"] for i in index] == ["CVE-2026-0001"]

    def test_shared_store_is_reset_per_publish(self, tmp_path):
        """Regression (CI run 47362687892): the ingest step populated the
        shared pipeline/intel.db; the test suite then ran with DATA
        monkeypatched but the SAME store path — 1965 foreign rows leaked
        into the test's tmp index. publish() must reset the store first."""
        data_a = _sources(tmp_path / "a")
        data_b = _sources(tmp_path / "b")
        db = str(tmp_path / "shared.db")   # ONE store, TWO data dirs

        foreign = [make_record(rec_id="CERTFR-2026-AVI-1633"),
                   make_record(rec_id="CERTFR-2026-AVI-1700")]
        publish(foreign, str(data_a), db)

        publish([make_record(rec_id="CERTFR-2026-AVI-2004")],
                str(data_b), db)

        index = json.loads((data_b / "index.json").read_text(encoding="utf-8"))
        assert {i["id"] for i in index} == {"CERTFR-2026-AVI-2004"}
        files = {p.name for p in (data_b / "records").glob("*.json")}
        assert files == {"CERTFR-2026-AVI-2004.json"}
        stats = json.loads((data_b / "stats.json").read_text(encoding="utf-8"))
        assert stats["total"] == 1

    def test_removed_snapshot_record_does_not_resurrect(self, tmp_path):
        """A record deleted from the committed snapshot stays deleted: the
        store is rebuilt from the snapshot each run, so a cached row cannot
        resurrect an editorially removed record."""
        data = _sources(tmp_path)
        publish([make_record(rec_id="CERTFR-2026-AVI-2000"),
                 make_record(rec_id="CERTFR-2026-AVI-2001")],
                str(data), str(tmp_path / "a.db"))
        (data / "records" / "CERTFR-2026-AVI-2001.json").unlink()

        publish([], str(data), str(tmp_path / "a.db"))   # warm store now
        files = {p.name for p in (data / "records").glob("*.json")}
        assert files == {"CERTFR-2026-AVI-2000.json"}
        index = json.loads((data / "index.json").read_text(encoding="utf-8"))
        assert [i["id"] for i in index] == ["CERTFR-2026-AVI-2000"]
