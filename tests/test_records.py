"""Model round-trip and vocabulary tests."""
from sentinel.records import IntelRecord, Provenance, CLASSIFICATIONS, RTYPES


def test_record_roundtrip():
    p = Provenance(name="nvd", url="https://nvd.nist.gov/vuln/detail/CVE-2026-0001",
                   published="2026-12-01", retrieved_at="2026-12-04T10:00:00Z",
                   license_id="usgov-pd")
    r = IntelRecord(rec_id="CVE-2026-0001", rtype="vulnerability",
                    title="t", summary="s", provenance=p, cvss=9.8)
    d = r.to_dict()
    r2 = IntelRecord.from_dict(d)
    assert r2.rec_id == "CVE-2026-0001"
    assert r2.provenance.name == "nvd"
    assert r2.cvss == 9.8
    assert r2.classification == "source-confirmed"


def test_classification_vocabulary():
    assert CLASSIFICATIONS == ("source-confirmed", "corroborated",
                               "assessment", "unverified")
    assert "vulnerability" in RTYPES


def test_history_touch():
    p = Provenance(name="nvd", url="https://example.com", published="2026-12-01",
                   retrieved_at="2026-12-04T10:00:00Z", license_id="usgov-pd")
    r = IntelRecord(rec_id="X", rtype="advisory", title="t", summary="s",
                    provenance=p)
    r.touch("test-action")
    assert r.history and r.history[0]["action"] == "test-action"
