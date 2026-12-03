"""Normalization — NVD × KEV merge, dedup (ADR-S002)."""
from sentinel.normalize import normalize

from conftest import make_record


def _nvd(cve="CVE-2026-0001"):
    return make_record(
        rec_id=cve, rtype="vulnerability", cve=cve, cvss=8.1,
        provenance=_prov("nvd", "https://nvd.nist.gov/vuln/detail/" + cve))


def _kev(cve="CVE-2026-0001"):
    return make_record(
        rec_id=cve, rtype="vulnerability", cve=cve, exploited=True,
        kev_date_added="2026-11-30",
        provenance=_prov("cisa-kev", "https://www.cisa.gov/kev"))


def _prov(name, url):
    from sentinel.records import Provenance
    return Provenance(name=name, url=url, published="2026-11-30",
                      retrieved_at="2026-12-04T10:00:00Z", license_id="x")


def test_nvd_kev_merge():
    merged = normalize([_nvd(), _kev()])
    assert len(merged) == 1
    r = merged[0]
    assert r.exploited is True
    assert r.cvss == 8.1
    assert r.classification == "corroborated"
    assert r.corroboration and r.corroboration[0]["name"] == "cisa-kev"
    assert "agency" in r.corroboration[0]["note"]


def test_same_source_dedup_newest_wins():
    a = _nvd()
    b = _nvd()
    b.provenance.retrieved_at = "2026-12-04T12:00:00Z"
    out = normalize([a, b])
    assert len(out) == 1
    assert out[0].provenance.retrieved_at == "2026-12-04T12:00:00Z"


def test_distinct_records_kept():
    a = _nvd("CVE-2026-0001")
    b = _nvd("CVE-2026-0002")
    out = normalize([a, b])
    assert len(out) == 2


def test_non_vuln_dedup_by_rec_id():
    a = make_record(rec_id="CERTFR-2026-AVI-001")
    b = make_record(rec_id="CERTFR-2026-AVI-001")
    out = normalize([a, b])
    assert len(out) == 1
