"""Source adapters — parse the committed real-feed fixtures."""
from sentinel.sources import certfr, dgssi, kev, nvd, talos


def test_kev_parse(kev_fixture, monkeypatch):
    monkeypatch.setattr(kev, "fetch", lambda *a, **k: json_dumps(kev_fixture))
    recs = kev.ingest()
    assert len(recs) == 2
    r = recs[0]
    assert r.rtype == "vulnerability"
    assert r.cve.startswith("CVE-")
    assert r.exploited is True
    assert r.provenance.license_id == "cc0-1.0"
    assert r.provenance.name == "cisa-kev"
    assert r.remediation  # requiredAction present


def json_dumps(d):
    import json
    return json.dumps(d)


def test_nvd_parse(nvd_fixture, monkeypatch):
    import json
    monkeypatch.setattr(nvd, "fetch", lambda *a, **k: json.dumps(nvd_fixture))
    recs = nvd.ingest()
    assert len(recs) == 1
    r = recs[0]
    assert r.cve == "CVE-2026-142097"
    assert r.cvss is not None and r.cvss_version in ("3.1", "4.0")
    assert r.provenance.url.startswith("https://nvd.nist.gov/vuln/detail/")
    assert r.summary


def test_certfr_parse(certfr_text, monkeypatch):
    monkeypatch.setattr(certfr, "fetch", lambda *a, **k: certfr_text)
    recs = certfr.ingest()
    assert len(recs) == 2
    kinds = {r.tags[1] for r in recs}
    assert kinds <= {"alert", "advisory", "news"}
    for r in recs:
        assert r.rec_id.startswith("CERTFR-")
        assert r.provenance.url.startswith("https://www.cert.cyber.gouv.fr/")
        assert r.provenance.published  # ISO date parsed


def test_talos_parse(talos_text, monkeypatch):
    monkeypatch.setattr(talos, "fetch", lambda *a, **k: talos_text)
    recs = talos.ingest()
    assert len(recs) == 1
    r = recs[0]
    assert r.rtype == "publication"
    assert r.provenance.license_id == "link-only"
    assert "copyright" in r.summary.lower() or "bibliographic" in r.summary.lower()


def test_dgssi_parse(dgssi_text, monkeypatch):
    monkeypatch.setattr(dgssi, "fetch", lambda *a, **k: dgssi_text)
    recs = dgssi.ingest()
    assert len(recs) == 3
    r = recs[0]
    assert r.provenance.published == "2026-12-03"  # 03/12/2026 -> ISO
    assert r.region == ["MA"]
    assert r.title  # French title preserved verbatim
    assert r.provenance.url.startswith("https://www.dgssi.gov.ma/")


def test_dgssi_structure_change_detected(monkeypatch):
    monkeypatch.setattr(dgssi, "fetch", lambda *a, **k: "<html><body>redesign</body></html>")
    import pytest
    with pytest.raises(ValueError):
        dgssi.ingest()
