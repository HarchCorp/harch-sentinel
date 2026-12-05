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


# --- stable rec_id derivation (ADR-S003, chantier 51) ----------------------

def test_rec_id_host_invariant():
    """The id must anchor on the URL path, never the host: a host change
    (www. <-> bare, http -> https) must not fork the id."""
    from sentinel.sources.ids import slug_rec_id
    a = slug_rec_id("DGSSI", "https://www.dgssi.gov.ma/fr/bulletins/vuln-x-1")
    b = slug_rec_id("DGSSI", "http://dgssi.gov.ma/fr/bulletins/vuln-x-1")
    assert a == b == "DGSSI-vuln-x-1"


def test_rec_id_no_host_junk():
    """The id must be the bulletin slug only — no host, no mid-word
    truncation fragments (the old whole-URL last-60-chars disease)."""
    from sentinel.sources.ids import slug_rec_id
    rid = slug_rec_id("DGSSI",
                      "https://www.dgssi.gov.ma/fr/bulletins/"
                      "vulnerabilite-dans-apache-struts-1")
    assert rid == "DGSSI-vulnerabilite-dans-apache-struts-1"
    assert "dgssi-gov" not in rid and "fr-bulletins" not in rid


def test_rec_id_collision_fails_closed():
    """Two distinct URLs mapping to one id must stop the run, never
    silently merge ("newest retrieval wins" would drop a bulletin)."""
    import pytest
    from sentinel.sources.ids import assert_unique, slug_rec_id
    with pytest.raises(ValueError):
        assert_unique(["DGSSI-x", "DGSSI-x"],
                      ["https://a.gov.ma/b/x", "https://b.gov.ma/c/x"])
    with pytest.raises(ValueError):
        slug_rec_id("DGSSI", "https://www.dgssi.gov.ma/")  # no path


def test_dgssi_ingest_ids_are_path_slugs(dgssi_text, monkeypatch):
    """End-to-end: the adapter's emitted ids are host-free path slugs
    and internally unique."""
    monkeypatch.setattr(dgssi, "fetch", lambda *a, **k: dgssi_text)
    recs = dgssi.ingest()
    ids = [r.rec_id for r in recs]
    assert ids == [
        "DGSSI-vulnerabilite-affectant-des-produits-atlassian",
        "DGSSI-vulnerabilites-dans-salt",
        "DGSSI-vulnerabilites-affectant-watchguard-endpoint-security",
    ]
