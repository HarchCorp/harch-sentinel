"""Priority scoring — determinism, ordering, decomposability (ADR-S003)."""
import datetime as dt

from sentinel.scoring import score, bucket

from conftest import make_record

TODAY = dt.date(2026, 12, 4)


def vuln(exploited=False, cvss=None, days_ago=10, remediation=None, region=None):
    published = (TODAY - dt.timedelta(days=days_ago)).isoformat()
    r = make_record(
        rec_id="CVE-2026-0001", rtype="vulnerability",
        provenance=ProvenanceFor("nvd", published),
        exploited=exploited, cvss=cvss, remediation=remediation, region=region)
    return r


def ProvenanceFor(name, published):
    from sentinel.records import Provenance
    return Provenance(name=name, url="https://example.com/x",
                      published=published, retrieved_at="2026-12-04T10:00:00Z",
                      license_id="usgov-pd")


def test_kev_dominates():
    kev = vuln(exploited=True, cvss=8.0)
    no_kev = vuln(exploited=False, cvss=8.0)
    assert score(kev, TODAY)[0] > score(no_kev, TODAY)[0]


def test_exploited_without_cvss_scores_above_plain():
    r = vuln(exploited=True, cvss=None)
    assert score(r, TODAY)[0] >= 45  # 30 KEV + 15 no-CVSS


def test_recency_brackets():
    fresh = vuln(exploited=False, cvss=9.0, days_ago=3)
    month = vuln(exploited=False, cvss=9.0, days_ago=20)
    quarter = vuln(exploited=False, cvss=9.0, days_ago=80)
    old = vuln(exploited=False, cvss=9.0, days_ago=400)
    s = [score(r, TODAY)[0] for r in (fresh, month, quarter, old)]
    assert s[0] > s[1] > s[2] > s[3]


def test_reasons_recorded():
    r = vuln(exploited=True, cvss=9.8, days_ago=2, remediation="Patch now", region=["MA"])
    p, why = score(r, TODAY)
    assert p == 100 or p <= 100
    assert any("KEV" in w for w in why)
    assert any("CVSS" in w for w in why)
    assert any("day(s) ago" in w for w in why)
    assert any("remediation" in w for w in why)
    assert any("regional" in w for w in why)


def test_determinism():
    r = vuln(exploited=True, cvss=7.5, days_ago=5)
    assert score(r, TODAY) == score(r, TODAY)


def test_buckets():
    assert bucket(85) == "CRITICAL"
    assert bucket(80) == "CRITICAL"
    assert bucket(79) == "HIGH"
    assert bucket(60) == "HIGH"
    assert bucket(59) == "ELEVATED"
    assert bucket(40) == "ELEVATED"
    assert bucket(39) == "WATCH"
