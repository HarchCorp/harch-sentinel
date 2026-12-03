"""The review gate — provenance validation rules R1-R7."""
import json
import os

from sentinel.validate import validate_records, validate_reports, _parse_frontmatter

from conftest import make_record, DATA


def _register():
    with open(os.path.join(DATA, "sources.json"), encoding="utf-8") as f:
        return json.load(f)


def test_valid_record_passes():
    assert validate_records([make_record()], _register()) == []


def test_r1_unknown_source():
    r = make_record()
    r.provenance.name = "totally-unknown"
    errs = validate_records([r], _register())
    assert any("[R1]" in e for e in errs)


def test_r2_missing_url_and_dates():
    r = make_record()
    r.provenance.url = "not-a-url"
    r.provenance.published = ""
    errs = validate_records([r], _register())
    assert any("[R2]" in e for e in errs)


def test_r4_corroborated_needs_independent_domain():
    r = make_record(classification="corroborated")
    r.corroboration = [{"name": "same", "url": "https://www.cert.cyber.gouv.fr/other"}]
    errs = validate_records([r], _register())
    assert any("[R4]" in e for e in errs)

    r.corroboration = [{"name": "other", "url": "https://www.lemonde.fr/x"}]
    assert validate_records([r], _register()) == []


def test_r4_intra_government_corroboration_requires_note():
    r = make_record(classification="corroborated")
    r.corroboration = [{"name": "cisa-kev",
                        "url": "https://www.cisa.gov/kev",
                        "note": "CISA KEV — distinct US agency from NIST"}]
    assert validate_records([r], _register()) == []


def test_r5_assessment_needs_basis():
    r = make_record(classification="assessment", summary_origin="source")
    errs = validate_records([r], _register())
    assert any("[R5]" in e for e in errs)
    r.basis = [{"url": "https://example.com/evidence"}]
    r.summary_origin = "derived"
    assert validate_records([r], _register()) == []


def test_r6_unverified_needs_review_note():
    r = make_record(classification="unverified")
    errs = validate_records([r], _register())
    assert any("[R6]" in e for e in errs)
    r.review_note = "pending verification via official channels"
    assert validate_records([r], _register()) == []


def test_report_frontmatter_parsing():
    text = """---
id: HAR-SEN-R001
title: Baseline
date: 2026-12-04
author: Harch Sentinel Research
review: "Reviewed and signed off — V.K., 2026-12-04"
summary: A test report.
---

## Section
Body with [link](https://example.com).
"""
    fm = _parse_frontmatter(text)
    assert fm["title"] == "Baseline"
    assert fm["date"] == "2026-12-04"
    assert "signed off" in fm["review"]


def test_reports_validation(tmp_path):
    rdir = tmp_path / "reports"
    rdir.mkdir()
    good = ("---\nid: R1\ntitle: T\ndate: 2026-12-04\nauthor: A\n"
            "review: \"signoff — A.B., 2026-12-04\"\n---\n\n"
            "Body https://example.com\n")
    (rdir / "good.md").write_text(good, encoding="utf-8")
    bad = "---\ntitle: T\n---\n\nNo date, no author, no signoff.\n"
    (rdir / "bad.md").write_text(bad, encoding="utf-8")
    errs = validate_reports(str(tmp_path))
    assert any("bad.md" in e for e in errs)
    assert not any("good.md" in e for e in errs)
