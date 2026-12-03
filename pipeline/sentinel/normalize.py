"""Normalization: merge records about the same subject, deduplicate.

Merging rules (ADR-S002):
- vulnerability records sharing a CVE id merge into one; NVD is the
  primary provenance (richest technical data) and KEV becomes a
  corroborating source -> classification "corroborated" (two distinct
  US agencies: NIST and CISA — noted explicitly, we do not claim
  independence beyond agency separation).
- identical rec_id from the same source: newest retrieval wins.
"""
from __future__ import annotations

from .records import IntelRecord


def _merge_vuln(primary: IntelRecord, other: IntelRecord) -> IntelRecord:
    """primary = NVD record, other = KEV record (or vice versa)."""
    kev = other if other.exploited else primary
    nvd = other if not other.exploited else primary
    rec = IntelRecord.from_dict(nvd.to_dict())
    rec.rec_id = nvd.cve or kev.cve
    rec.exploited = True
    rec.kev_date_added = kev.kev_date_added
    rec.kev_due = kev.kev_due
    rec.ransomware_use = kev.ransomware_use
    if kev.remediation and not rec.remediation:
        rec.remediation = kev.remediation
    if kev.products:
        seen = {p.lower() for p in rec.products}
        for p in kev.products:
            if p.lower() not in seen:
                rec.products.append(p)
    # keep KEV's own title when it is more descriptive (named vuln)
    if not nvd.summary:
        rec.title, rec.summary = kev.title, kev.summary
    rec.corroboration = [{
        "name": "cisa-kev",
        "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
        "published": kev.kev_date_added or "",
        "note": "CISA KEV — distinct US agency from NIST",
    }]
    rec.classification = "corroborated"
    rec.tags = sorted(set(nvd.tags + ["kev", "exploited"]))
    rec.references = list(dict.fromkeys(nvd.references + kev.references))[:8]
    rec.touch("merged with CISA KEV corroboration")
    return rec


def normalize(records: list[IntelRecord]) -> list[IntelRecord]:
    by_cve: dict[str, list[IntelRecord]] = {}
    by_id: dict[str, IntelRecord] = {}

    for rec in records:
        # same source, same rec_id -> newest retrieval wins
        if rec.rec_id in by_id:
            prev = by_id[rec.rec_id]
            if prev.provenance.name == rec.provenance.name:
                if rec.provenance.retrieved_at >= prev.provenance.retrieved_at:
                    by_id[rec.rec_id] = rec
                continue
        if rec.rtype == "vulnerability" and rec.cve:
            by_cve.setdefault(rec.cve, []).append(rec)
            continue
        by_id[rec.rec_id] = rec

    for cve, group in by_cve.items():
        if len(group) == 1:
            by_id[group[0].rec_id] = group[0]
            continue
        nvd = next((r for r in group if r.provenance.name == "nvd"), group[0])
        kev = next((r for r in group if r.provenance.name == "cisa-kev"), group[1])
        merged = _merge_vuln(nvd, kev)
        by_id.pop(nvd.rec_id, None)
        by_id.pop(kev.rec_id, None)
        by_id[merged.rec_id] = merged

    return list(by_id.values())
