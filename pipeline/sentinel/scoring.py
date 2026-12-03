"""Deterministic, decomposable priority scoring (ADR-S003).

Every point awarded is recorded in priority_reasons so any ranking can be
defended line by line in front of a security team or a board.

Formula (0-100):
  +30  exploitation observed in the wild (CISA KEV)
  +25/+18/+8  CVSS >= 9 / >= 7 / >= 4
  +15  exploitation confirmed but no CVSS available (unknown magnitude)
  +15/+10/+5  published <= 7 / <= 30 / <= 90 days ago
  +5   remediation guidance published by an authoritative source
  +10  documented regional relevance (evidence-based tag, never assumed)
Buckets: CRITICAL >= 80, HIGH >= 60, ELEVATED >= 40, else WATCH.
"""
from __future__ import annotations

import datetime as dt


def _days_ago(iso: str | None, today: dt.date | None = None) -> int | None:
    if not iso:
        return None
    try:
        d = dt.date.fromisoformat(iso[:10])
    except ValueError:
        return None
    return ((today or dt.date.today()) - d).days


def score(rec, today: dt.date | None = None) -> tuple[int, list[str]]:
    s, why = 0, []

    if rec.exploited:
        s += 30
        why.append("exploited in the wild — CISA KEV catalog")

    if rec.cvss is not None:
        if rec.cvss >= 9.0:
            s += 25
            why.append(f"CVSS {rec.cvss:g} (critical severity)")
        elif rec.cvss >= 7.0:
            s += 18
            why.append(f"CVSS {rec.cvss:g} (high severity)")
        elif rec.cvss >= 4.0:
            s += 8
            why.append(f"CVSS {rec.cvss:g} (medium severity)")
    elif rec.exploited:
        s += 15
        why.append("no CVSS published — active exploitation confirmed")

    ref_date = rec.provenance.published or rec.kev_date_added
    days = _days_ago(ref_date, today)
    if days is not None and days >= 0:
        if days <= 7:
            s += 15
            why.append(f"published {days} day(s) ago")
        elif days <= 30:
            s += 10
            why.append(f"published {days} day(s) ago")
        elif days <= 90:
            s += 5
            why.append(f"published {days} day(s) ago")

    if rec.remediation:
        s += 5
        why.append("remediation guidance published")

    if rec.region:
        s += 10
        why.append("documented regional relevance: " + ", ".join(rec.region))

    s = max(0, min(100, s))
    return s, why


def bucket(priority: int) -> str:
    if priority >= 80:
        return "CRITICAL"
    if priority >= 60:
        return "HIGH"
    if priority >= 40:
        return "ELEVATED"
    return "WATCH"
