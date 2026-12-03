"""NVD CVE API 2.0 — recent high/critical vulnerability intelligence.

NIST data: public domain (17 U.S.C. 105) with a requested attribution
notice — carried verbatim in data/sources.json and printed on the site.

Without an API key: 5 requests / rolling 30 s (respected: we issue at
most 2 calls per run, severity-partitioned, 7-day window).
"""
from __future__ import annotations

import json
import urllib.parse
import datetime as dt

from ..http import fetch
from ..records import IntelRecord, Provenance, utcnow

API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
SOURCE_ID = "nvd"
ATTRIBUTION = ("This product uses data from the NVD API but is not "
               "endorsed or certified by the NVD.")

WINDOW_DAYS = 7
MAX_PER_SEVERITY = 150


def _window() -> tuple[str, str]:
    now = dt.datetime.now(dt.timezone.utc)
    start = now - dt.timedelta(days=WINDOW_DAYS)
    fmt = lambda d: d.strftime("%Y-%m-%dT%H:%M:%S.000")  # noqa: E731
    return fmt(start), fmt(now)


def _metrics(cve: dict) -> tuple[float | None, str | None, str | None]:
    """Prefer CVSS 3.1, fall back to 4.0. Returns (score, version, vector)."""
    m = cve.get("metrics", {})
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV40", "4.0"),
                     ("cvssMetricV30", "3.0")):
        if key in m and m[key]:
            d = m[key][0].get("cvssData", {})
            return d.get("baseScore"), ver, d.get("vectorString")
    return None, None, None


def _products(cve: dict) -> list[str]:
    out, seen = [], set()
    for a in cve.get("affected", []):
        vendor = (a.get("vendor") or "").strip()
        prod = (a.get("product") or a.get("packageName") or "").strip()
        name = f"{vendor} {prod}".strip()
        if name and name.lower() not in seen:
            seen.add(name.lower())
            out.append(name)
    return out[:6]


def _first_sentence(text: str, n: int = 320) -> str:
    text = " ".join(text.split())
    for sep in (". ", ".\n"):
        idx = text.find(sep)
        if 0 < idx < n:
            return text[: idx + 1]
    return text[:n]


def ingest() -> list[IntelRecord]:
    start, end = _window()
    out: list[IntelRecord] = []
    for severity in ("CRITICAL", "HIGH"):
        q = urllib.parse.urlencode({
            "pubStartDate": start, "pubEndDate": end,
            "cvssV3Severity": severity, "resultsPerPage": MAX_PER_SEVERITY,
        })
        data = json.loads(fetch(f"{API}?{q}", timeout=120))
        for item in data.get("vulnerabilities", []):
            cve = item.get("cve", {})
            cid = cve.get("id")
            if not cid:
                continue
            desc = next((d["value"] for d in cve.get("descriptions", [])
                         if d.get("lang") == "en"), "")
            cvss, cver, vector = _metrics(cve)
            refs = [r.get("url") for r in cve.get("references", []) if r.get("url")][:6]
            out.append(IntelRecord(
                rec_id=cid,
                rtype="vulnerability",
                title=f"{cid} — {_first_sentence(desc, 110).rstrip('.')}",
                summary=_first_sentence(desc),
                summary_origin="source",
                provenance=Provenance(
                    name=SOURCE_ID,
                    url=f"https://nvd.nist.gov/vuln/detail/{cid}",
                    published=cve.get("published", "")[:10],
                    retrieved_at=utcnow(),
                    license_id="usgov-pd",
                ),
                classification="source-confirmed",
                tags=["nvd", "recent", severity.lower()],
                cve=cid,
                cvss=cvss,
                cvss_version=cver,
                cvss_vector=vector,
                products=_products(cve),
                references=refs,
            ))
    # dedup within this source (a CVE can appear in both severity passes)
    seen, uniq = set(), []
    for r in out:
        if r.rec_id not in seen:
            seen.add(r.rec_id)
            uniq.append(r)
    return uniq
