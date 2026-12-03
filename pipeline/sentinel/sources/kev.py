"""CISA Known Exploited Vulnerabilities catalog.

Fetched from the official mirror repo (cisagov/kev-data) because cisa.gov
is served through Akamai and blocks datacenter egress IPs. The mirror is
published by CISA, synced within minutes of the canonical file, CC0.
License: CC0 1.0 (public domain) — verified in the repo README.
"""
from __future__ import annotations

import json

from ..http import fetch
from ..records import IntelRecord, Provenance, utcnow
from ..rss import parse_items  # noqa: F401  (shared parser)

KEV_URL = ("https://raw.githubusercontent.com/cisagov/kev-data/main/"
           "known_exploited_vulnerabilities.json")

SOURCE_ID = "cisa-kev"
CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"


def ingest(limit: int | None = None) -> list[IntelRecord]:
    data = json.loads(fetch(KEV_URL, timeout=120))
    out = []
    vulns = data.get("vulnerabilities", [])
    if limit:
        vulns = vulns[:limit]
    for v in vulns:
        cve = v.get("cveID", "").strip()
        if not cve:
            continue
        out.append(IntelRecord(
            rec_id=cve,
            rtype="vulnerability",
            title=v.get("vulnerabilityName") or cve,
            summary=v.get("shortDescription", ""),
            summary_origin="source",
            provenance=Provenance(
                name=SOURCE_ID,
                url=CATALOG_URL,
                published=v.get("dateAdded", ""),
                retrieved_at=utcnow(),
                license_id="cc0-1.0",
            ),
            classification="source-confirmed",
            tags=["kev", "exploited"],
            cve=cve,
            exploited=True,
            kev_date_added=v.get("dateAdded"),
            kev_due=v.get("dueDate"),
            ransomware_use=(v.get("knownRansomwareCampaignUse") == "Known"),
            products=[f"{v.get('vendorProject', '')} {v.get('product', '')}".strip()],
            remediation=v.get("requiredAction") or None,
            references=[
                f"https://www.cve.org/CVERecord?id={cve}",
                CATALOG_URL,
            ],
        ))
    return out
