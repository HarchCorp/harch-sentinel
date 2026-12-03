"""Harch Sentinel — intelligence record model.

ADR-S002: every record carries its provenance (source, URL, dates, license)
and a four-level classification:
  - source-confirmed : stated by the publishing source itself
  - corroborated     : stated by >= 2 independent publishers
  - assessment       : Sentinel analytical judgment (must carry a basis)
  - unverified       : single non-primary source, pending verification
"""
from __future__ import annotations

import datetime as dt
from dataclasses import dataclass, field, asdict
from typing import Optional

CLASSIFICATIONS = ("source-confirmed", "corroborated", "assessment", "unverified")

RTYPES = ("vulnerability", "advisory", "development", "publication")


def utcnow() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class Provenance:
    """Where a record came from. Non-negotiable fields (see validate.py)."""
    name: str                 # source register id, e.g. "cisa-kev"
    url: str                  # the exact page/feed item this record derives from
    published: str            # ISO date (or datetime) the source published it
    retrieved_at: str         # ISO datetime we retrieved it (UTC)
    license_id: str           # id in data/sources.json


@dataclass
class IntelRecord:
    rec_id: str                       # stable unique id, e.g. "CVE-2026-1234"
    rtype: str                        # one of RTYPES
    title: str
    summary: str                      # source-quoted or rule-built (marked in summary_origin)
    provenance: Provenance
    classification: str = "source-confirmed"
    summary_origin: str = "source"    # "source" (quoted) | "derived" (rule-built)
    corroboration: list = field(default_factory=list)      # [{name,url,published}]
    tags: list = field(default_factory=list)
    cve: Optional[str] = None
    cvss: Optional[float] = None
    cvss_version: Optional[str] = None   # "3.1" | "4.0"
    cvss_vector: Optional[str] = None
    exploited: bool = False             # CISA KEV listed
    kev_date_added: Optional[str] = None
    kev_due: Optional[str] = None
    ransomware_use: Optional[bool] = None
    products: list = field(default_factory=list)          # ["Vendor Product"]
    remediation: Optional[str] = None
    references: list = field(default_factory=list)        # external URLs
    region: list = field(default_factory=list)            # ISO-ish codes when evidenced
    priority: int = 0
    priority_reasons: list = field(default_factory=list)
    basis: list = field(default_factory=list)             # required for "assessment"
    review_note: Optional[str] = None                     # required for "unverified"
    history: list = field(default_factory=list)           # [{ts, action}]

    # ---------------------------------------------------------------- io
    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, d: dict) -> "IntelRecord":
        d = dict(d)
        d["provenance"] = Provenance(**d["provenance"])
        for k in ("corroboration", "basis", "history"):
            v = d.get(k)
            if v and isinstance(v[0], str):   # tolerate plain-URL lists
                d[k] = [{"url": x} for x in v]
        return cls(**d)

    def touch(self, action: str) -> None:
        self.history.append({"ts": utcnow(), "action": action})
