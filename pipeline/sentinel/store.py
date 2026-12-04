"""SQLite working store. The published truth is data/records/*.json;
the database is the queryable engine behind the CLI (see ADR-S001)."""
from __future__ import annotations

import json
import os
import sqlite3

from .records import IntelRecord

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    rec_id       TEXT PRIMARY KEY,
    rtype        TEXT NOT NULL,
    title        TEXT NOT NULL,
    classification TEXT NOT NULL,
    priority     INTEGER NOT NULL DEFAULT 0,
    published    TEXT,
    retrieved_at TEXT,
    exploited    INTEGER NOT NULL DEFAULT 0,
    region       TEXT,
    source       TEXT,
    payload      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rtype ON records(rtype);
CREATE INDEX IF NOT EXISTS idx_priority ON records(priority DESC);
"""


class Store:
    def __init__(self, path: str):
        self.path = path
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        self.db = sqlite3.connect(path)
        self.db.executescript(SCHEMA)

    def reset(self) -> None:
        """Empty the store. publish() rebuilds it from (committed snapshot
        ∪ fresh records) so it stays a pure cache: a row left by a previous
        run against a DIFFERENT data_dir (or a record removed from the
        snapshot) can never leak into the published truth."""
        self.db.execute("DELETE FROM records")

    def upsert(self, rec: IntelRecord) -> None:
        self.db.execute(
            """INSERT INTO records (rec_id, rtype, title, classification, priority,
                 published, retrieved_at, exploited, region, source, payload)
               VALUES (?,?,?,?,?,?,?,?,?,?,?)
               ON CONFLICT(rec_id) DO UPDATE SET
                 title=excluded.title, classification=excluded.classification,
                 priority=excluded.priority, published=excluded.published,
                 retrieved_at=excluded.retrieved_at, exploited=excluded.exploited,
                 region=excluded.region, source=excluded.source,
                 payload=excluded.payload""",
            (rec.rec_id, rec.rtype, rec.title, rec.classification, rec.priority,
             rec.provenance.published, rec.provenance.retrieved_at,
             int(rec.exploited), ",".join(rec.region), rec.provenance.name,
             json.dumps(rec.to_dict(), ensure_ascii=False)))

    def all_records(self) -> list[IntelRecord]:
        cur = self.db.execute("SELECT payload FROM records")
        return [IntelRecord.from_dict(json.loads(r[0])) for r in cur]

    def query(self, rtype: str | None = None, exploited: bool | None = None,
              top: int | None = None) -> list[IntelRecord]:
        sql, args = "SELECT payload FROM records WHERE 1=1", []
        if rtype:
            sql += " AND rtype=?"
            args.append(rtype)
        if exploited is not None:
            sql += " AND exploited=?"
            args.append(int(exploited))
        sql += " ORDER BY priority DESC, published DESC"
        if top:
            sql += " LIMIT ?"
            args.append(top)
        cur = self.db.execute(sql, args)
        return [IntelRecord.from_dict(json.loads(r[0])) for r in cur]

    def close(self) -> None:
        self.db.commit()
        self.db.close()
