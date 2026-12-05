# Harch Sentinel — Cyber Threat Intelligence & Research Division

> An independent intelligence product of [Harch Security](https://harchsecurity.tech).
> We collect, verify, structure and analyze **publicly available** cyber
> threat intelligence — initially focused on **Morocco, North Africa and
> the international threat landscape** — with a hard rule: **nothing is
> invented, every claim is traceable to its source**.

**Live:** https://harchcorp.github.io/harch-sentinel/ ·
**Target domain:** https://sentinel.harchsecurity.tech

## What it is

- **Vulnerability intelligence** — CISA KEV (actively exploited) merged
  with NVD (7-day HIGH/CRITICAL window), ranked by a published,
  decomposable priority model.
- **Advisory stream** — CERT-FR (ANSSI) and DGSSI Maroc bulletins, the two
  most regionally relevant national CERT streams.
- **Morocco Cyber Observatory** — documented institutional, regulatory and
  incident developments, with explicit confidence labels (including honest
  "unverified" and "research gap" entries).
- **Research reports** — analytical products where every conclusion
  carries its sources and a review sign-off (see
  [HAR-SEN-R001](data/reports/har-sen-r001.md)).
- **Research watch** — bibliographic indexing of vendor research
  (Cisco Talos): titles and links only, copyrighted bodies never
  republished.

## Architecture

| layer | what | where |
|---|---|---|
| Ingestion | adapters for 5 registered sources + curated observatory | `pipeline/sentinel/sources/` |
| Normalization | dedup, NVD×KEV merge → corroborated records | `pipeline/sentinel/normalize.py` |
| Provenance gate | R1–R7 validation, blocks invalid data | `pipeline/sentinel/validate.py` |
| Scoring | deterministic, decomposable priority | `pipeline/sentinel/scoring.py` |
| Store | SQLite working memory + JSON published truth | `pipeline/sentinel/store.py` → `data/records/` |
| Site | static generator, own design system "Vigie" | `site/build.py` → `dist/` (Vercel: `public/`) |
| Public API | read-only status API (Vercel function) | `api/index.py` |
| Tests | 77 checks: adapters, scoring, validation, provenance gate, publish continuity, build integrity (incl. dual-preset output dir), API (incl. real-HTTP methods) | `tests/` |
| Data validation | committed snapshot gate: records ↔ index ↔ stats + R1–R6 provenance over every record | `scripts/validate_data.py` |

Decisions are recorded in [docs/adr/](docs/adr/) (S001–S004). Editorial
rules: [docs/EDITORIAL_STANDARDS.md](docs/EDITORIAL_STANDARDS.md).

## Data integrity model

Every record carries one of four classifications — **source-confirmed**,
**corroborated**, **assessment**, **unverified** — plus its source URL,
publication date, retrieval timestamp and license. Failing sources are
reported as limitations, never faked. The full methodology is published on
the site itself (`/methodology/`).

## Quick start

```bash
cd pipeline && pip install -e ".[test]"
python3 -m sentinel.cli run      # full cycle: ingest → validate → publish
python3 site/build.py            # render dist/ from the snapshot
python3 scripts/validate_data.py # gate: records ↔ index ↔ stats
python3 -m pytest tests/ -q      # 77 tests
```

## Automation

- **CI** (`.github/workflows/ci.yml`): data snapshot validation + tests +
  deterministic-build check on every push/PR.
- **Daily ingestion** (`.github/workflows/ingest.yml`): 06:30 UTC, commits
  the refreshed snapshot **GPG-signed as Vitalcheffe** (ADR-S003).
- **Deploy**: GitHub Pages on every push to `main` (production:
  https://harchcorp.github.io/harch-sentinel/) — the build takes
  `BASE_PATH` so the same code also serves the Vercel custom domain
  root later (`docs/DEPLOYMENT.md`).
- **Vercel** (imported project, 2026-12-05): the same static build plus a
  read-only public status API at `/api/index` (`api/index.py`, see
  `docs/DEPLOYMENT.md` for the endpoint table). Deploys once the founder
  fixes the project Root Directory (chantier 52 — the import auto-set it
  to `pipeline/`, so every build currently fails before reading
  `vercel.json`).

## Sources & licensing

See the [source register](data/sources.json) — CC0 (CISA KEV), public
domain with attribution (NVD), Etalab 2.0 (CERT-FR), institutional site
terms (DGSSI), link-only indexing (Talos). Nothing outside this register
feeds the product.

## Boundaries

Strictly defensive, public-source research. No scanning, no intrusion, no
surveillance, no claims of access to private infrastructure. See
[ADR-S004](docs/adr/ADR-S004-security-boundaries.md).

## License

Proprietary — HarchCorp. All rights reserved. Source data remains under
its own licenses, credited per record.
