# HARCH_SENTINEL_STATE

## Status

Healthy and live — pipeline hardened (cold-store orphan bug fixed, snapshot-consistency gate in CI), 44/44 tests green, production on GitHub Pages (last updated 2026-12-04).

## What the project is

Harch Sentinel is HarchCorp's independent Cyber Threat Intelligence
"observatory": automated ingestion of 5 public sources (CISA KEV, NVD
7-day HIGH/CRITICAL window, CERT-FR/ANSSI, DGSSI Maroc, Cisco Talos
bibliographic indexing) plus a curated Morocco Cyber Observatory,
normalized, provenance-gated (R1–R7), deterministically scored, and
published as a committed JSON snapshot rendered by a dependency-free
static site. Hard rule: nothing is invented, every claim is traceable;
failing sources are reported as limitations, never faked.

## Architecture map (ingestion → data → site)

- **Ingestion** — `pipeline/sentinel/sources/*.py` (adapters; failures
  raise `SourceUnavailable` and are recorded in `data/limitations.json`),
  orchestrated by `pipeline/sentinel/cli.py` (`sentinel.cli run` =
  ingest → normalize → validate → publish).
- **Normalization / scoring** — `pipeline/sentinel/normalize.py`
  (NVD×KEV merge → "corroborated"), `pipeline/sentinel/scoring.py`
  (decomposable 0–100 priority, buckets CRITICAL/HIGH/ELEVATED/WATCH).
- **Data (published truth)** — `pipeline/sentinel/publish.py` writes
  `data/records/*.json` (one file per record; the committed snapshot is
  seeded back into the SQLite store each run so the published truth IS
  the working memory), `data/index.json` (search), `data/stats.json`,
  `data/limitations.json`; `data/observatory/*.json` (curated),
  `data/reports/`, `data/sources.json` (license register).
- **Site** — `site/build.py` (stdlib-only, deterministic, no network)
  renders `dist/` from `data/`; deployed by `.github/workflows/ci.yml`
  → `deploy-pages` job (`actions/deploy-pages@v4`) on every push to
  `main` → https://harchcorp.github.io/harch-sentinel/ . No `gh-pages`
  branch; Pages serves the workflow artifact. Vercel root-domain path
  documented in `docs/DEPLOYMENT.md` (`vercel.json` ready).
- **Validation** — `pipeline/sentinel/validate.py` (gate R1–R7 for
  fresh records), `scripts/validate_data.py` (committed-snapshot gate:
  records ↔ index ↔ stats), both wired into CI and into
  `.github/workflows/ingest.yml` (daily 06:30 UTC, GPG-signed data
  commits as Vitalcheffe).

## What works

- 36 pre-existing tests + 8 new = 44/44 green locally
  (`python -m pytest tests/ -q`), including site build integrity,
  internal-link resolution, BASE_PATH deployment, and now snapshot
  consistency and publish continuity.
- Full dataset audit (2026-12-04, `scripts/validate_data.py` and an
  independent copy at `/home/z/my-project/scripts/agent2_validate.py`):
  **1964 record files, 1964 index entries, 0 parse failures, 0 schema
  violations, 0 dangling index references, 0 orphan files, 0 index
  field mismatches, stats exact**. Sources: cisa-kev 1809, nvd 86,
  cert-fr 25, dgssi-ma 25, cisco-talos 10, harch-observatory 9.
- Data freshness: last ingestion commit 2026-12-03 20:03 UTC; KEV
  latest dateAdded 2026-11-30, CERT-FR latest 2026-12-02, DGSSI
  2026-12-03, NVD window through 2026-12-03; observatory curated
  2026-12-04. Next scheduled run 06:30 UTC.
- Site: 1907 pages, deterministic rebuild verified byte-identical;
  the 1 855-dead-links fix (789e064) was structural (every
  vulnerability now gets a detail page, enforced by
  `tests/test_build.py::test_vulnerability_detail_pages_complete` and
  `test_internal_links_resolve`).
- Secrets: none in the repo (verified by scan); GPG signing key only in
  Actions secrets; job-scoped permissions (`ci.yml` top-level
  `contents: read`, deploy job `pages: write`/`id-token: write`).

## What is broken or incomplete

- Nothing reproducibly broken after this session. Remaining risks are
  listed under "Findings not yet fixed".

## Work completed this session

- `212350e` — `fix(pipeline) : l'instantané engagé redevient la mémoire
  de travail — plus de divergence index/enregistrements` — publish()
  now seeds the SQLite store from the committed `data/records/*.json`
  (the store is gitignored, so scheduled runs used to start cold and
  index.json/stats.json silently dropped records that rolled out of a
  source window), plus a CLI guard aborting the run when all 5 external
  sources fail against an existing snapshot; 5 new tests in
  `tests/test_publish.py`.
- `4a6a884` — `feat(validation) : garde de cohérence de l'instantané —
  scripts/validate_data.py branché en CI et avant chaque commit
  d'ingestion` — committed snapshot validator + 3 tests
  (`tests/test_data_snapshot.py`), CI step before the test suite,
  ingest workflow now validates + tests BEFORE committing/pushing, job
  timeouts added (20/15/30 min), ADR reference fixed (S007 → S003),
  ingest commit message aligned with the `type(scope) : description`
  convention, README updated (44 tests, validation row).

## Tests & verification

- `python -m pytest tests/ -q` → **44 passed** (verified twice, before
  and after each change).
- `python3 scripts/validate_data.py` → **PASS** (1964/1964/0/0/0/0).
- `python3 site/build.py` twice → identical bytes ("deterministic OK",
  1907 pages, 1964 records, 1810 KEV).
- Cold-run simulation on a copy of the real snapshot: publish with a
  fresh (empty) store and a single new record → 1965 files = 1965
  index entries = stats.total, 0 orphans, 0 dangling, old records kept,
  fresh record added (`/tmp/sentinel_publish_e2e`, script:
  `/home/z/my-project/scripts/agent2_validate.py` context).
- Both commits GPG-signed: `git log --show-signature -1` → "Good
  signature from Vitalcheffe".
- GitHub API: 0 open issues/PRs; `git ls-remote` shows only
  `refs/heads/main` (no gh-pages branch — Pages = workflow artifact).

## Findings not yet fixed (ranked)

1. **Cross-run NVD→KEV enrichment loss** (pre-existing, unchanged by
   this session): if a CVE enters KEV after it left the NVD 7-day
   window, the fresh KEV record upserts over the old NVD record file
   (same rec_id), losing the NVD CVSS detail. A full fix would
   normalize over the union of the seeded snapshot + fresh records.
2. **normalize() dedup dead code** (`pipeline/sentinel/normalize.py`):
   the "same source + same rec_id → newest wins" branch never fires for
   vulnerability records (they are routed to the by-cve map before
   by_id is populated). Benign today (NVD/KEV dedup internally) but
   latent.
3. **DGSSI rec_id from URL slug** (`pipeline/sentinel/sources/dgssi.py`):
   if DGSSI changes a bulletin URL, a new rec_id appears → duplicate
   advisory + orphan (now caught by the validator, but no
   dedup-by-URL yet).
4. **Scoring timezone**: `scoring._days_ago` uses `dt.date.today()`
   (local runner date, UTC on GitHub runners) — fine in CI, slightly
   off by a day near midnight in non-UTC local runs.
5. **Ingestion doesn't run the R1–R7 gate over the seeded snapshot**
   (only fresh records); the committed-snapshot validator covers
   schema/index/stats but not the full provenance gate R1–R6.
6. **`feed.xml` non-vulnerability entries link to the site root**
   (build.py `build_feed`) instead of the record page — cosmetic.
7. History arrays grow by one "published" entry per record per daily
   run — unbounded but small; consider capping.

## Blockers & access limitations

- No GitHub MCP/`gh` tooling in this environment: Actions run history
  and the GITHUB_TOKEN permissions of *past* runs could not be
  inspected; unauthenticated API only returned the (empty) issue list
  before rate-limiting. The 2026-12-04 06:30 UTC scheduled run outcome
  is unverified.
- The live site itself was not fetched (network to github.io not
  attempted); conclusions about production come from the committed
  code, the deploy workflow definition, and CI tests.

## Exact next steps (ranked)

1. After the next 06:30 UTC run, confirm the data commit is GPG-signed,
   `scripts/validate_data.py` passed in the Actions log, and
   index/stats/files still match (0 orphans).
2. Fix finding 1: normalize over the seeded snapshot union so a KEV
   addition merges with (not replaces) an existing NVD record.
3. Add R1–R6 provenance checks over the full snapshot to
   `scripts/validate_data.py` (finding 5).
4. Stabilize DGSSI rec_ids (finding 3): derive from the bulletin URL
   without the trailing numeric index, or dedup by provenance.url.
5. Optional: alert on total-source outages (Actions notification or a
   badge) — the CLI now aborts, but nobody is paged.
