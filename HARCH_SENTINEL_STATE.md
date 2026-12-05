# HARCH_SENTINEL_STATE

## Status

Healthy and live — pipeline hardened (cold-store orphan bug fixed, snapshot-consistency gate in CI), **cross-run enrichment shipped (chantier 47: a KEV arrival now enriches the seeded NVD record instead of overwriting it; store made pure per publish)**, **Vercel build fixed in-repo + public status API shipped (chantier 48: api/index.py + pyproject tool.vercel.entrypoint — PYTHON_ENTRYPOINT_NOT_FOUND root cause removed), one founder dashboard action left to trigger the deployment**, 68/68 tests green, production on GitHub Pages (last updated 2026-12-05).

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
  renders `dist/` from `data/`; deployed to
  https://harchcorp.github.io/harch-sentinel/ on every push to `main`
  (ci.yml `deploy-pages`) AND by the ingest workflow's own `deploy-pages`
  job whenever the daily run pushes data (required: the data commit is
  pushed with GITHUB_TOKEN, which does NOT trigger ci — without the job
  every daily ingest left the site one data-generation stale; fixed
  2026-12-05). No `gh-pages` branch; Pages serves the workflow artifact.
- **Public API (Vercel)** — `api/index.py` (chantier 48): read-only status
  API exposing the committed snapshot as JSON (`/api/index`, `/stats`,
  `/recent`, `/record?id=`, `/sources`, `/limitations`, `/health`);
  doubles as the Python entrypoint the auto-detected Vercel Python preset
  requires. 503-with-reason when the bundle lacks a data file; never
  fabricated. CORS `*`, 5-min cache.
- **Validation** — `pipeline/sentinel/validate.py` (gate R1–R7 for
  fresh records), `scripts/validate_data.py` (committed-snapshot gate:
  records ↔ index ↔ stats), both wired into CI and into
  `.github/workflows/ingest.yml` (daily 06:30 UTC, GPG-signed data
  commits as Vitalcheffe).

## What works

- 36 pre-existing tests + 8 + 9 new = 53/53 green locally
  (`python -m pytest tests/ -q`), including site build integrity,
  internal-link resolution, BASE_PATH deployment, snapshot
  consistency, publish continuity and cross-run enrichment.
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

## Work completed this session (2026-12-05, chantier 48 — Vercel build + public API)

Trigger: the first Vercel deployment of the imported project failed
  (2026-12-05 23:30 UTC, commit d8a2c7f):
  `PYTHON_ENTRYPOINT_NOT_FOUND` — Vercel auto-detects Python from the
  repo's .py files and demands a Python entrypoint; the repo had none
  (pure static-site build). Fixed by shipping the entrypoint as a real
  product surface instead of a stub:

1. **`api/index.py` — Harch Sentinel public status API**: a read-only
   JSON function (BaseHTTPRequestHandler, same pattern as the proven
   harch-security production functions) exposing the committed snapshot
   — service card (edition, counts, buckets), `recent` (limit 1–200,
   filters kind/source/bucket), `record?id=`, `stats`, `sources`,
   `limitations`, `health`. Honesty preserved: a missing bundle file
   answers 503 with the reason, never fabricated data; 405 on writes;
   CORS `*`; 5-min cache.
2. **`vercel.json`** — kept `buildCommand`/`outputDirectory` (static site
   from the same deterministic build) + added `functions.api/index.py`
   (`includeFiles: data/*.json` bundles the published snapshot's
   top-level JSONs; `excludeFiles` keeps records/observatory/reports/
   pipeline/tests out of the bundle) + `cleanUrls`, mirroring the
   production harch-security deployment shape on the same platform.
3. **Tests**: `tests/test_api_index.py` (15 tests — card, mount variants,
   verbatim endpoints, ordering, limit parsing, filters, 404/400, and the
   503 honesty path with a missing data dir); suite 53 → 68.
4. **Docs**: `docs/DEPLOYMENT.md` rewritten (Vercel live section + API
   table), README updated (API row, 68 tests, Vercel automation entry).

Verified locally: 68/68 tests; real-HTTP smoke of the actual handler
   class (17/17 checks — statuses, verbatim stats, ordering, CORS,
   content-type); build determinism byte-identical (1964 pages);
   `scripts/validate_data.py` PASS; CI green on both commits (ccd24c9,
   6084d87). Live deployment NOT yet verified: 25+ min after the pushes
   the Vercel project domain still returns DEPLOYMENT_NOT_FOUND — the
   imported project deploys no build on push (unlike the harch-security
   project, which auto-deploys in ~1-2 min; no repo webhooks exist —
   see "Blockers"). The fix itself is the account-proven shape
   (harch-security chantier 36: bare api/ is NOT picked up, hence the
   `pyproject.toml` `tool.vercel.entrypoint = "api/index.py:handler"`).

## Work completed in the previous session (2026-12-05, chantier 47 — roadmap rank 7)

Trigger: the 2026-12-04 15:14 UTC ingest run **failed at the test step**
(`test_partial_outage_still_publishes`: 1965 foreign record ids leaked
into the test's tmp index). Root causes, both fixed:

1. **Store purity** (the CI failure): `publish()` never reset the SQLite
   cache — the CI job's real ingest step populated `pipeline/intel.db`,
   then the tests (DATA monkeypatched, DB not) saw those rows leak. Now
   `Store.reset()` runs first: publish is a pure function of (committed
   snapshot, fresh records). Also fixes: a record removed from the
   snapshot no longer resurrects from cache; tests patch `cli.DB` too.
2. **Cross-run enrichment** (roadmap rank 7 / finding 1): a CVE entering
   KEV after leaving the NVD window overwrote the NVD record (same
   rec_id = CVE), losing CVSS/summary/references.
   `normalize.merge_cross_run()` applies the ADR-S002 `_merge_vuln`
   rules in every direction (KEV-after-NVD, NVD-after-KEV, KEV over an
   already-corroborated record): the record becomes corroborated, NVD
   technical data is retained, CISA corroboration is added.
3. **Total-outage alert** (rank 7): the abort guard now emits
   `::error::title=SENTINEL TOTAL OUTAGE|…` — the scheduled-run failure
   email and the Actions page state the cause explicitly.

Verified: 53/53 tests; full real-data e2e on a scratch copy (5 live
sources: 1811 KEV / 118 NVD / 25 CERT-FR / 25 DGSSI / 10 Talos / 9
observatory → 2053 files = index = stats, validate_data PASS, site
rebuild 1974 pages, the 4 existing corroborated records kept their
CVSS and payload); CI green on 0981d0b; ingest workflow_dispatch run
triggered to close the data gap left by the failed run.
4. **Deploy-after-data production defect fixed (`ab8eb65`)**: the data
   commit is pushed with GITHUB_TOKEN, which does NOT trigger the ci
   workflow (GitHub blocks recursive runs) — every daily ingest left the
   live site one data-generation stale until some other push happened
   (observed: last deployment was at code commit 0981d0b while the data
   commit fdf2680 never deployed). The ingest workflow now carries its own
   `deploy-pages` job (needs/if-gated on `pushed` output, same
   steps/permissions as ci's proven job). **Verified live**: deployment
   `ab8eb65` (2026-12-04 20:27 UTC) serves today's data — the live feed
   carries 2026-12-04 pubDates and the newest CVEs; daily 06:30 UTC runs
   now deploy automatically.

## Work completed in the previous session (2026-12-04)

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

- `python -m pytest tests/ -q` → **68 passed** (53 + 15 API vectors;
  verified before and after each change).
- Real-HTTP smoke over the handler class (loopback server, same relative
  layout as the function bundle) → 17/17 checks PASS
  (`/home/z/my-project/scripts/sentinel_api_smoke.py`).
- `python3 scripts/validate_data.py` → **PASS** (1964/1964/0/0/0/0 on the
  committed snapshot; 2053/2053 on the e2e scratch run).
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

1. ~~Cross-run NVD→KEV enrichment loss~~ **DONE (2026-12-05, chantier 47)**:
   `normalize.merge_cross_run` enriches over the seeded∪fresh union; the
   store is reset per publish.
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
  before rate-limiting. (Chantier 48: Actions history IS readable with
  the stored PAT; unauthenticated calls rate-limit.)
- **Vercel build trigger (chantier 48, the one open blocker)**: pushes
  to `main` produce NO Vercel build — 25+ min observed on both pushes
  (ccd24c9, 6084d87), while the harch-security project auto-deploys on
  every push within ~1-2 min. The repo has zero webhooks (PAT-based
  integrations would create one) and no Vercel token is available to
  this environment. Founder step (dashboard, one click): open the
  harch-sentinel project → Deployments → **Redeploy** the latest commit
  (`6084d87`), and Settings → Git → reconnect the repo if auto-deploy
  should work like harch-security's. DNS for
  `sentinel.harchsecurity.tech` is ALREADY pointed at Vercel
  (A 216.198.79.65 / 64.29.17.1, verified 2026-12-05) — after the first
  Ready deployment, add the domain in project Settings → Domains (the
  crypto-lab/docs/map subdomains are pointed but not attached either:
  their project domains serve empty/DEPLOYMENT_NOT_FOUND).
- The Vercel build logs behind the dashboard are not readable from
  this environment; the first build's failure is known from the founder
  dashboard paste (PYTHON_ENTRYPOINT_NOT_FOUND).

## Exact next steps (ranked)

1. **Founder dashboard actions (unblocks everything Vercel)**: (a)
   Redeploy latest on harch-sentinel (expect Ready in ~1 min, then
   https://harch-sentinel.vercel.app + /api/index serve publicly —
   custom subdomains are gated but project domains are public on this
   account); (b) attach `sentinel.harchsecurity.tech` in Settings →
   Domains; (c) same for the crypto ecosystem projects (empty
   deployments today — see the ecosystem state files).
2. After the next 06:30 UTC run, confirm the data commit is GPG-signed,
   `scripts/validate_data.py` passed in the Actions log, and
   index/stats/files still match (0 orphans).
3. Add R1–R6 provenance checks over the full snapshot to
   `scripts/validate_data.py` (finding 5).
4. Stabilize DGSSI rec_ids (finding 3): derive from the bulletin URL
   without the trailing numeric index, or dedup by provenance.url.
5. Optional: alert on total-source outages (Actions notification or a
   badge) — the CLI now aborts, but nobody is paged.
