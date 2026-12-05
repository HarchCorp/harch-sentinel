# HARCH_SENTINEL_STATE

## Status

Healthy and live — **stable record identity shipped (chantier 51, 2026-12-05: DGSSI/TALOS rec_ids re-anchored on the URL path — a host change can never fork an id; 50 snapshot records migrated, 76/76 tests, live ingest-continuity simulated, REAL scheduled ingest survived the migration)**, WALL METHOD audit passed (chantier 49: three walls over chantier 48; 2 defects fixed, production re-verified), pipeline hardened, cross-run enrichment shipped, Vercel build fixed in-repo + public status API shipped (chantier 48), **R1–R6 provenance gate over the whole committed snapshot (chantier 50: 2070/2070 clean)**, production on GitHub Pages serving the 2074-record edition deployed 2026-12-05 15:52 UTC. Vercel build ROOT-CAUSED (chantier 52, 2026-12-05): the project import set Root Directory = `pipeline/`, so every Vercel build runs inside pipeline/ where no entrypoint can exist and fails with PYTHON_ENTRYPOINT_NOT_FOUND regardless of repo fixes; the repo is now dual-preset-ready (module:object entrypoint + public/ static output — both presets build green locally) and awaits one founder dashboard fix: Root Directory → repo root (exact steps below). **Mobile overflow fixed (2026-12-06): production Pages home overflowed 135px at 375px — chip-open nowrap + data tables; CSS fixed in the design system, verified 0px locally before push, re-verified live after deploy.**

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
  under the Vercel Python preset it is the entrypoint
  (`tool.vercel.entrypoint = "api.index:handler"`, module:object —
  chantier 52), under "Other" a file-based function at /api/index.
  503-with-reason when the bundle lacks a data file; never fabricated.
  CORS `*`, 5-min cache. The Vercel build renders to `public/` so both
  presets serve the same static site.
- **Validation** — `pipeline/sentinel/validate.py` (gate R1–R7 for
  fresh records), `scripts/validate_data.py` (committed-snapshot gate:
  records ↔ index ↔ stats), both wired into CI and into
  `.github/workflows/ingest.yml` (daily 06:30 UTC, GPG-signed data
  commits as Vitalcheffe).

## What works

- 77/77 green locally (`python -m pytest tests/ -q`, chantier 52),
  including site build integrity, internal-link resolution, BASE_PATH
  deployment, custom output dir (dual-preset), snapshot consistency,
  publish continuity, cross-run enrichment and the API (incl.
  real-HTTP methods).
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

## Work completed this session (2026-12-06 — production mobile overflow fixed)

WALL 2 sweep of the live Pages production (10 checks, desktop+mobile): 9/10 green; one real defect — the home page overflows 135px horizontally at 375px. Measured culprits in the live DOM: `.chip-open` (white-space:nowrap, 398px wide) and `table.grid` (min-content 441px, no scroll container). The mainnav is already an overflow-x strip (fine). Fix in `site/design/main.css` @680px: chip wraps, tables become block-level scroll containers. Local rebuild: 1995 pages, mobile overflow 0px; 77/77 tests, validate_data PASS, build deterministic — then pushed; CI deploys Pages.

## Work completed this session (2026-12-05, chantier 52 — Vercel build root-caused: Root Directory = pipeline/)

Trigger: the founder pasted the build log of the a33fef8 push (the first
observed auto-triggered Vercel build — the repo has been connected since
the chantier-49 founder action): failed with the same generic
`PYTHON_ENTRYPOINT_NOT_FOUND` as the first import build, despite
chantier 48's entrypoint config. Investigation with `npx vercel@68.6.0
build` against scratch `.vercel/project.json` settings — every platform
behavior reproduced, the error byte-for-byte:

1. **Root cause: the import set Root Directory = `pipeline/`.** The
   platform's GENERIC error variant ("No python entrypoint found … or
   define an entrypoint in one of: app.py, …, api/index.py, …") only
   occurs when the build root has NO entrypoint setting AND no default
   candidate file — impossible at the repo root (api/index.py IS a
   default candidate, and the setting exists). Reproduced exactly with
   `rootDirectory: "pipeline"`: the build runs inside pipeline/ (its
   pyproject.toml has no entrypoint, the directory has no candidate
   file) — the platform's message, verbatim. Why the import chose it: at
   import time the repo ROOT had no pyproject.toml (chantier 48 added it
   AFTER the import failure), so the wizard scanned subdirectories and
   suggested the first Python marker found: pipeline/pyproject.toml.
   **No repo-side change can fix a wrong build root** — an entrypoint
   outside the build root is impossible; the founder dashboard fix
   (below + DEPLOYMENT.md) is the only unblock.
2. **The chantier-48 entrypoint format was invalid anyway** (found while
   mapping the error): under Framework Preset = Python a file-path form
   is rejected — `"api/index.py:handler"` produces the SPECIFIC error
   variant ('…but no matching module file was found. Use "module:object"
   format'). Fixed: `entrypoint = "api.index:handler"` (module api.index
   → api/index.py, object handler) — verified in the generated bundle
   launcher (`__VC_HANDLER_MODULE_NAME: "api.index"`,
   `__VC_HANDLER_VARIABLE_NAME: "handler"`).
3. **The Python preset drops the static site** (found while mapping):
   under Python, `outputDirectory` is ignored and ALL routes go to the
   single entrypoint function (the build output had NO static
   directory). Vercel's framework convention serves `public/` at the
   build root as static. Fixed: `site/build.py` takes an optional
   output-dir argument (default `dist/` — GitHub Pages/CI untouched);
   `vercel.json` buildCommand renders `public/` → **both presets now
   serve the identical site + API** (Other: outputDirectory public +
   file-based function; Python: public/ static convention + entrypoint
   function). New test `test_custom_output_dir_argument`; suite 76 →
   **77**.
4. **harch-security lesson corrected**: that repo's
   `entrypoint = "api/scan.py:handler"` (also file-path form) never went
   through the Python framework builder — its root `package.json` means
   import detection never picks the Python preset; its api/*.py run as
   classic file-based functions. The "chantier 36: 404→200" causation
   was misattributed; the file-path entrypoint form was never valid
   anywhere.

Verified locally (matrix, CLI 68.6.0): framework null (Other) @ repo
root → green — static 1995 pages + functions/api/index.func with
data/*.json; python @ repo root → green — public/ static + python.func
entrypoint bundle (api/index.py + data/*.json via includeFiles);
python @ pipeline/ → the exact platform error (expected red until the
founder fixes Root Directory). 77/77 tests, validate_data PASS
(2074/2074), real-HTTP API smoke 17/17, dist build deterministic.

Commit: pyproject.toml (module:object), site/build.py (out-dir arg),
vercel.json (public/ + excludeFiles), .gitignore (public/), tests (+1),
api/index.py docstring, README, ADR-S001, DEPLOYMENT.md (root cause +
founder steps), this state file.

## Work completed this session (2026-12-05, chantier 51 — stable record identity, DGSSI rec_id)

The DGSSI adapter derived rec_ids by slugging the WHOLE URL and keeping the
last 60 characters — host included. Two live consequences in the committed
snapshot: (a) every DGSSI id was a mid-word truncated fragment embedding
host junk (`DGSSI-ov-ma-fr-bulletins-…`, `DGSSI-erabilites-critiques-…`),
displayed on the production Advisories page; (b) structural instability —
the id anchored on the END of the URL, so any host-form change (www. ↔ bare,
http → https) or path-prefix move would silently fork every id, accumulating
a duplicate record per bulletin (the old id's file never leaves the
snapshot), while two distinct bulletins sharing a truncated tail would
silently merge via normalize's "newest retrieval wins". Talos had the
identical disease (found during this investigation). CERT-FR is immune
(extracts the canonical CERTFR-… reference from the path).

Fixed (ADR-S003, `pipeline/sentinel/sources/ids.py`): the id now derives from
the URL PATH's last segment — the CMS item slug, per-site unique (DGSSI's
own -0/-1/-2 disambiguation suffixes prove it) — capped at 80 chars,
fail-closed on collisions (`assert_unique`: two distinct URLs → one id
aborts the run instead of silently merging). Both adapters rewired.
Snapshot migrated (`scripts/migrate_rec_ids.py`, idempotent, git-mv +
index.json remap): 44 records (34 DGSSI + 10 TALOS; one DGSSI id was already
collision-stable). 4 new regression tests (host-invariance, no host junk,
fail-closed collision, end-to-end adapter ids). Suite 72 → **76**.

Verification: validator PASS 2070/2070 (R1–R6 clean over the migrated
snapshot), site rebuilt (1991 pages), and LIVE ingest-continuity
simulation — a real DGSSI page fetch + a real Talos feed fetch under the
new derivation, merged into the migrated snapshot via
`normalize.merge_cross_run`: 45 seeded + fresh windows → 45 records, zero
duplicates resurrected, zero lost.

**WALL METHOD audit of chantier 51 (same day, before this state entry was
finalized): three additional findings, all fixed.**
(1) The 80-char slug cap still truncated 6 records with tails of 81–101
chars (mid-slug truncation, unstable across any future cap change) — cap
raised to 120 (longest observed tail: 101), the 6 ids re-migrated to full
slugs. (2) CERT-FR's fallback id (links without a canonical CERTFR- ref)
had the same whole-URL disease — rerouted through `slug_rec_id`; the
canonical-ref path (all 37 real records) is untouched. (3) The real
15:52 UTC scheduled ingest ran against the migrated snapshot and PASSED
end-to-end: 2074 records committed, R1–R6 clean, deploy-pages green,
production search index serves 2074 ids with zero host junk and zero
duplicates — the migration survived first contact with production.

## Work completed this session (2026-12-05, chantier 50 — R1–R6 gate over the committed snapshot)

State-file finding 5 (ranked next): the committed-snapshot validator covered
schema/index/stats but NOT the pipeline provenance gate — a hand-edited or
merge-damaged record could carry an R1–R6 violation nobody would catch.
Fixed: `scripts/validate_data.py::validate_provenance()` converts every
committed record through `IntelRecord.from_dict` and runs the full pipeline
gate (`pipeline/sentinel/validate.py::validate_records`) — fail-closed on a
missing sources register or unimportable gate. Wired into CI + the ingest
workflow (both already call the script). New test
`test_validator_runs_provenance_gate` (R1 unknown-source + R4 same-domain
corroboration caught, clean pass + fail-closed verified). Result on the real
snapshot: **R1–R6 over 2070 committed records, zero violations** — the
published truth is genuinely gate-clean. Suite 71 → **72**.

## Work completed this session (2026-12-05, chantier 49 — WALL METHOD: three walls over chantier 48)

Independent re-verification of the entire chantier-48 delivery (repo, commits,
CI, live infrastructure), done from scratch — no previous conclusion trusted.

**WALL 1 — independent verification (repo, commits, CI).** Local `main` ==
`origin/main` == 91ba99f, tree clean. Tests re-run from scratch: 68/68 green,
validate_data PASS, real-HTTP smoke 17/17, build deterministic. GitHub API
(PAT, read-only): CI green on all three chantier-48 commits (test +
deploy-pages both success); no webhooks on the repo (confirms push-to-Vercel is
impossible without founder action). **Defect found: the three chantier-48
commits (plus 212350e, 4a6a884, 9941c35) showed `unknown_key` on GitHub** —
signed with the workspace key 68A077D4BCBC6FE0F3D086154D6BCCADE76760F2, which
was NOT registered on the account (the keyring was regenerated on 2026-12-03
and again before chantier 48; only the older 4FDF… key was registered).
**Fixed: key registered via POST /user/gpg_keys → all six commits now show
Verified/valid on GitHub.** Both keys in the persisted keyring
(config/gnupg) are now registered, so future signed commits verify too.

**Defect found: the 2026-12-05 06:30 UTC scheduled ingest never ran** (GitHub
scheduled workflows are best-effort; the 2026-12-04 run was delayed to 15:14
UTC and failed at a test step — that one was chantier 47's trigger). Data was
~20 h stale. **Fixed: (a) workflow_dispatch run 47533911812 triggered via API
— success: ingest job 26 s, deploy-pages 17 s, signed data commit 598fd62
(Verified on GitHub), snapshot 2043 → 2070 records, live site serving the new
edition within a minute of the push; (b) backup cron `37 18 * * *` added to
`ingest.yml` so one dropped schedule no longer means a stale day.**

**WALL 2 — real-world production verification.** Pages:
https://harchcorp.github.io/harch-sentinel/ → 200, title correct, all asset
paths carry the /harch-sentinel base, live home shows the 2070 total, live
sitemap.xml **byte-identical (sha256) to a fresh local build from HEAD**,
record pages verified live (CVE-2002-0367, CVE-2024-4577 and today's fresh
CVE-2026-142640 all 200 with the id on the page), feed.xml/robots.txt serve,
unknown pages 404 with the branded 404 page. Advisories/publications/
developments are listing-only by design (1979/1979 vulnerabilities have
detail pages — complete). DNS: `sentinel.harchsecurity.tech` →
216.198.79.1 / 64.29.17.1 (Vercel; the root domain resolves to .65/.17.65 —
the chantier-48 note that said .65 for the subdomain was wrong). Vercel:
`harch-sentinel.vercel.app` → 404 DEPLOYMENT_NOT_FOUND; the `-git-main-` and
hash deployment URLs → 302 `Protected by Vercel Authentication` — that wall
is **team-wide standard protection** (harch-security's `-git-` URLs are
identically protected while its production is public), NOT a sentinel
defect. Conclusion: **no public Vercel deployment exists; the API product
surface is verified locally only (71 unit tests + 17-check smoke) until the
founder action below.** Production aliases ARE public under this team:
harch-security.vercel.app → 307 → harchsecurity.tech.

**WALL 3 — quality and failure audit fixes (all committed this session).**
(1) `api/index.py` data-dir resolution hardened: the bundle layout was a
single unverified assumption (project-base cwd per Vercel docs vs repo vs
flat bundle) — now `_resolve_data()` tries all three documented shapes and
keeps the honest 503 if none carries index.json; (2) `do_OPTIONS` added
(204 + Access-Control-Allow-Methods/Max-Age + Allow) so CORS preflights no
longer hit a 501; CORS `*` also added to HEAD responses; (3) three new tests
(real-HTTP OPTIONS/HEAD/405 over the actual handler class + resolution
candidates + default fallback), suite 68 → **71**; (4) backup ingest cron;
(5) README/DEPLOYMENT.md test counts corrected.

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

- `python -m pytest tests/ -q` → **77 passed** (76 through chantier 51 +
  1 dual-preset output-dir test, chantier 52; verified before and after
  each change).
- Real-HTTP smoke over the handler class (loopback server, same relative
  layout as the function bundle) → 17/17 checks PASS
  (`/home/z/my-project/scripts/sentinel_api_smoke.py`); plus live-HTTP
  OPTIONS/HEAD/405 coverage inside `tests/test_api_index.py`.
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
- Chantier 52 build matrix (`npx vercel@68.6.0 build`, scratch
  `.vercel/project.json`): framework null @ root → green; python @
  root → green; python @ pipeline/ → the exact platform error,
  byte-for-byte. Real-HTTP API smoke 17/17 re-run after the changes;
  `validate_data.py` PASS.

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
5. ~~Ingestion doesn't run the R1–R7 gate over the seeded snapshot~~
   **DONE (2026-12-05, chantier 50)**: `scripts/validate_data.py` now runs
   the full pipeline review gate R1–R6 (ADR-S002) over every committed
   record (fail-closed on a missing register or unimportable gate), wired
   into CI and the ingest workflow — 2070/2070 records clean on 2026-12-05.
   (R7 report frontmatter already runs there via the pipeline gate.)
6. **`feed.xml` non-vulnerability entries link to the site root**
   (build.py `build_feed`) instead of the record page — cosmetic.
7. History arrays grow by one "published" entry per record per daily
   run — unbounded but small; consider capping.

## Blockers & access limitations

- GitHub Actions history, check-runs, webhooks, Pages build status and
  commit verification ARE readable with the stored PAT (used by the chantier
  49 walls); unauthenticated calls rate-limit.
- **Vercel build (the one open blocker — ROOT-CAUSED chantier 52;
  founder dashboard fix required)**: the repo IS connected (the a33fef8
  push auto-triggered a build), but every build fails
  `PYTHON_ENTRYPOINT_NOT_FOUND` because the import set **Root Directory
  = `pipeline/`** — the build runs inside pipeline/, where no entrypoint
  can exist (see chantier 52 above). The repo side is now
  dual-preset-ready and can do no more. The Vercel MCP connection
  remains **unauthorized for team `vitalcheffes-projects` (teamId
  `team_ZNB45AtVRtolXVR0yj9D4Dsz`) — 403** (re-verified 2026-12-05; once
  the founder authorizes team access for the connection, project
  settings become verifiable from this workspace).
  Founder steps (dashboard — ALSO in docs/DEPLOYMENT.md):
  (1) Settings → General → **Root Directory → `./` (repository root)**,
  Save — THE fix; (2) Framework Preset → **Other** (recommended; Python
  also builds green since chantier 52); (3) Deployments → **Redeploy**
  (expect Ready ~1 min, then `harch-sentinel.vercel.app` serves and
  `/api/index` answers); (4) Settings → Domains → attach
  `sentinel.harchsecurity.tech` (DNS already pointed at Vercel:
  216.198.79.1 / 64.29.17.1). The crypto-lab/docs/map subdomains are
  pointed but not attached either — likely the same wrong-root imports
  (check their Root Directory too).
- Vercel build logs behind the dashboard are not readable from this
  environment; the a33fef8 failure log came from the founder dashboard
  paste (PYTHON_ENTRYPOINT_NOT_FOUND — ROOT CAUSE FOUND chantier 52:
  Root Directory = pipeline/, not the entrypoint; chantier 48's "root
  cause removed" claim was wrong — it had fixed a second, latent defect
  (the file-path entrypoint format) that would have surfaced as the
  specific error variant only AFTER the root fix).

## Exact next steps (ranked)

1. **Founder Vercel actions (unblocks the public API)**: (a) Settings →
   General → **Root Directory → repository root** (THE fix — everything
   else is secondary); (b) Framework Preset → Other (or leave Python —
   both build green since chantier 52); (c) Deployments → Redeploy;
   (d) attach `sentinel.harchsecurity.tech` in Settings → Domains;
   (e) check the crypto ecosystem projects' Root Directory too (same
   import era, likely the same wrong root); (f) optionally authorize
   the Vercel connection for team `vitalcheffes-projects` so project
   settings become verifiable from this workspace.
2. After the next scheduled run (06:30 or 18:37 UTC — backup cron added in
   chantier 49), confirm the data commit is signed/Verified, the validator
   passed in the Actions log, and the Pages site serves the new edition
   (observed live and healthy on 2026-12-05 for dispatch run 47533911812).
3. Add R1–R6 provenance checks over the full snapshot to
   `scripts/validate_data.py` ~~(finding 5)~~ **DONE (chantier 50)**.
4. Stabilize DGSSI rec_ids (finding 3): derive from the bulletin URL
   without the trailing numeric index, or dedup by provenance.url.
5. Optional: alert on total-source outages (Actions notification or a
   badge) — the CLI now aborts, but nobody is paged.
