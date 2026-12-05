# Deployment — Harch Sentinel

## Production (live)

**https://harchcorp.github.io/harch-sentinel/** — GitHub Pages, deployed
automatically by the `ci` workflow on every push to `main` (including the
daily 06:30 UTC ingestion commits).

How it works:

- The `deploy-pages` job builds the site for the Pages subpath
  (`BASE_PATH=/harch-sentinel`, `SITE_ORIGIN=https://harchcorp.github.io/harch-sentinel`)
  and publishes it via `actions/deploy-pages`. No credentials beyond the
  workflow's own `id-token`; nothing to rotate.
- Tests run first (`test` job) — a failing suite blocks the deploy.
- The build is deterministic: same data snapshot, same bytes.

## Vercel (one founder fix away — root-caused in chantier 52)

Every push to `main` triggers a Vercel build (the repo is connected),
but **every build fails with `PYTHON_ENTRYPOINT_NOT_FOUND` until one
dashboard setting is fixed**. Root cause (reproduced byte-for-byte
locally with `vercel build`, CLI 68.6.0, chantier 52): the project was
imported with **Root Directory = `pipeline/`** — at import time the
repo root had no `pyproject.toml` yet, so Vercel's wizard scanned
subdirectories, found `pipeline/pyproject.toml` as the first Python
marker, and suggested `pipeline/` + Framework Preset "Python"; the
defaults were accepted. The build therefore runs *inside* `pipeline/`,
where no Python entrypoint can ever exist (the API lives at the repo
root), and it fails before `vercel.json` is even read. **No repo-side
change can fix a wrong build root** — an entrypoint outside the build
root is impossible.

### Founder one-time fix (dashboard, ~1 minute)

1. **Settings → General → Root Directory** → set to the repository
   root (`./`) → Save. (This is THE fix.)
2. Same page → **Framework Preset** → **Other** (recommended: static
   output + `api/index.py` as a file-based function serving only
   `/api/*` — the production harch-security shape). The repo also
   builds green under **Python** (see below), so either works.
3. **Deployments → Redeploy** (or push any commit). Expect Ready in
   ~1 min; then `harch-sentinel.vercel.app` serves and `/api/index`
   answers.
4. Then **Settings → Domains** → attach `sentinel.harchsecurity.tech`
   (DNS already points at Vercel: A 216.198.79.1 / 64.29.17.1).

### Why the repo now builds under BOTH presets (chantier 52)

- `pyproject.toml`: `tool.vercel.entrypoint = "api.index:handler"` —
  the builder requires **module:object**; the chantier-48 file-path
  form (`api/index.py:handler`) was rejected (reproduced locally
  under Framework Preset = Python). Note: the harch-security
  "chantier 36 lesson" does not transfer — that repo has a root
  `package.json`, so it is never detected as a Python-framework
  project; its `api/*.py` run as classic file-based functions.
- `vercel.json` builds to **`public/`** (`python3 site/build.py public`,
  root-domain layout — no `BASE_PATH`): under **Other**,
  `outputDirectory: public` serves the static site; under **Python**,
  Vercel serves `public/` as static and routes everything else to the
  entrypoint function (which serves `/api/*` and 404s the rest — under
  the Python preset unknown paths answer the API's JSON 404 instead
  of the branded 404 page). Both presets serve the identical site +
  API from the same committed snapshot.
- `functions.api/index.py` — `includeFiles: data/*.json` bundles the
  published snapshot's top-level JSONs (stats / index / sources /
  limitations) into the function; `excludeFiles` keeps the bundle
  lean (records, observatory, reports, pipeline, tests… are not
  bundled — the static site serves them).
- `cleanUrls` and the three security headers mirror the production
  harch-security deployment on the same platform.
- GitHub Pages is untouched: the default output stays `dist/`
  (`ci.yml` / `ingest.yml` build with `BASE_PATH`, no argument).
- Local reproduction recipe (how all of this was verified):
  `npx vercel@68.6.0 build` against a scratch `.vercel/project.json` —
  `framework: null` → green (static + function); `framework: "python"`
  → green (public/ static + entrypoint function);
  `rootDirectory: "pipeline"` → the exact platform error.

### Public status API (read-only, CORS `*`, cache 5 min)

| endpoint | returns |
|---|---|
| `/api/index` | service card: edition, counts, buckets, endpoint list, links |
| `/api/index/health` | liveness |
| `/api/index/stats` | the committed `data/stats.json`, verbatim |
| `/api/index/recent` | most recent records — `?limit=` (1–200, default 25), `?kind=`, `?source=`, `?bucket=` |
| `/api/index/record?id=…` | one record by exact id (e.g. `CVE-2026-12345`) |
| `/api/index/sources` | source & license register |
| `/api/index/limitations` | source failures — published, never faked |

Honesty rules: every value comes from the committed snapshot; a missing
bundle file answers **503** with the reason, never fabricated data.
Tested by `tests/test_api_index.py` (15 tests) plus a local real-HTTP
smoke over the handler class.

## Upgrade path: custom domain (founder one-time setup)

To serve **https://sentinel.harchsecurity.tech** on the Vercel project:

1. **DNS** (registrar, alongside existing records):
   - `sentinel` A `216.198.79.65`
   - `sentinel` A `64.29.17.65`
   (Vercel anycast — the same pair observed for app/lab/docs on 2026-12-03.)
2. **Vercel**: add domain `sentinel.harchsecurity.tech` to the imported
   project (the build needs no change — root layout is the default).
3. Once the custom domain serves 200, disable the Pages deploy job in
   `.github/workflows/ci.yml` (one `if: false` or delete the job) to avoid
   running two productions.

The same code, data and tests serve both targets — only the two
environment variables change (`BASE_PATH` / `SITE_ORIGIN` for Pages).

## Local

```bash
cd pipeline && pip install -e ".[test]"  # pipeline + test deps
python3 -m sentinel.cli run              # ingest + validate + publish
python3 site/build.py                    # build dist/ (root domain layout)
BASE_PATH=/harch-sentinel python3 site/build.py   # Pages layout
python3 -m http.server 8090 -d dist      # serve locally
python3 -m pytest tests/ -q              # full test suite (72 tests)
```
