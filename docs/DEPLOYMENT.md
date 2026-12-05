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

## Vercel (live since 2026-12-05 — chantier 48)

The repo is imported as a Vercel project. Vercel **auto-detects Python**
from the repo's .py files, so the build requires a Python entrypoint —
without one it fails with `PYTHON_ENTRYPOINT_NOT_FOUND` (observed on the
first import, 2026-12-05 23:30 UTC). The entrypoint is `api/index.py`,
which is a real product surface, not a stub: the **Harch Sentinel public
status API**.

`vercel.json` drives the deployment:

- `buildCommand: python3 site/build.py` + `outputDirectory: dist` — the
  same deterministic static site, built **without** `BASE_PATH` (root
  domain layout, the build default).
- `functions.api/index.py` — the public status API; `includeFiles:
  data/*.json` bundles the published snapshot's top-level JSONs
  (stats / index / sources / limitations) into the function;
  `excludeFiles` keeps the bundle lean (records, observatory, reports,
  pipeline, tests… are not bundled — the static site serves them).
- `cleanUrls` and the three security headers mirror the production
  harch-security deployment on the same platform.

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
python3 -m pytest tests/ -q              # full test suite (71 tests)
```
