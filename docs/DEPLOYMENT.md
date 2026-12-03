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

## Upgrade path: custom domain (founder one-time setup)

When you want **https://sentinel.harchsecurity.tech** (Vercel, static):

1. **DNS** (registrar, alongside existing records):
   - `sentinel` A `216.198.79.65`
   - `sentinel` A `64.29.17.65`
   (Vercel anycast — the same pair observed for app/lab/docs on 2026-12-03.)
2. **Vercel**: create project → import `HarchCorp/harch-sentinel` →
   framework "Other" (`vercel.json` drives everything: `python3 site/build.py`
   → `dist/`) → add domain `sentinel.harchsecurity.tech`.
3. The Vercel build runs **without** `BASE_PATH` — the site serves from the
   domain root, which is the build default.
4. Once the custom domain serves 200, disable the Pages deploy job in
   `.github/workflows/ci.yml` (one `if: false` or delete the job) to avoid
   running two productions.

The same code, data and tests serve both targets — only the two environment
variables change.

## Local

```bash
cd pipeline && pip install -e .          # pipeline
python3 -m sentinel.cli run              # ingest + validate + publish
python3 site/build.py                    # build dist/ (root domain layout)
BASE_PATH=/harch-sentinel python3 site/build.py   # Pages layout
python3 -m http.server 8090 -d dist      # serve locally
python3 -m pytest tests/ -q              # full test suite (36 tests)
```
