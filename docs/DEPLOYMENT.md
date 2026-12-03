# Deployment — Harch Sentinel

Target: **https://sentinel.harchsecurity.tech** (Vercel, static).

## Automatic

- Every push to `main` triggers CI (tests + deterministic build check)
  and the Vercel deployment (`vercel.json`: `python3 site/build.py` →
  `dist/`).
- Daily at 06:30 UTC, the `ingest` workflow refreshes the data snapshot
  and commits it (GPG-signed — ADR-S003), which triggers a redeploy.

## Founder one-time setup (DNS + Vercel)

Same pattern as app/lab/docs (already verified for those):

1. **DNS** (registrar, alongside existing records):
   - `sentinel` A `216.198.79.65`
   - `sentinel` A `64.29.17.65`
   (Vercel anycast — the same pair observed for app/lab/docs on 2026-12-03.)
2. **Vercel**: create project → import `HarchCorp/harch-sentinel` →
   framework "Other" (vercel.json drives everything) → add domain
   `sentinel.harchsecurity.tech`.
3. First deploy: confirm the build log runs `python3 site/build.py` and
   the domain serves 200.

## Local

```bash
cd pipeline && pip install -e .          # pipeline
python3 -m sentinel.cli run              # ingest + validate + publish
python3 site/build.py                    # build dist/
python3 -m http.server 8090 -d dist      # serve locally
python3 -m pytest tests/ -q              # full test suite
```
