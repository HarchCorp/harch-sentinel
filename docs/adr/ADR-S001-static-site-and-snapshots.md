# ADR-S001 — Static research site with committed data snapshots

**Status:** accepted 2026-12-04

## Context

Harch Sentinel must publish intelligence on `sentinel.harchsecurity.tech`
with zero tolerance for invented data, on a budget of zero infrastructure
cost, while every conclusion must remain auditable.

## Decision

1. The site is **statically generated** (`site/build.py` → `dist/`) from a
   **committed data snapshot** (`data/`). The build never touches the
   network — the exact bytes served were reviewed in git.
2. Ingestion (`pipeline/`) runs **outside the build**: on demand, and daily
   via GitHub Actions (ADR-S003). It writes `data/records/*.json`,
   `data/index.json`, `data/stats.json`, `data/limitations.json`.
3. SQLite (`pipeline/intel.db`, gitignored) is the queryable working store;
   JSON is the published truth — diffable, reviewable, portable.
4. Deployment is Vercel (`vercel.json`): `python3 site/build.py public`
   → `public/`, served as static under both the "Other" preset
   (`outputDirectory`) and the Python preset (`public/` convention),
   plus the `api/index.py` function (entrypoint under the Python
   preset, file-based function under "Other"). The Vercel build root
   MUST be the repository root (see docs/DEPLOYMENT.md).

## Consequences

- Every data point on the site is traceable to a commit; a revert reverts
  the intelligence.
- No server, no runtime, no attack surface beyond static hosting.
- Deterministic builds are enforced in CI (rebuild must be byte-identical).
- The database and the site can never disagree: both read the same JSON.

## Alternatives rejected

- **Server-rendered app + live feeds**: build-time network flakiness, no
  auditability of served data, server attack surface.
- **Client-side feed fetching**: violates licensing review (feeds must be
  evaluated before republication) and makes provenance unenforceable.
