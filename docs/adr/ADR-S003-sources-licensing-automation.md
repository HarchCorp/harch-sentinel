# ADR-S003 — Source register, licensing and automated signed ingestion

**Status:** accepted 2026-12-04

## Decision

1. **Only registered sources are ingestible** (`data/sources.json`). Each
   entry states what it provides, its license and its reliability rating.
   The validator (R1) rejects any record from an unregistered source.
2. **Licensing is respected by construction**: CC0 / public-domain sources
   are republished with attribution; Etalab-2.0 content is quoted with
   source links; copyrighted content (Talos) is indexed bibliographically
   only — titles, links, dates, never article bodies.
3. **Daily automated ingestion** (`.github/workflows/ingest.yml`):
   06:30 UTC, runs the full pipeline, commits data changes. Per the
   ecosystem signing rule, the commit is **GPG-signed as Vitalcheffe** —
   the private key (sign-only, dedicated) is stored as the encrypted
   Actions secret `GPG_PRIVATE_KEY`. If the secret is absent the workflow
   still runs but leaves the commit unsigned (documented degradation).
4. **Failing sources are never faked**: an unreachable source produces an
   entry in `data/limitations.json`, rendered on the methodology page.

## Consequences

- The product can answer "where does this come from?" for every byte.
- Legal exposure is minimized by design, not by review discipline alone.
- The snapshot ages at most ~24h without any human action.

## Alternatives rejected

- Unsigned bot commits (violates the 100%-signed rule).
- Per-source rate-limit-blind fetching (violates NVD terms: 5 req/30s
  without key — the pipeline issues at most 2 calls per run).
