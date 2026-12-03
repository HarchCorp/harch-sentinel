# ADR-S002 — Provenance model, classification and priority scoring

**Status:** accepted 2026-12-04

## Decision

Every record carries a four-level classification (enforced by the review
gate `sentinel/validate.py`):

| level | meaning | enforced rule |
|---|---|---|
| source-confirmed | stated by the publishing source | provenance name in register, URL, ISO dates |
| corroborated | ≥ 2 independent publishers | corroboration URL on a distinct domain, or an explicit intra-government note (NIST+CISA) |
| assessment | Sentinel analytical judgment | basis URLs + `summary_origin: derived` |
| unverified | single non-primary source | explicit `review_note` of what is pending |

Priority scoring is **deterministic and decomposable** (ADR in code:
`sentinel/scoring.py`): KEV exploitation +30 · CVSS ≥9/≥7/≥4 +25/+18/+8 ·
exploited-without-CVSS +15 · recency ≤7/≤30/≤90 days +15/+10/+5 ·
remediation guidance +5 · evidenced regional relevance +10. Buckets:
CRITICAL ≥80, HIGH ≥60, ELEVATED ≥40, WATCH. Every score's reasons are
stored on the record and rendered on its page.

## Consequences

- "Why is this #1?" always has an auditable answer.
- Machine-generated summaries can never masquerade as verified facts.
- Reports require review sign-off in frontmatter (R7) before the build
  accepts them.

## Alternatives rejected

- Qualitative-only ratings (no decomposition, not defensible to a board).
- ML scoring (not explainable, not reproducible).
