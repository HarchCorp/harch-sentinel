# Editorial Standards — Harch Sentinel

These rules are binding for everything published under the Sentinel name.
They are enforced in code where possible (see the review gate) and by
review otherwise.

## 1. Nothing is invented

No fabricated intelligence, statistics, incidents, attribution, quotes or
sources — ever. If a source is unavailable, the limitation is published
(`data/limitations.json` → methodology page) instead of its imagined
contents.

## 2. Provenance is the product

Every record shows: source, source URL, publication date, retrieval
timestamp, license, and a four-level classification. Every vulnerability
page shows its priority score decomposed into reasons.

## 3. Facts and assessments never mix

Facts are source-confirmed or corroborated. Sentinel's own judgments are
labeled **Assessment** in-line, carry their basis, and use derived
summaries. Unverified items say exactly what verification is pending.

## 4. Attribution discipline

We never attribute an incident beyond what the cited sources state.
Officials' responses are included when reported. Disputed claims say so.

## 5. Copyright discipline

CC0/public-domain: republished with attribution. Open-license (Etalab):
quoted with links. Copyrighted (vendor blogs): bibliographic indexing
only — title, link, date. Never article bodies.

## 6. Reports require sign-off

A report (data/reports/*.md) ships only with complete frontmatter:
identifier, title, date, author, review sign-off, and at least one source
URL. The build validates this (rule R7).

## 7. Defensive only

Remediation-focused, no operational attacker content, no exposure of
private individuals (see ADR-S004).

## 8. Corrections

Corrections are made by new commits — history is never rewritten. A
corrected record keeps its `history` trail.
