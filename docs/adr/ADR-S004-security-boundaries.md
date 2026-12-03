# ADR-S004 — Security boundaries and defensive-only scope

**Status:** accepted 2026-12-04

## Decision

Harch Sentinel is strictly a **defensive research product**:

1. **Public information only.** No unauthorized scanning, intrusion,
   exploitation, credential collection or surveillance. Ingestion touches
   only the registered public feeds/pages.
2. **No private data claims.** The Morocco observatory explicitly does not
   claim access to private Moroccan infrastructure, government systems or
   confidential incident data (stated on the observatory page itself).
3. **Responsible vulnerability reporting.** Vulnerability content stays
   remediation-focused; nothing operational for attackers is added beyond
   what CISA/NVD already publish publicly.
4. **No exposure of individuals.** Incident records name organizations and
   sources, never private individuals.
5. **Secrets discipline.** No credentials in the repo, ever (enforced by
   the vault rules; `.gitignore` covers `.env*`; the GitHub token lives
   only in the sandbox and the origin remote).

## Consequences

- The product is citable by institutional audiences.
- Incident coverage is deliberately conservative: if the press record is
  thin, the record says so (see the "research gap" entries).

## Alternatives rejected

- Scanning/OSINT tooling against third parties (out of scope by mandate,
  and illegal without authorization).
