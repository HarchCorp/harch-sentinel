---
id: HAR-SEN-R001
title: "Morocco & North Africa Cyber Threat Landscape — Baseline Assessment, December 2026"
date: 2026-12-04
author: Harch Sentinel Research
review: "Fact-check completed against all cited sources on 2026-12-04 — Harch Sentinel Research; editorial sign-off: Vitalcheffe (founder), 2026-12-04"
summary: "The first Harch Sentinel baseline: the exploitation picture regional estates actually face (1,810 CISA-confirmed exploited vulnerabilities, 44 added in five weeks), Morocco's regulatory and institutional momentum (Law 05-20, cloud decree 2-24-921, DGSSI advisory cadence), the documented incident record, and the 2030–2035 cryptographic transition that now has federal deadlines. Every claim carries its source."
classification: mixed (source-confirmed facts + labeled assessments)
---

## 1. Scope and method

This is the inaugural baseline assessment of the Harch Sentinel intelligence
base, built on 2026-12-04 from openly licensed public sources: the CISA Known
Exploited Vulnerabilities catalog (1,810 entries, CC0), the NVD CVE API 2.0
(7-day window, HIGH/CRITICAL partitions), the CERT-FR advisory feed (Etalab
2.0), the DGSSI Maroc security bulletins, and curated Morocco-focused
developments verified against their primary sources. Facts are
source-confirmed or corroborated; where we state a judgment, it is labeled
**Assessment** and its basis is given. Nothing in this report is invented.

## 2. Executive summary

- The exploitation backlog is large and aging poorly: of the **1,810**
  vulnerabilities in the CISA KEV catalog, **1,807 have already passed their
  U.S. federal remediation due date** — for any organization that benchmarked
  itself against federal timelines, the backlog, not the new arrivals, is the
  operational problem. [(CISA KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- **44 vulnerabilities were KEV-listed in the last five weeks** (since
  2026-11-01). The most-represented vendor is Mitel (5 entries, MiCollab —
  actively exploited, with federal due dates 2026-11-28 and 2026-12-09),
  followed by Danfoss (3), Barracuda, OSGeo GeoServer, Drupal, Cisco and
  Apache (2 each). [(CISA KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
- Morocco's national authority is tracking the same exploitation wave: on
  2026-12-03 alone, DGSSI published bulletins on Mitel MiCollab (including one
  explicitly noting active exploitation), Salt, WatchGuard, ChromeOS, Synology
  and IBM — a near-daily advisory cadence converging with CISA's KEV
  additions on the same products.
  [(DGSSI bulletins)](https://www.dgssi.gov.ma/fr/bulletins/)
- The Moroccan regulatory frame is now concrete enough to enforce: Law 05-20
  (2020) defines sensitive-system security obligations for vital-infrastructure
  operators, and the cloud decree 2-24-921 (Bulletin Officiel, 20 February
  2025) introduced a qualification regime for cloud providers serving those
  operators. [(DGSSI)](https://www.dgssi.gov.ma/fr/textes-legislatifs-et-reglementaires)
- The post-quantum transition acquired hard deadlines in 2026: NIST IR 8547
  (final, 2026-10-27) deprecates quantum-vulnerable public-key cryptography
  after 2030 and disallows it after 2035, while U.S. federal directives
  (EO 14412, OMB M-26-15) require post-quantum key establishment for the most
  sensitive systems by 2030-12-31. **Assessment:** regional banks, telcos and
  vital-infrastructure operators with U.S. or EU exposure will be asked about
  cryptographic inventories in contracts and questionnaires well before 2030.

## 3. The exploitation picture (December 2026)

The CISA KEV catalog is the closest public proxy for "what is actually being
exploited." As of the 2026-11-30 release (ingested 2026-12-04), it contains
**1,810 CVEs** with confirmed exploitation. Two observations matter for
security teams in Morocco and North Africa:

**The backlog dominates.** 1,807 of 1,810 entries have federal remediation
due dates already in the past. KEV is not a feed of exotic new bugs — it is
an accumulating record of exploitation that mostly started years ago and
continues because patches were never fully applied. A regional estate that
has not systematically worked the KEV list should treat that list, not the
news of the week, as its remediation backlog.
[(CISA KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

**Recent additions cluster in enterprise edge and collaboration software.**
Of the 44 entries added since 2026-11-01: Mitel MiCollab (5 — command
injection, unrestricted file upload, XML injection, weak authentication,
all actively exploited), Danfoss industrial controllers (3), Barracuda
(2), OSGeo GeoServer (2), Drupal (2), Cisco (2), Apache (2), plus
SonicWall, Broadcom and Openwave. One of the 44 is flagged for known
ransomware use. The pattern — collaboration platforms, network edges,
industrial controllers — matches what regional organizations actually
deploy. The highest-priority record in Sentinel's queue this week is
[CVE-2026-129243](https://nvd.nist.gov/vuln/detail/CVE-2026-129243)
(GeoServer, CVSS 8.6, KEV-listed, published three days before ingestion) —
decomposed score 68/100 on the published model.
[(CISA KEV)](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)

## 4. Morocco: the documented picture

**Institutional and regulatory momentum (source-confirmed).** The DGSSI
operates as Morocco's national cybersecurity authority, publishing the
national strategy to 2030, the DNSSI directive and security referentials
[(DGSSI)](https://www.dgssi.gov.ma/); maCERT, its incident-response arm,
operates as one of its directorates
[(DGSSI)](https://www.dgssi.gov.ma/fr/macert). Law 05-20 (dahir 1-20-69,
25 July 2020) requires Moroccan-law contracts with protection, auditability
and reversibility commitments for any outsourcing of sensitive systems
(article 12) [(official text)](https://www.dgssi.gov.ma/sites/default/files/legislative/brochure/2023-03/loi%2005-20.pdf).
The cloud decree 2-24-921 (adopted 22 October 2024, Bulletin Officiel
20 February 2025) established the qualification regime for cloud providers
serving vital entities
[(DGSSI)](https://www.dgssi.gov.ma/fr/actualites/publication-au-bulletin-officiel-du-decret-ndeg-2-24-921-relatif-aux),
[(ANRT — official text)](https://www.anrt.ma/sites/default/files/2025-03/D%C3%A9cret%202.24.921-%20Prestataires%20Cloud-FR.pdf).
Personal-data security is governed by Law 09-08 (18 February 2009) under
the CNDP [(CNDP)](https://www.cndp.ma/loi-09-08/).

**Advisory convergence (source-confirmed).** On 2026-12-03, DGSSI's bulletins
covered Mitel MiCollab — including one explicitly titled on the active
exploitation of those critical vulnerabilities — alongside Salt, WatchGuard
Endpoint Security, ChromeOS, Synology and IBM
[(DGSSI)](https://www.dgssi.gov.ma/fr/bulletins/). The same MiCollab
vulnerability set entered CISA's KEV catalog on 2026-11-25. The Moroccan
national CERT and the U.S. catalog are tracking the same exploitation wave;
a regional security team can work one prioritized queue with both streams.

**The documented incident record is thin — and that is the finding.** Only
two Morocco-linked incidents met our documentation bar in 2025–2026:

- **April 2025 — CNSS data leak.** Documents from Morocco's social security
  agency were posted on Telegram; the agency said it was investigating and
  made no attribution. Covered independently by Dark Reading (2025-04-14)
  and Euronews (2025-04-10), and noted in INCIBE-CERT's highlights.
  [(Dark Reading)](https://www.darkreading.com/threat-intelligence/morocco-investigates-social-security-agency-data-leak)
  [(Euronews)](https://www.euronews.com/2025/04/10/hackers-breach-moroccos-social-security-database-in-unprecedented-cyberattack)
- **August 2026 — claimed leak of data on ~70,000 security and intelligence
  personnel.** Published on Telegram on 24 August by a group calling itself
  Jabaroot; RFI reported the data as judged "at least in part authentic,"
  Le Monde and L'Express covered it, and officials — per regional press —
  denied a full breach, saying old files were mixed in. We record the
  publication event as documented (corroborated by three independent
  outlets); the completeness and origin of the data remain disputed.
  [(RFI)](https://www.rfi.fr/fr/afrique/20260827-maroc-les-donn%C3%A9es-de-70-000-agents-de-la-police-et-du-renseignement-publi%C3%A9es-apr%C3%A8s-une-nouvelle-cyberattaque)
  [(Le Monde)](https://www.lemonde.fr/afrique/article/2026/08/26/au-maroc-les-hackeurs-du-groupe-jabaroot-publient-les-noms-de-70-000-agents-des-services-de-securite-et-de-renseignement_6757367_3212.html)

**Assessment (basis: the two cases above plus the absence of others meeting
the bar):** the scarcity of well-documented Moroccan incidents reflects an
under-reporting environment, not an absence of incidents. Regional
organizations should therefore rely on the global exploitation picture
(Section 3) — which is documented — rather than on regional incident
statistics, which do not exist publicly.

## 5. The 2030–2035 cryptographic transition

On 27 October 2026, NIST published the final version of IR 8547, "Transition
to Post-Quantum Cryptography Standards": quantum-vulnerable public-key
algorithm families (RSA, ECDSA, EdDSA, finite-field and elliptic-curve
Diffie-Hellman/MQV at ≥112-bit security) are **deprecated after 2030 and
disallowed after 2035**. For U.S. federal high-value assets, EO 14412 and
OMB M-26-15 require post-quantum key establishment by 2030-12-31 and
post-quantum signatures by 2031-12-31, with TLS 1.3 by 2030-01-02. The NSA's
CNSA 2.0 suite requires quantum-resistant algorithms for new national
security acquisitions from 2027-01-01.
[(NIST IR 8547 coverage)](https://csrc.nist.gov/projects/post-quantum-cryptography)
[(NIST PQC project)](https://csrc.nist.gov/projects/post-quantum-cryptography)

**Assessment (basis: the above deadlines; the 10–20 year duration of past
cryptographic transitions cited by NIST; and the sector composition of
Morocco's vital-infrastructure operators):** banks, insurers, telecom
operators and outsourced-service providers in Morocco and North Africa that
touch U.S. or EU counterparties will face cryptographic-inventory questions
in security questionnaires and contracts well before 2030 — driven by their
partners' compliance, not by local regulation. The inventory ("where do RSA
and ECC actually sit") is the acknowledged starting point of the entire
transition, and organizations that cannot produce one will increasingly be
treated as a diligence finding. Starting with a cryptographic bill of
materials in 2027 rather than 2029 is the difference between a managed
migration and a forced one.

## 6. What security teams should do now

Each recommendation maps to the evidence above:

1. **Work the KEV backlog as a named program** — 1,807 of 1,810 entries are
   past their federal due dates; benchmark your estate against the catalog,
   not the news cycle. (Section 3)
2. **Patch the current cluster first** — MiCollab, Salt, WatchGuard,
   GeoServer, Drupal, ChromeOS, Synology, IBM are precisely the products
   DGSSI is currently bulletining. (Sections 3–4)
3. **Prepare for the cloud-qualification regime** — if you are a vital
   entity or serve one, decree 2-24-921's qualification requirements are
   now in force; contract review against article 12 of Law 05-20 is the
   concrete first step. (Section 4)
4. **Start the cryptographic inventory in 2027** — certificates, VPNs, code
   signing, embedded keys — because the 2030-2035 deadlines are now fixed
   and "harvest now, decrypt later" applies to data with long secrecy
   lifetimes. (Section 5)

## 7. Research gaps

Honest limits of this baseline: Tunisia's national agency (ANSI) had no
reachable official site at collection time (recorded as unverified); no
Algerian national CERT with a verifiable public site could be confirmed;
and regional incident reporting is too sparse to build threat statistics
on. These gaps are tracked in the observatory and will be closed only by
verifiable sources.

## 8. Sources

CISA KEV catalog (CC0) — cisa.gov/known-exploited-vulnerabilities-catalog ·
NVD CVE API 2.0 (public domain; not endorsed or certified by the NVD) —
nvd.nist.gov · CERT-FR (Etalab 2.0) — cert.cyber.gouv.fr · DGSSI Maroc —
dgssi.gov.ma · CNDP — cndp.ma · Dark Reading, Euronews, RFI, Le Monde,
L'Express (press reports cited inline). All URLs verified 2026-12-04.
