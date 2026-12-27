---
id: cra-compliance
title: "EU Cyber Resilience Act: how BomLens Portal helps"
description: A mapping of the EU Cyber Resilience Act (Regulation (EU) 2024/2847) vulnerability-handling and reporting obligations to shipped BomLens Portal capabilities (SBOM, VEX, remediation, exploitation signals), with the limits stated plainly.
sidebar_label: CRA compliance
---

# EU Cyber Resilience Act: how BomLens Portal helps

:::note Audience
Security leads, product-security teams, and legal/compliance owners assessing
how BomLens Portal supports **CRA vulnerability-handling obligations**. This page maps
regulation text to shipped features and states the limits.
:::

:::warning Not legal advice, not a compliance certificate
BomLens Portal is a tool that **supports** parts of a CRA programme. Using it does not
make a product CRA-compliant, and this page is not legal advice. Compliance is a
property of your organization's processes, documentation, and product — assess it
with qualified counsel against the regulation itself.
:::

## What the CRA requires (in scope for an SCA tool)

The Cyber Resilience Act (**Regulation (EU) 2024/2847**) sets cybersecurity
requirements for products with digital elements placed on the EU market. Two
parts of the regulation touch what an SCA/SBOM portal can help with:

- **Annex I, Part II — vulnerability-handling requirements.** Identify and
  document components and vulnerabilities (point 1, including an SBOM in a
  commonly used machine-readable format), address and remediate vulnerabilities
  without delay (2), test and review regularly (3), publicly disclose fixed
  vulnerabilities once an update is available (4), have a coordinated
  vulnerability disclosure policy (5) and facilitate sharing of information
  about vulnerabilities (6).
- **Article 14 — reporting obligations.** Notify the coordinating CSIRT and
  ENISA of **actively exploited** vulnerabilities and severe incidents: an
  early warning within 24 hours of becoming aware, a notification within 72
  hours, and a final report. The final report is due no later than 14 days after
  a corrective measure is available for a vulnerability, and within a month of
  the 72-hour notification for a severe incident. Article 14 applies from 11
  September 2026, and the regulation applies in full from 11 December 2027. See
  the Commission's page on [reporting obligations](https://digital-strategy.ec.europa.eu/en/policies/cra-reporting).

The mapping below covers only these. Secure-by-design product requirements
(Annex I, Part I), update-distribution infrastructure, and the act of filing a
regulatory report are your product's and organization's responsibility, not a
scanner's.

## Obligation → BomLens Portal capability

| CRA obligation (Annex I Part II / Art. 14) | How BomLens Portal helps | Where |
|---|---|---|
| **§1 — Identify and document components and vulnerabilities, including an SBOM in a commonly used machine-readable format** | cdxgen detects components across 30+ ecosystems; Trivy correlates them against CVEs. SBOM export produces **CycloneDX and SPDX**, byte-stable. | [SBOM export](../user-guide/sbom.md), [components](../user-guide/components-and-licenses.md) |
| **§2: Address and remediate vulnerabilities without delay** | Findings carry fixed-version data; remediation dry-run and pull-request generation propose the upgrade. Per-severity **remediation-SLA tracking** ages every finding from its first detection against a due date, with an overdue filter and daily breach alerts. In a pipeline that calls the CI build gate, the build fails (`exit 1`) on an open Critical CVE, a forbidden license or a known-malicious package by default, which stops those builds before release. | [SLA tracking](../user-guide/vulnerability-deadlines.md#sla), [Remediation PR](./remediation-pull-request.md), [dry-run](./remediation-dry-run.md) |
| **§3: Apply effective and regular security tests and reviews** | Scheduled scans plus automatic re-matching: every 6 hours a Celery beat task matches the stored SBOMs of source scans and uploads against the current database again, so newly published CVEs surface without a re-upload. Container images need a scheduled scan. | [Data sources](./data-sources.md), [scans](../user-guide/scans.md) |
| **§4 / §6: Publish fixed vulnerabilities; share vulnerability information** | VEX export communicates per-finding exploitability status (`not_affected`, `under_investigation`, …) in OpenVEX and CycloneDX, so downstream consumers get an accurate picture rather than raw CVE noise. This helps with points 4 and 6 but does not satisfy them: the public disclosure of a fixed vulnerability (description, affected products, impact, severity, remediation advice) and the contact point are yours to provide. | [VEX](../user-guide/vex.md) |
| **Art. 14: identify actively exploited vulnerabilities** | The **KEV** flag (CISA Known Exploited Vulnerabilities) marks confirmed in-the-wild exploitation, and **EPSS** scores exploitation likelihood (only once you turn the EPSS sync on; it is off by default). These are the two signals that help you spot the findings a 24-hour report may hinge on. BomLens Portal surfaces the signal; **it does not file the report**. | [Data sources](./data-sources.md), [triage](../user-guide/triage.md) |
| **Evidence and audit trail** | The state-changing actions the portal logs are recorded in the audit log (searchable, CSV export), and reports export to Excel/PDF for an evidence package. | [Audit log](../admin-guide/audit-log.md) |

## Limits: what BomLens Portal does not do for you

The CRA is a process-and-product regime, and a scanner covers only part of it.

- **The SLA windows are your policy, not the regulation's.** BomLens Portal now tracks
  each finding's age from first detection against per-severity remediation
  windows, with an overdue filter and breach alerts — see
  [Remediation SLA and aging](../user-guide/vulnerability-deadlines.md#sla). But the
  windows are operator-tuned defaults, and whether a given delay is "undue"
  under the CRA is a judgement the portal cannot make for you.
- **It does not file regulatory reports.** Identifying an actively exploited
  vulnerability (via KEV/EPSS) is not the same as notifying ENISA or a CSIRT
  within the Article 14 deadlines. That workflow is yours.
- **It does not publish security advisories** or run your coordinated
  vulnerability disclosure (CVD) process. BomLens Portal's own disclosure channel is in
  [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md);
  your product needs its own.
- **It does not distribute updates.** Secure, timely, free-of-charge delivery of
  security patches to your users is your product's responsibility.
- **Secure-by-design (Annex I Part I) is out of scope.** That is an engineering
  property of your product, not something a dependency scanner asserts.

## Practical checklist

A pragmatic way to use BomLens Portal inside a CRA programme:

1. Generate and archive an **SBOM per release** (CycloneDX or SPDX) as your
   documented component inventory.
2. Enable the **CI build gate** so that builds with open Critical CVEs,
   forbidden licenses or known-malicious packages fail, and keep the **Trivy DB refresh + auto re-match** running so new CVEs
   against shipped SBOMs surface automatically.
3. Turn the EPSS sync on (`EPSS_REFRESH_ENABLED=true`), then triage with **KEV
   and EPSS** to catch the actively-exploited findings that
   drive Article 14 reporting timelines.
4. Record exploitability decisions as **VEX** so downstream consumers and
   auditors see an accurate status, not raw CVE counts.
5. Keep the **audit log and report exports** as your evidence trail.
6. Set the **per-severity SLA windows** (`VULN_SLA_DAYS_*`) to your internal
   remediation policy, work the overdue queue (`?sla=overdue`), and keep the
   breach alerts on. This is finding-age evidence you can use to explain the time taken.

## References

- [Regulation (EU) 2024/2847 (Cyber Resilience Act)](https://eur-lex.europa.eu/eli/reg/2024/2847/oj)
- [Vulnerability data sources](./data-sources.md) — where KEV/EPSS come from
- [VEX](../user-guide/vex.md), [SBOM export](../user-guide/sbom.md)
