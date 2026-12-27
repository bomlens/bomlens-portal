---
id: intro
title: Introduction
description: Open-source SCA and security posture with BomLens Portal. Dependencies, pipeline results, and evidence in one self-hosted UI.
sidebar_label: Introduction
slug: /intro
---

# BomLens Portal

**BomLens Portal**, the self-hosted SCA and DevSecOps posture portal of the
BomLens project, is an Apache-2.0 Software Composition Analysis (SCA) platform. It
unifies CVE tracking, license compliance, and SBOM management in a single web UI,
without the per-seat licensing of commercial products. It also shows DevSecOps
posture: CI uploads security tool results as SARIF, and the portal turns them into
a maturity level per project and evidence for ISO/IEC 18974
([DevSecOps checks](./user-guide/devsecops.md)).

:::note Release
These pages describe the main branch, which can be ahead of the latest release. The latest release is **0.31.0**.
:::

## Where to start

New to BomLens Portal? Follow the recommended path; each step builds on the one
before it:

1. **Try it** → [Quickstart](./quickstart.md) - a few commands,
   preloaded with a realistic demo dataset.
2. **Scan your first real project** →
   [Quickstart, step 5](./quickstart.md#first-real-scan) — register a project
   and scan your own code, still on the demo stack.
3. **Move to production** → [Docker Compose](./installation/docker-compose.md)
   or the [Helm chart](./installation/helm.md).

Evaluating rather than installing? Click through the read-only
[static demo](https://bomlens.github.io/bomlens-portal/demo/) in your browser, with no install or account
([what it covers](./installation/live-demo.md#try-the-static-demo)).

## Start by role {#start-by-role}

| You are | Start with |
|---|---|
| A developer who scans projects | [Projects](./user-guide/projects.md), [Scans](./user-guide/scans.md), [Vulnerabilities](./user-guide/vulnerabilities.md) |
| A security reviewer | [Triage](./user-guide/triage.md), [DevSecOps findings](./user-guide/devsecops-findings.md), [Merge gates and gate verdicts](./user-guide/merge-gates.md) |
| An administrator | [Users & teams](./admin-guide/users-and-teams.md), [Hardening a production deployment](./admin-guide/hardening.md), [Backup & restore](./admin-guide/backup-and-restore.md) |
| Open-source compliance (license policy, NOTICE files, SBOMs for customers) | [License policy design](./best-practices/policy-design.md), [Components & licenses](./user-guide/components-and-licenses.md), [Approvals](./user-guide/approvals.md), [SBOM](./user-guide/sbom.md) |
| A CI owner | [GitHub Actions](./ci-integration/github-actions.md) or [GitLab CI](./ci-integration/gitlab-ci.md), [API keys](./admin-guide/api-keys.md) |
| A contributor | [Getting started](./contributor-guide/getting-started.md) |

## What it does

| Capability | Detail |
|---|---|
| Component detection | Discovers packages across 30+ language ecosystems (npm, Maven, PyPI, Go, Cargo, NuGet, RubyGems, …). |
| License classification | Allowed / conditional / forbidden tiers (a license the catalog does not know is shown as unknown), with auto-generated `NOTICE` files. Forbidden licenses block the build. |
| Vulnerability detection | Trivy matches components against NVD + OSV + GitHub Advisory via a local DB. CISA KEV and EPSS are fetched separately and added for prioritization (EPSS is off until you enable it). A re-match every 6 hours picks up new CVEs after each weekly DB refresh. |
| Container scanning | Trivy detects CVEs in the OS packages and installed language packages of container images. |
| SBOM export | CycloneDX (JSON / XML) and SPDX (JSON / Tag-Value), byte-stable. |
| SBOM ingest | Upload a CycloneDX or SPDX SBOM your own tooling produced; BomLens Portal scores its conformance (pass / warn / fail) and matches CVEs without cloning your source. |
| CI/CD integration | GitHub Action, GitLab CI template, Jenkinsfile example, REST API + API keys. The build gate exits `1` on a Critical CVE, a forbidden license or a known-malicious package. |
| Workflow | Component approval, append-only audit log, notifications via email / Slack / Teams. |
| Bilingual | English and Korean — UI, error messages, and this documentation site. |

## What it is not

- **Not a SAST scanner.** It does not analyse your own source code itself, but
  it ingests SARIF results from your SAST tools and manages them. The scan
  itself focuses on third-party components.
- **Not a vulnerability database.** It consumes feeds (NVD, OSV, GHSA via the
  Trivy database; CISA KEV and EPSS as separate feeds) but does not curate them.
- **Not a hosted service by default.** Ships as `docker-compose` or a Helm
  chart you run yourself. A read-only [static demo](https://bomlens.github.io/bomlens-portal/demo/) runs in
  your browser.

## Project

- **License** — Apache-2.0.
- **Source**: [github.com/bomlens/bomlens-portal](https://github.com/bomlens/bomlens-portal).
- **Roadmap**: [`ROADMAP.md`](https://github.com/bomlens/bomlens-portal/blob/main/ROADMAP.md).
- **Security disclosures**: [`SECURITY.md`](https://github.com/bomlens/bomlens-portal/blob/main/SECURITY.md).
- **Architecture and decisions** — [Architecture reference](./reference/architecture.md).
