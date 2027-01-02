---
id: index
title: Release notes
description: Every release with its date, whether it needs a database migration, whether you must pass through it, and which published security advisories it fixes.
sidebar_label: Overview
---

# Release notes

Find your installed version in the table, then read the pages of every release between it and the one you are moving to. The upgrade steps themselves are in [Upgrade](../installation/upgrade.md), and the table of required intermediate versions is there too.

Dates are the day the GitHub Release was published (UTC). Container images and git tags exist from 0.20.0. The notes for 0.10.0 to 0.18.0 stay as a change history; the images they name are no longer provided, so install the current version instead.

## Releases

| Version | Date | Database migration | Notes |
|---|---|---|---|
| [0.33.0](./v0.33.0.md) | 2027-01-02 | Yes, `0156` to `0164` | Source matching (off until set up), pull requests scanned as their branch, gate verdicts per ref and scan engine 1.19.2. Read [Before you upgrade](./v0.33.0.md#before) first. |
| [0.32.0](./v0.32.0.md) | 2026-12-30 | Yes, `0146` to `0152`, `0154` and `0155` | One gate verdict on every screen, approval of policy changes in new organizations and new administration screens. Several defaults change. Read [Before you upgrade](./v0.32.0.md#before) first. |
| [0.31.2](./v0.31.2.md) | 2026-12-29 | No | Build tools of scans run in a container of their own, and repositories that get comments are listed. Read [Before you upgrade](./v0.31.2.md#before) first. Fixes GHSA-pq2c-xqhx-pxqv, GHSA-h37j-rrrv-m9px and GHSA-586j-mpch-jg36. |
| [0.31.1](./v0.31.1.md) | 2026-12-28 | No | GitLab merged results, scan engine 1.19.0 and package registries for the engine. Several defaults change. Read [Before you upgrade](./v0.31.1.md#before) first. Fixes GHSA-99c6-24c4-f966, GHSA-wf2g-52rg-vc7q and GHSA-744q-cw76-gj68. |
| [0.31.0](./v0.31.0.md) | 2026-12-26 | Yes, `0117` and `0119` to `0145` | Merge gates per commit, finding priorities and services, all off by default. Finish the verdict move on 0.30.1 or 0.30.2 first. Fixes GHSA-fqqx-h83h-gw9x, GHSA-3365-p365-jwqv and GHSA-5x52-hcg7-3hc2. |
| [0.30.2](./v0.30.2.md) | 2026-12-25 | No | Fixes GHSA-g9x5-gcpj-c8r6. Upgrade to this version rather than 0.30.0 or 0.30.1. |
| [0.30.1](./v0.30.1.md) | 2026-12-18 | Yes, `0116` | Required stop before 0.31.0. 0.30.2 contains it. |
| [0.30.0](./v0.30.0.md) | 2026-12-17 | Yes, three | Replaced as the required stop by 0.30.1. |
| [0.29.3](./v0.29.3.md) | 2026-12-17 | Yes, two | |
| [0.29.2](./v0.29.2.md) | 2026-12-16 | No | |
| [0.29.1](./v0.29.1.md) | 2026-12-15 | Yes, one | |
| [0.29.0](./v0.29.0.md) | 2026-12-14 | Yes, `0105` to `0109` | |
| [0.28.0](./v0.28.0.md) | 2026-12-12 | No | |
| [0.27.1](./v0.27.1.md) | 2026-12-12 | No | |
| [0.27.0](./v0.27.0.md) | 2026-12-12 | Yes, `0103` and `0104` | The product name and the image names change (see [Rename](../installation/rename.md)). |
| [0.26.0](./v0.26.0.md) | 2026-12-11 | No | Last release under the old image names. |
| [0.25.0](./v0.25.0.md) | 2026-12-08 | Yes, `0098` to `0102` | Fixes GHSA-v2cq-7vxp-78rc. |
| [0.24.0](./v0.24.0.md) | 2026-12-07 | Yes, `0093` to `0097` | The BomLens engine becomes the default. |
| 0.23.1 | 2026-10-24 | No, see the [summary of 0.20 to 0.23](./summary-0-20-to-0-23.md) | Fixes GHSA-qvqp-qm3x-cwr3 and GHSA-m4pg-7vpm-5j33. |
| 0.23.0 | 2026-10-15 | No | |
| 0.22.1 to 0.22.7 | 2026-08-24 to 2026-09-16 | Yes, `0071` to `0092` | 0.22.7 fixes GHSA-x674-8v8q-rvcx. |
| [0.22.0](./v0.22.0.md) | 2026-08-24 | Yes, `0051` to `0070` | |
| [0.21.0](./v0.21.0.md) | 2026-08-10 | Yes, `0050` | |
| 0.20.0 and 0.20.1 | 2026-08-03, 2026-08-05 | 0.20.0 is the first tag; 0.20.1 has `0046` to `0049` | |
| 0.10.0 to 0.18.0 | 2026-05 to 2026-07 | See the pages in the menu | Change history only; no images or tags are provided. |

## Published security advisories

Each advisory names the versions it affects and the first version that fixes it. If your version is in the Affected column, upgrade to the current release. It contains every fix below.

| Advisory | Severity | Affected | Fixed in |
|---|---|---|---|
| [GHSA-pq2c-xqhx-pxqv](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-pq2c-xqhx-pxqv) | High | 0.20.0 to 0.31.1 | 0.31.2 |
| [GHSA-h37j-rrrv-m9px](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-h37j-rrrv-m9px) | Medium | 0.20.0 to 0.31.1 | 0.31.2 |
| [GHSA-586j-mpch-jg36](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-586j-mpch-jg36) | Medium | 0.20.0 to 0.31.1 | 0.31.2 |
| [GHSA-99c6-24c4-f966](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-99c6-24c4-f966) | Medium | 0.20.0 to 0.31.0 | 0.31.1 |
| [GHSA-wf2g-52rg-vc7q](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-wf2g-52rg-vc7q) | Medium | 0.20.0 to 0.31.0 | 0.31.1 |
| [GHSA-744q-cw76-gj68](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-744q-cw76-gj68) | Medium | 0.20.0 to 0.31.0 | 0.31.1 |
| [GHSA-fqqx-h83h-gw9x](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-fqqx-h83h-gw9x) | Medium | 0.22.0 to 0.30.2 | 0.31.0 |
| [GHSA-3365-p365-jwqv](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-3365-p365-jwqv) | High | 0.22.0 to 0.30.2 | 0.31.0 |
| [GHSA-5x52-hcg7-3hc2](https://github.com/bomlens/bomlens-portal/security/advisories/GHSA-5x52-hcg7-3hc2) | Medium | 0.20.0 to 0.30.2 | 0.31.0 |
| GHSA-g9x5-gcpj-c8r6 | Medium | 0.20.0 to 0.30.1 | 0.30.2 |
| GHSA-v2cq-7vxp-78rc | Medium | 0.20.0 to 0.24.0 | 0.25.0 |
| GHSA-m4pg-7vpm-5j33 | Low | 0.23.0 and earlier | 0.23.1 |
| GHSA-qvqp-qm3x-cwr3 | Medium | 0.23.0 and earlier | 0.23.1 |
| GHSA-x674-8v8q-rvcx | High | before 0.22.7 | 0.22.7 |

The full text of each advisory is on the [security advisories page](https://github.com/bomlens/bomlens-portal/security/advisories) of the repository.
