---
id: download-history
title: Download history
description: Find who downloaded which SBOM or report, across every project.
sidebar_label: Download history
---

# Download history

**Administration > Download history** (`/admin/downloads`) lists who downloaded
which SBOM or report, from which project, across the whole installation. Only a
super admin can open it. It is read only. A project's **Reports** tab shows the
same records for that one project.

Narrow the list by user, project, team, type and period (UTC). Users, projects
and teams are picked by name, and the filters stay in the address, so a filtered
view can be shared with another super admin. A user's details under
**Administration > Users** link to that user's downloads.

Filtering by type without a user or a project needs a period of at most 31 days.
This keeps the list from reading the whole history to find a rare type.

## What is recorded {#recorded}

| Download | Recorded |
| --- | --- |
| SBOM export (CycloneDX, SPDX) | Yes |
| NOTICE file, including viewing it on screen | Yes |
| Vulnerability report (PDF, Excel) | Yes |
| VEX export | Yes |
| SBOM signature, certificate, attestation, public key and signature bundle | No. The bundle contains the SBOM |
| CSV exports of projects, components, vulnerabilities, licenses and inventory | No |
| Source files, scan logs, security check documents | No |
| Backups, audit log CSV, user exports | No |

A public read-only demo records nothing.

## What a missing row means {#gaps}

A missing row does not prove that nothing was downloaded.

- Saving the record does not block the download. If it fails, the file is still
  sent and the backend logs `report_downloads.emit_failed`.
- Records older than `REPORT_DOWNLOAD_RETENTION_DAYS` (365 days by default) are
  removed daily. See [Data retention](./data-retention.md).
- Deleting a team removes the records of its projects. The
  [audit log](./audit-log.md) keeps the team deletion, not the removed records.
  Archiving a project keeps its records.

The product does not delete user accounts. The records of an
[anonymised user](./user-anonymisation.md) stay, under the anonymised email
address; the client address and browser stored with them are erased. A record
whose account was removed directly in the database shows **Deleted user**. When
a scan is deleted the record stays without a scan id.

## API

<!-- docs-uat: id=download-history-api kind=api auth=admin url=/v1/admin/report-downloads expect=status:200 tier=nightly -->
The same data is at `GET /v1/admin/report-downloads`.

<!-- docs-uat: id=download-history-unknown-type kind=api auth=admin url=/v1/admin/report-downloads?type=bogus expect=status:422 tier=nightly -->
It takes `user_id`, `project_id`, `team_id`, `type` (`sbom`, `notice`,
`vuln_pdf`, `vuln_xlsx`, `vex_export`), `from`, `to`, `cursor` and `limit` (50
unless set, 100 at most). A value it does not know is answered with 422. Pass
`next_cursor` back as `cursor` for the next page. There is no total count. The
response does not include the address or browser the download came from.
