---
id: iso-18974-evidence
title: Company-wide view and ISO/IEC 18974 evidence
description: The company-wide DevSecOps endpoints and the ISO/IEC 18974 evidence endpoints that read the security check records.
sidebar_label: ISO/IEC 18974 evidence
---

# Company-wide view and ISO/IEC 18974 evidence {#company-wide}

This page describes the endpoints that read the security check records across projects and the ISO/IEC 18974 evidence built from them. How checks are uploaded and stored is described in [Security check uploads](./security-check-uploads.md), and the endpoint that reads one run in [Reading the results](./security-check-uploads.md#reading-results).

These endpoints also take a signed-in user's access token only. The two under
`/v1/dashboard` count every project the caller can see that is not archived,
the same set the other dashboard endpoints use.

| Endpoint | Role | Returns |
|---|---|---|
| `GET /v1/dashboard/devsecops` | Viewer | The six check states of each project grouped by team, the maturity distribution, recent failures and the ISO/IEC 18974 summary |
| `GET /v1/dashboard/evidence/iso-18974` | Viewer | For each item, how many projects have the records and how many were counted |
| `GET /v1/projects/{project_id}/evidence/iso-18974` | Viewer | The state of each item for one project, with links to the records |

The maturity distribution splits level 3 into projects that run every required
check and projects that reached it with a check declared not applicable.
Recent failures are the runs of the last `days` days (1 to 30, default 7) that
failed processing, whose tool reported that it did not finish, or that CI
reported as failed. The list holds the newest 20 and `recent_failure_count`
counts them all.

The matrix shows at most 50 teams and 500 projects, lowest maturity first.
`truncated`, `team_count`, `shown_team_count`, `project_count` and
`shown_project_count` report what it left out. The totals, the distribution,
the failure count and the evidence summary always cover every project.

An evidence item is in one of four states: `recorded`, `partial`, `none` or
`out_of_scope`. The portal can only point at records it keeps, and reads
them from each project's current scans (succeeded and not superseded):

| Item | Records |
|---|---|
| 4.1.5.1 | The SCA or container check is `covered`. At most `partial`, as the procedure itself is a document |
| 4.3.1.1 | A scan schedule fires, and succeeded scans carry two or more release labels |
| 4.3.1.2 | A succeeded scan with a release label (`partial`: a current succeeded scan without one) |
| 4.3.2.1 | The SCA or container check succeeded, and a scan was matched again against newer vulnerability data |
| 4.3.2.2 | A finding was given a status (`partial`: a current succeeded scan to export as VEX) |
| 4.1.4.2 | `none` until program metrics exist |
| 4.1.1, 4.1.2, 4.1.3, 4.2.1, 4.2.2 | `out_of_scope`: prepared as organization documents, named in `organization_documents` |

Across projects an item is `recorded` when every project has it, `none` when
none has any part of it, and `partial` otherwise. SAST, IaC and DAST runs
count toward no item, and secret detection has no linked item in the Trusted
OSS mapping. `other_checks` lists them apart. Every response carries a notice,
in English and Korean, that this is not a certification.

<!-- docs-uat: id=devsecops-dashboard-401 kind=api url=/v1/dashboard/devsecops expect=status:401 tier=nightly -->
- Without a token, the dashboard answers 401.

<!-- docs-uat: id=devsecops-dashboard-200 kind=api auth=admin url=/v1/dashboard/devsecops expect=status:200 tier=nightly -->
- With a token, the dashboard answers 200, also before any upload.

<!-- docs-uat: id=devsecops-dashboard-days-422 kind=api auth=admin url=/v1/dashboard/devsecops?days=31 expect=status:422 tier=nightly -->
- A `days` outside 1 to 30 gets 422.

<!-- docs-uat: id=iso18974-evidence-org-200 kind=api auth=admin url=/v1/dashboard/evidence/iso-18974 expect=status:200 tier=nightly -->
- The company-wide evidence answers 200.

<!-- docs-uat: id=iso18974-evidence-project-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/evidence/iso-18974 expect=status:200 tier=nightly -->
- A project you can see answers 200.

<!-- docs-uat: id=iso18974-evidence-project-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/evidence/iso-18974 expect=status:404 tier=nightly -->
- A project that does not exist, or that you cannot see, answers 404.
