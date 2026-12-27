---
title: Company-wide DevSecOps view
description: See which security checks run in every project you can see, how far each project has come, what failed recently, and the ISO/IEC 18974 records across the organization.
sidebar_label: Company-wide DevSecOps view
---

# Company-wide DevSecOps view

The **DevSecOps** page shows the six security checks (secret detection, SAST,
SCA, container, IaC and DAST) across every project you can see, grouped by team.
Open it from **Portfolio > DevSecOps** in the sidebar, under **Projects**. It
has two views: **Overview** and **ISO/IEC 18974 evidence**. Archived projects
are not counted.

The state of each check comes from the same records as a project's
[DevSecOps tab](./devsecops.md). Pass and failure are the values CI reported.

<!-- docs-uat: id=devsecops-overview-in-nav kind=ui harness=devsecopsOverviewInNav tier=nightly -->
- The sidebar entry opens the overview and is marked as the current page.

## Where the numbers are {#summary}

The overview has no summary cards. Each number sits next to the rows it counts,
and selecting it shows those rows:

| Number | Where it is |
|--------|-------------|
| Check coverage | The head of the **Checks by project** table: applied cells (Applied or Stale) out of the cells not declared not applicable, with the rate and the number of not applicable cells left out. |
| Projects at level 3 or above | The head of the **Maturity distribution** box. |
| Projects per check state | The chips above the table. A chip counts the projects with at least one cell in that state, under the other filters, and selecting it keeps only those rows. A chip with no projects is dimmed. |
| Failed runs | The head of the **Recent failures** box, for the period chosen there. |
| Items per evidence state | The **ISO/IEC 18974 evidence** box. Each count opens the evidence view filtered to that state. |

The coverage, the distribution and the boxes count every project, also when the
table below is cut short.

## Checks by project {#matrix}

Each row is a project, each column a check. A cell shows the check's state with
an icon and a label, so the state can be read without colour:

| State | Meaning |
|-------|---------|
| Applied | A completed run arrived within the applied period (30 days by default). |
| Stale | There was such a run, but the last one is older than the period. Stale still counts toward maturity. |
| Last run failed | The most recent run failed processing or the tool did not finish, and nothing succeeded after it. |
| No runs | Nothing has arrived for this check. |
| Not applicable | A Team Admin declared that the check does not apply, with a reason. |

The **Maturity** column shows the project's level, and how many checks were
declared not applicable on the way there. **Last success** is the newest
successful run of any check. Select a project name to open its DevSecOps tab.

The filters above the table narrow the rows by project name, team and maturity
level. The check state chips under them keep the projects that have at least one
cell in the chosen state.

### When the matrix is cut short {#truncation}

The matrix shows at most 50 teams and 500 projects, lowest maturity first. When
it leaves some out, a notice above the table says how many teams and projects it
shows out of how many, and a team row cut short says so beside its name. The
chips count the projects in the table; the coverage, the distribution and the
boxes still count every project.

## Maturity distribution {#maturity}

The box above the table counts projects per level, as a bar with a legend.
Selecting a level in the legend filters the table to it; selecting it again
clears the filter. When the table is cut short the legend does not filter,
because its counts include projects the table leaves out. Level 3 needs secret detection, SCA, SAST,
container and IaC applied; DAST is shown but not required. Level 3 is listed
twice: projects that run every required check, and projects that reached it
with a check declared not applicable. A project that declared SAST, container
and IaC not applicable reaches level 3 on secret detection and SCA alone, so the
two are kept apart.

<!-- docs-uat: id=devsecops-overview-level3-split kind=ui harness=devsecopsLevelThreeSplit tier=nightly -->
- The distribution lists level 3 with and without not applicable declarations.

## Recent failures {#failures}

The list shows the newest 20 failed runs of the last 7 or 30 days. A run is
listed when processing failed, when the tool reported that it did not finish,
or when CI reported the job as failed (usually because the tool found
something). Each entry names the check, the project, the tool, the trigger, the
branch and the critical and high counts. Select the project to open its
DevSecOps tab. The box head counts the failed runs in the period; when more
runs failed than the list holds, the list says how many it shows.

<!-- docs-uat: id=devsecops-overview-days-30 kind=api auth=admin url=/v1/dashboard/devsecops?days=30 expect=status:200 tier=nightly -->
- The 30 day period is accepted.

## ISO/IEC 18974 evidence {#evidence}

The overview's last box counts the ISO/IEC 18974 items by evidence state; each
count opens the evidence view filtered to that state. **View evidence by item**
opens the **ISO/IEC 18974 evidence** view, which lists each item with its state,
how many projects have the records, and the organization documents to prepare
outside the portal. The chips above its table count the items per state and
filter the table to one state.

A notice at the top says that this is not a certification or conformance
assessment. The view lists records the portal keeps; it does not judge whether
a requirement is met.

| State | Across projects |
|-------|-----------------|
| Recorded | Every project has the records. |
| Partly recorded | Some projects have some of the records. |
| None | No project has any of the records. |
| Out of scope | The item is met with organization documents. The view names the Trusted OSS agent that drafts each one and the file it writes. |

Which records count for each item is listed in the
[admin guide](../admin-guide/iso-18974-evidence.md).

Below the items, checks that count toward no item are listed in two groups.
SAST, IaC and DAST are hardening **beyond the standard**. Secret detection has
**no linked item in the Trusted OSS mapping**. Each check shows how many
projects apply it.

<!-- docs-uat: id=devsecops-evidence-notice kind=ui harness=devsecopsEvidenceNotice tier=nightly -->
- The evidence view shows the not-a-certification notice and lists secret detection apart from the checks beyond the standard.

The same items for one project are on the project's DevSecOps tab, under
[Evidence](./devsecops.md#evidence-view).
