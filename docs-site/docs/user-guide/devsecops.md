---
title: DevSecOps checks
description: Read the state of six security checks on a project, set up CI uploads and designate baseline keys.
sidebar_label: DevSecOps checks
---

# DevSecOps checks

The **DevSecOps** tab of a project shows which security checks run for it: secret
detection, SAST, SCA, container, IaC and DAST. It has up to five views,
listed in the table below. CI uploads each tool's result as
SARIF, and the portal records its own SCA and container scans. Results, commits
and run times are the values CI reported.

| View | Shows | Needs |
|------|-------|-------|
| Status | The state of each check; this page | Always |
| CI integration | Upload setup and baseline keys; this page | Always |
| Evidence | The evidence behind each check; this page | Always |
| Findings | What the checks found, see [DevSecOps findings](devsecops-findings.md) | `SECURITY_FINDING_STATES_ENABLED` (on by default) |
| Verdicts | The verdict in force for each commit, see [Merge gates and gate verdicts](merge-gates.md#verdicts) | `GATE_VERDICTS_ENABLED` (off by default) |

A view that needs a setting is missing from the selector while the setting is
off. A direct link to that view still opens it and says the server does not
have the feature turned on.

## Status view {#status-view}

Each check is in one state.

| State | Meaning |
|-------|---------|
| Applied | A successful run arrived within the last 30 days (the default; an operator sets it with `DEVSECOPS_APPLIED_WINDOW_DAYS`). |
| Stale | The last successful run is older than that window. |
| Last run failed | The most recent run ended in a failure. |
| No runs | Nothing has arrived. |
| Not applicable | A Team Admin declared that the check does not apply. |

A check with no run, or one that does not apply, shows no finding counts. Zero
means a run found nothing. Where a baseline run exists, the counts add up the
current baseline run of each tool and scan target. Otherwise they are the counts
of the last run.

Open a row to see the last five runs, results by rule and links to the CI runs.
Where finding statuses are enabled, the row also lists the check's scan
targets with their current baseline run. A Team Admin can
[retire](devsecops-findings.md#retire) a target that nothing scans any more
from there.

### Maturity level {#maturity}

The band at the top of the tab, and on the Overview tab, shows a level from 1 to
3 and the checks missing for the next one. The rule for level 4 is not defined
yet.

### Where each check ran {#pipeline-stages}

The second table places the runs of the last 30 days on pre-commit, pull request,
build and after deployment, from the trigger CI reported. A push counts as build,
a schedule as after deployment, and every DAST run as after deployment. Nothing
is uploaded from pre-commit.

## Declare a check not applicable {#not-applicable}

A Team Admin can declare SAST, container, IaC or DAST not applicable:
open the row, select **Declare not applicable** and give a reason. Secret
detection and SCA apply to every project and cannot be declared. The tab shows
who declared it, when and why. Withdrawing a declaration also needs a reason.
An archived project accepts no new declaration.

## CI integration view {#ci-integration}

This view gives the values for the CI variables `TRUSTEDOSS_API_URL`,
`TRUSTEDOSS_PROJECT_ID` and `TRUSTEDOSS_API_KEY`, an upload step for GitHub
Actions, GitLab CI and Jenkins, and the recent uploads with their processing
state and whether each counts as evidence. The full upload step and its setup are
in [Upload security check results](../ci-integration/sarif-upload.md).

Developers and higher also see the API keys that reach the project, whether each
can upload, and the uploads the server refused in the last 24 hours.

## Evidence view {#evidence-view}

The **Evidence** view lists the ISO/IEC 18974 items for this project, each with
its state (Recorded, Partly recorded, None or Out of scope), links to the tab
that holds its records, and the organization documents to prepare outside the
portal. A notice at the top says that this is not a certification. Above the
items, the view shows the records the states come from: whether a scan schedule
is active, the number of release labels, and when the project was last matched
again against new vulnerability data and last had a finding status changed.

SAST, IaC and DAST are listed apart as hardening beyond the standard, and
secret detection as having no linked item in the Trusted OSS mapping. The same
items across every project are on the
[company-wide DevSecOps view](./devsecops-overview.md#evidence).

## Baseline upload keys {#baseline-keys}

Only uploads made with a designated key count as evidence that a result was
resolved. A Team Admin designates a key per check and confirms that the jobs
using it:

1. Run on the default branch only.
2. Scan the whole repository or scan target, not a diff.
3. Build the SARIF without a severity filter or ignore settings.

Choose a service account key or a key issued by a Team Admin, and keep it in a
place only default branch jobs can read, such as a GitHub environment secret or a
GitLab protected variable.

A baseline run does not always resolve what it no longer reports. When it would
resolve many findings at once, when the tool's version changed, or when its rule
list does not show that a rule was checked, the resolutions wait in a
[hold](devsecops-findings.md#holds) for a Team Admin. The person who designated
the key and the person who made it cannot release the holds of its runs, so the
project needs another Team Admin to decide them.

To rotate a key, select **Replace** on the designation and pick the new key. To
stop a key from counting, select **Revoke** and give a reason. Earlier runs keep
their standing.

## Refused uploads on the key list {#refused-uploads}

The [Integrations](./integrations.md) page shows, under each key, the projects
and checks it is a baseline key for and how many uploads were refused in the last
24 hours. Select the count to see the status codes. Revoking a baseline key shows
a warning first.

A refused request creates no run. A request with an expired, revoked or wrong key
leaves no record at all, so check the key state and the CI log.
