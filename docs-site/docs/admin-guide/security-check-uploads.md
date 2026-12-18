---
id: security-check-uploads
title: Security check uploads
description: The worker, storage, limits and backup behaviour behind SARIF uploads.
sidebar_label: Security check uploads
---

# Security check uploads

A CI job can send a SARIF 2.1.0 result to
`POST /v1/projects/{project_id}/security-checks/sarif` and read its processing
status from `GET /v1/security-check-runs/{run_id}`. This page covers what an
operator runs for that.

The request fields, limits and error types are listed in the
[SARIF upload API](../reference/sarif-upload-api.md) reference.

## Worker

`worker-security-check` (Compose service and Helm Deployment) is the only
consumer of the `trustedoss.security_check` queue. It runs one task at a time
with a 3 GiB memory limit, because one large document takes most of it. The
same worker runs backup, restore and the ten-minutely cleanup of upload files,
so a long backup or restore delays the processing of uploads, and a run of
large uploads delays a backup or restore.

Change the limit with `WORKER_SECURITY_CHECK_MEMORY_LIMIT` (Compose) or
`worker.securityCheck.resources` (Helm).

## Storage

Uploaded files live in the `security-checks-data` volume (Compose) or the
`<release>-security-checks` claim (Helm), mounted by the backend and
`worker-security-check`.

| Path in the volume | Content | In backups |
|---|---|---|
| `incoming/` | Uploads waiting to be processed, exactly as received. They can contain secrets. Removed after processing. | No |
| `<project id>/` | Cleaned copies, kept as evidence. | Yes |

A cleanup task removes cleaned copies as their runs age out (see
[Retention](#retention)). The volume and the backups still grow with the number
of projects, tools, scan targets and refs, so watch the free space.

A snapshot of the whole volume includes `incoming/`. Handle such snapshots as
material that can hold secrets.

## Limits

| Limit | Default |
|---|---|
| Request body | 10 MiB (`SECURITY_CHECK_UPLOAD_MAX_BYTES`) |
| Body limit at the reverse proxy | 11 MiB (`SECURITY_CHECK_PROXY_MAX_BODY_BYTES` in Compose, `ingress.uploads.securityCheck.bodySize` in Helm) |
| Uploads in progress | 6 per API key or user, 24 per API process |
| Runs of one project waiting to be processed | 200 |

A quarter of the process slots and of the waiting runs is kept for the
project's baseline upload keys, so other uploads reach 503 at 18 and 150.

In Helm the upload path has its own Ingress on ingress-nginx; see
[Upload size limits](../installation/helm.md#upload-limits).

If you raise the request limit, raise the proxy limit with it. A request above
the proxy limit is refused by the proxy before the API sees it.

## Response order {#response-order}

The API answers with the first of these that applies: authentication (401),
read-only key (403), project visibility (404), role (403), rate limit (429),
then the body: size (413), media type (415), content (422), and then the state
of the project or run (409). Server capacity answers (429, 503) come before
the body is read, and a body that arrives too slowly gets 408. Retry 408, 429
and 503.

<!-- docs-uat: id=security-check-upload-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:401 tier=nightly -->
- Without a token, the answer is 401, whatever the project and body are.

<!-- docs-uat: id=security-check-upload-404 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sarif expect=status:404 tier=nightly -->
- For a project you cannot see, the answer is 404 even when the body is not valid.

<!-- docs-uat: id=security-check-upload-415 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sarif expect=status:415 tier=nightly -->
- For a project you can upload to, a body that is not `multipart/form-data` gets 415.

<!-- docs-uat: id=security-check-run-404 kind=api auth=admin url=/v1/security-check-runs/00000000-0000-0000-0000-000000000000 expect=status:404 tier=nightly -->
- A run id you cannot see gets 404.

## Reading the results {#reading-results}

These endpoints take a signed-in user's access token. An API key gets 401: the
key a CI job holds cannot read the project's results or designate itself.

| Endpoint, under `/v1/projects/{project_id}/security-checks` | Role | Returns |
|---|---|---|
| (the path itself) | Viewer | State of the six checks and the maturity level |
| `/runs` | Viewer | Run history, newest first (`check_type`, `ref`, `trigger`, `baseline_eligible`, `limit` up to 100, `cursor`) |
| `/runs/{run_id}/rules` | Viewer | Result counts by rule |
| `/runs/{run_id}/document` | Developer | The cleaned SARIF copy, gzip compressed |
| `/upload-keys` | Developer | API keys that could upload, whether each can now, and its refusals |
| `/{check_type}/baseline-keys` | Developer to read, Team Admin to change | Baseline upload keys |

`GET /v1/api-keys/{key_id}/upload-rejections` lists everything refused for one
key in the last 24 hours, for whoever can see the key.

The findings these runs leave, one per problem across runs, are read through
the [security findings API](../reference/security-findings-api.md). It is on by
default; see [Turning on the findings workflow](#findings-workflow-first-boot).

A download is checked against the stored SHA-256 first. A copy that fails the
check is not sent, and the answer is 500.

<!-- docs-uat: id=security-check-summary-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks expect=status:401 tier=nightly -->
- Without a token, the summary answers 401.

<!-- docs-uat: id=security-check-summary-200 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks expect=status:200 tier=nightly -->
- For a project you can see, the summary answers 200, also before any upload.

<!-- docs-uat: id=security-check-document-404 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/runs/00000000-0000-0000-0000-000000000000/document expect=status:404 tier=nightly -->
- A run that is not of the project gets 404.

## Check states and maturity {#check-states}

| State | Meaning |
|---|---|
| `covered` | The newest success is within its window |
| `stale` | The newest success is older than its window |
| `failed` | The newest attempt failed and nothing succeeded after it |
| `never` | No success on record |
| `not_applicable` | Declared not applicable to the project, with a reason |

The window is `DEVSECOPS_APPLIED_WINDOW_DAYS` (30). For the portal's own scans
of a project with a scan schedule it is twice the schedule's period plus 15
minutes. A job that reports findings is not a failure.

Level 2 asks for `secret_detection` and `sca`. Level 3 adds `sast`, `container`
and `iac`. `covered` and `stale` count, unless the newest success is older than
`DEVSECOPS_MATURITY_MAX_AGE_DAYS` (365). A check that is not applicable is not
asked for. `dast` is shown but not required, and level 4 has no rule yet.

Runs are read back as far as the longer of the two settings. A check with
nothing in that span is read from its older runs, so an old success is still
`stale` and only a check with no run at all is `never`. When a check has
something newer, an older failure cannot change its state and is not read, so
`last_failure_at` then shows only a failure within that span.

## Company-wide view and ISO/IEC 18974 evidence {#company-wide}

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

## Baseline upload keys {#baseline-keys}

A Team Admin designates, per check, the API keys whose uploads count as
evidence. The key must be read-write, reach the project, and be issued by a
Team Admin of the project or by a service account that holds that role. The
request also states that the jobs using the key run on the default branch, scan
everything and do not filter the SARIF.

`POST` with `replaces` revokes the old designation in the same request. To
revoke one, `POST` to `.../baseline-keys/{designation_id}/revoke` with a
`reason` in the JSON body. Designations are kept after they are revoked. Narrowing a key to read-only
revokes its designations. A key that later expires or loses its issuer's role
stays listed with `valid: false`.

An archived project refuses a new designation with 409. Designating the same key
twice for a check, or revoking a designation twice, is also 409.

<!-- docs-uat: id=security-check-baseline-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys expect=status:422 tier=nightly -->
- A designation request without a body is refused with 422.

<!-- docs-uat: id=security-check-baseline-revoke-422 kind=api method=POST auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-keys/00000000-0000-0000-0000-000000000000/revoke expect=status:422 tier=nightly -->
- A revoke request without a reason is refused with 422.

## Records of the portal's own scans {#self-scan-records}

A succeeded scan also leaves a security check run: source and SBOM scans for
the `sca` check, container scans for `container`. The run has the source value
`self_scan` and the open vulnerability counts at the time the scan finished. It
is not a baseline run, and failed or cancelled scans leave none.

For scans made before an upgrade, `scripts/upgrade.sh` records the latest
succeeded scan of each project once. Older history is not filled in. If you
upgrade another way (Helm, or `docker-compose up` with new images), run the step
yourself after the migrations. It is safe to repeat.

<!-- docs-uat: id=security-check-self-scan-backfill kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.backfill_self_scan_runs
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.backfill_self_scan_runs
```

## Package identities after the upgrade {#package-identity-backfill}

An `sca` or `container` finding is identified by its package and
vulnerability. From this release the package is read the same way for SARIF
uploads and for the portal's own scans: an rpm `epoch` qualifier stays in the
version (`pkg:rpm/rocky/openssl@1:3.0.7-24.el9`), and a `/`, `@` or `%`
inside a name, namespace or version is percent-encoded, so two different
packages never share an identity. A purl that holds a URL with a user name
or token (`git+https://user:token@host/...`) is read without that part: its
path is read again, decoded, without the user name and token. Two such purls
that differ only in how their parts were encoded can then share one
identity, which is accepted to keep credentials out of the findings.
Findings stored before the upgrade are moved to the new form, so a package
that an upload and a scan both report stays one finding, and no finding
reappears as new or fixed because of the change. Only findings of rpm packages with an epoch, and of the rare packages
whose names hold those characters, change.

The task `trustedoss.sca_identity_backfill` does this every 15 minutes on
`worker-security-check`, with no step needed from you. It also links the scan
findings that a scan could not link at the time (when an upload of the same
project and check held the judgment lock for too long). Once nothing is left,
a pass is two short database reads. Each project and check moves in one
transaction under its [judgment lock](#findings-workflow-lock); an upload of
that check moves it first when the task has not reached it yet. A scan whose
findings need a finding that does not exist yet is linked again by the link
task after that transaction, so an upload never relinks whole scans while it
holds the lock.

An uploaded finding is moved using the purl its latest upload sent, which the
portal keeps with the finding. When that purl was too large to keep, the
finding keeps its old identity (`no_raw_input` in the task's log). If it is
an rpm package with an epoch, the next upload of it then creates a new
finding and the old one is resolved as no longer seen.
Snapshot findings that a scan has to link to a new finding are unlinked until
the link task (or, if it never runs, the next pass of this task) links them.

When an upload's finding and a scan's finding turn out to be the same
package, they become one finding. The upload's finding keeps its id, status,
assignment, exceptions, approvals and audit history; the scan's findings are
linked to it and the other row is removed. Every changed and merged finding is
recorded in the audit log with the reason `fingerprint_recompute` (up to 500
rows per project and check, then a count in a summary row). If both findings
already carry a status or a decision (two uploads that wrote one rpm package
as `bash@5.1?epoch=1` and as `bash@1:5.1`, for example), neither is removed:
both keep their identity, the rest of the project and check moves, and the
conflict is recorded once in the audit log and the log
(`sca_identity_backfill.merge_conflict`). The next upload of that package
meets the finding already in the new form, and the older finding (the one the
upload had judged before) is resolved automatically as no longer seen, with
its status and history kept.
The check below counts a conflict as open while both findings exist. If
this happens, report it as an issue to the BomLens Portal project.

To run the work at once, or to see whether anything is left (exit status 1
while a project and check is not moved, a scan finding is not linked or a
conflict is open):

<!-- docs-uat: id=sca-identity-backfill-script kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_identity_backfill
docker-compose exec backend python -m scripts.sca_identity_backfill --check
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_identity_backfill --check
```

## Moving the vulnerability verdicts {#sca-verdict-cutover}

Until a project's `sca` or `container` check is moved, the status, analysis,
assignee, ticket and first detection of its vulnerabilities are kept on the
findings of each scan. Once it is moved, they are kept on the one finding
that each scan's findings are linked to.

The task `trustedoss.sca_verdict_cutover` moves every project and check that
can be moved, every 15 minutes (at :07, :22, :37 and :52) on
`worker-security-check`, when `SCA_VERDICT_CUTOVER_ENABLED` is `true` (Helm:
`env.scaVerdictCutover`). It is on by default from 0.30.0, but moves
nothing until an operator arms it with a preview (below). While it is off,
each run does nothing and is recorded as skipped
(`bomlens_portal_task_runs_24h{task="trustedoss.sca_verdict_cutover",outcome="skipped"}`).
Each project and check moves in one transaction under its
[judgment lock](#findings-workflow-lock). One whose lock is busy waits for
the next run. One without a scan of the default branch, or any project while
`SECURITY_FINDING_STATES_ENABLED` is off, stays where it is.
`bomlens_portal_sca_verdict_pairs` counts the projects and checks by state.
The script `python -m scripts.sca_verdict_cutover` does the same at once,
whatever the setting says.

The beat moves nothing until an operator has armed it on this installation.
Arming takes two steps. First run the preview over every project and read
its counts: it changes no verdict, and the only thing it writes is the
refusals it finds (`no_unit_target`, `units_held`, below). It ends with
`armed: no (preview only; rerun with --arm to arm)`.

<!-- docs-uat: id=sca-verdict-cutover-preview kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
```

The preview prints what the move would write for each project and check.
`fixed_reopened` counts the `fixed` verdicts that the current default branch
scan still shows, which the move reopens. `gate_read_changes` counts the
findings whose build gate result changes on scans that are not default
branch scans, such as pull request scans, and `gate_fixed_read_new` counts
the `fixed` verdicts among them, which read as open on those scans.

Then run the same preview with `--arm`. It records when it ran, who ran it
(`--operator`, by default the account that runs the script) and what it
counted, writes a system entry in the audit log (`cutover_armed`, with the
previous preview's time and operator), and ends with `armed: yes`. The move
starts at the beat's next run, within 15 minutes.

<!-- docs-uat: id=sca-verdict-cutover-arm kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run --arm --operator <your-name>
```

Until then each run is recorded as skipped with `skipped_reason`
`not_armed`, and the admin status reads `"armed": false`. `--arm` works only
with a `--dry-run` over every project: with `--project` or without
`--dry-run` the script stops with a usage error (exit 2). It does not arm
when a project and check failed, was busy or ran out of its time budget (it
exits 1; run it again, or with `--pair-seconds 0`), nor while
`SECURITY_FINDING_STATES_ENABLED` is off. The marker records that setting,
and the beat counts a marker recorded with another value as not armed. To
stop the beat, before or after arming, set
`SCA_VERDICT_CUTOVER_ENABLED=false` and create the containers again.

Arming is once per installation. A project and check that can move later (a
new project, a default branch set later, a new default branch scan) moves
without a preview of its own, since its verdict history is short. To arm
again after a fresh preview, run `--dry-run --arm` again; it records the
marker anew.

A project and check that stays where it is shows why in
`bomlens_portal_sca_verdict_pairs`, in the admin status and in `--check`:

| State | Why it stays | What ends it |
|-------|--------------|--------------|
| `no_baseline_scan` | No scan of the default branch exists. | Set the project's default branch to the branch its scans name. |
| `stale_baseline_scan` | The latest scan is not a default branch scan, and the latest default branch scan finished more than `SECURITY_CHECK_TARGET_RETIRE_DAYS` (90 by default) ago. | Check the default branch and scan it again. |
| `upload_only` | The check has only scans of uploaded source archives, which never count as default branch scans. | A scan of the repository from git. Until then the verdicts stay on the scans. |
| `no_unit_target` | No default branch scan says what it scanned: an SBOM without a subject, or an image scan without a readable image reference. | The next upload or scan that has one. Earlier SBOM scans are not filled in. |
| `units_held` | In every image or SBOM subject of the check, the latest default branch scan dropped too many findings at once, compared with what the default branch scans before it reported within `SECURITY_CHECK_TARGET_RETIRE_DAYS`. | The next default branch scan that is not such a drop. |

The admin status (`default_branch_needed`, with each pair's `state`) and the
project page list `no_baseline_scan` and `stale_baseline_scan` as needing a
look at the default branch. `upload_only` is not listed there, because no
default branch helps it. `no_unit_target` and `units_held` are found only by
trying the move. The attempt records them, and the beat does not try that
project and check again until one of its scans finishes or the project
changes. The script tries them every time.

Once a check is moved, the vulnerability list of the project's current scan
shows the default branch's automatic resolution only when that scan is a
default branch scan. When the newest scan is a pull request scan or an
uploaded archive, the list shows the persons' verdicts, as for a past scan.

Each project and check has 60 seconds; one that takes longer is rolled back
and tried again at the next run (`pairs_time_budget` in the run's result).
After four runs in a row that rolled the same one back, the run logs
`sca_verdict_cutover.time_budget_repeated` at ERROR and is recorded as
failed, and the admin status lists it under `time_budget_pairs`
(`bomlens_portal_sca_verdict_time_budget_pairs{repeated="true"}`). Such a
project and check is too large for the beat; move it with the script and no
time limit. Its scans wait for the move and save afterwards:

<!-- docs-uat: id=sca-verdict-cutover-one-pair kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --project <project-id> --pair-seconds 0
```

Once a project and check is moved, the database refuses any write of those
columns on its scan findings (the trigger
`trg_vulnerability_findings_cutover_verdict_write`), because the finding
holds them now. A scan that saves its findings while the move runs waits or
saves again; it does not fail.

The task `trustedoss.sca_verdict_consistency` checks every day at 03:25 UTC
that each verdict is kept in one place. The kinds of defect are listed with
the `bomlens_portal_sca_verdict_consistency_defects` metric in
[Scraping metrics](./disk-and-health.md#metrics). When it finds a defect,
every super admin gets a notification with the number of defects and of
projects and checks, on each day it finds some. The admin status lists them
by project:

<!-- docs-uat: id=sca-verdict-cutover-status kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
```
GET /v1/admin/sca-verdict-cutover
```

For the upgrade to 0.30.0 and the release after it, see
[Upgrading to 0.30.0](../installation/upgrade.md#sca-verdict-cutover).

### Finalizing what the move leaves {#sca-verdict-finalize}

The release after 0.30.0 removes the verdict columns of the scan findings,
so every project and check must be moved or finalized before it. Finalizing
is for the ones the move keeps leaving: `upload_only`, `no_baseline_scan`,
`stale_baseline_scan`, `no_unit_target`, `units_held`, `states_disabled`
and `unit_already_judged`, in archived projects too. It links the scan
findings and moves the verdict, assignee, ticket, first detection and the
two-person requests as the move does, and marks the project and check as
moved, with the state it was finalized for. From then on it counts as moved
in `--check` and in `bomlens_portal_sca_verdict_pairs`, and the admin status
counts it under `finalized` by that state.

What finalizing does not do:

- **No first resolution.** Nothing is opened or resolved from the default
  branch scans, so a finding that had no status keeps none, the same as a
  finding only a pull request scan reported. The vulnerability list, the
  finding drawer, the CSV export and the build gate show the person's
  verdict, or `new` where nobody decided. As after a move, a person's
  `fixed` reads as open on scans that are not default branch scans, such as
  pull request scans; the preview counts them (`gate_read_changes`,
  `gate_fixed_read_new`).
- **No deadline.** No remediation deadline starts, so these findings are not
  in the overdue counts or the deadline alerts, and the drawer shows no
  deadline. The vulnerability list of a scan that is not a default branch
  scan keeps the deadline it shows for a past scan.

The next default branch scan of a finalized check is judged as any moved
check's: it opens what it reports, with the person's verdict where there is
one, and starts the deadline; the scans after it resolve what they no longer
report. What it does not report keeps no status. If you can still end the
reason (set the default branch, scan from git), do that instead: the check
is then moved with a first resolution. Finalize when the reason will not go
away. Preview it, run it, then check:

<!-- docs-uat: id=sca-verdict-finalize kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize --dry-run
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

The preview prints `finalized_<state>` for what it would finalize and
changes nothing. `--project` narrows both. Projects and checks still
`pending` or `unlinked_rows` are left to the move. `--finalize` with
`--check` or `--arm` is a usage error (exit 2).

The armed beat also finalizes, after a wait: a project and check left in
one of those states, unchanged, for `SCA_VERDICT_FINALIZE_AFTER_DAYS` days
(30 by default) is finalized at its next run. The wait starts at the first
run that sees the state, and a change of state starts it again, so a
default branch set in the meantime gives the check a move with a first
resolution. `0` turns this off. The beat does not run while
`SECURITY_FINDING_STATES_ENABLED` is off (it cannot be armed), so run
`--finalize` yourself on such an installation.

Once a run finds every project and check moved or finalized, it records
that the installation has converged. From then on, while
`SCA_VERDICT_CUTOVER_ENABLED` is on and the beat is armed with the current
`SECURITY_FINDING_STATES_ENABLED` value, a project and check with nothing on
its scan findings yet, such as a new project's first scan, starts finalized
(`new_pair`) and its first default branch scan is judged at once. A reverse
sync of any project and check clears the record.

A run, `--finalize` and the beat also move the decided two-person requests
that still name a scan finding to the finding it links to, with their
decision unchanged (`approvals_decided_moved`); a scan's retention used to
remove them with the scan. `--check` exits 1 while any project and check is
neither moved nor finalized, or while any request still names a scan finding
(`approvals_left_finding_id`).

### Moving a check back {#sca-verdict-reverse-sync}

Until the release after 0.30.0 removes the verdict columns of the scan
findings, a moved project and check can go back to them with
`python -m scripts.sca_verdict_reverse_sync`. It writes each finding's
verdict, assignee, ticket and committed date back to every scan finding of
it, moves the waiting two-person requests back to the most recent scan
finding, undoes the default branch judgment and the first resolution, and
marks the project and check as not moved (a finalized one too). It is a rollback, not a routine
step, so it needs the projects named (`--project`, repeatable) or `--all`;
`--check-type sca` or `--check-type container` narrows it to one check.

Turn the beat off first. While `SCA_VERDICT_CUTOVER_ENABLED` is on and the
beat is armed, its next run moves the check again. Set
`SCA_VERDICT_CUTOVER_ENABLED=false` in `.env` (Helm:
`env.scaVerdictCutover=false`) and create the containers again
(`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`;
docker-compose 1.29 cannot recreate a container in place). Then preview,
run and check:

<!-- docs-uat: id=sca-verdict-reverse-sync kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project <project-id> --dry-run
docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project <project-id> --operator <your-name>
docker-compose exec backend python -m scripts.sca_verdict_reverse_sync --project <project-id> --check
```

`--operator` records who ran it in the summary entry of the audit log. Pass
it: inside the container the default, the account that runs the script, is
rarely a person. A run exits 1 when a project and check was left (busy,
failed or refused); `--check` exits 1 while a named project and check is
still moved or the [consistency counts](#sca-verdict-cutover) of the named
projects are not zero.

What the way back cannot undo:

- **A hold a two-person request names.** A project and check with a held
  resolution that an approval request names stays moved
  (`hold_approval_recorded`): the record of who agreed must not go, and the
  hold cannot go without it. Only restoring a backup taken before the move
  brings that one back.
- **Requests without a scan finding.** A request whose finding has no scan
  finding left is reported as an orphan, and rejected if it was waiting.
- **Changes after the move.** The `fixed` verdicts the move reopened are
  restored from the audit log entries the move wrote, and the past scans of
  findings nobody changed since are left as they were. A finding someone
  changed after the move keeps that change. The audit log is never pruned
  automatically; if you [purge it](./audit-log.md), keep the entries written
  since the move for as long as you may need a reverse sync.
- **What SARIF uploads also reported.** A finding that a SARIF upload
  reported as well gets the status the remaining uploads give it, not the
  one the portal's scans gave it.

To move the check forward again, turn the beat back on or run the cutover
script for that project. The next move starts from the beginning and gives
the check a new first resolution.

## Baseline source of SCA and container {#baseline-source}

The `sca` and `container` checks can have two sources: the portal's own scans
and SARIF uploads. To keep the same CVE from showing twice, one of them is the
baseline source and the other is the secondary source. Only SARIF uploads add
findings to the findings list, so the setting decides what happens to them:
while the portal's own scan is the baseline, they get no state and the list
leaves them out unless asked (see
[Security findings API](../reference/security-findings-api.md#baseline-source)).

By default the portal's own scan is the baseline once the project has one for
that check (a succeeded scan, or the record it leaves), however old. Before
that, SARIF uploads are the baseline. Time alone never changes it.

The default is followed only until the check's findings are first judged:
the first upload of a new check, or the first state calculation of a check
with earlier uploads. At that moment the source in effect is recorded, and
from then on only a Team Admin changes it. A later scan, SBOM upload,
deleted scan or retention cleanup leaves it as it is, so someone who can
only run scans cannot make a check's uploads secondary.

The recorded source reads `origin: automatic`, with the time of that first
judgment as `changed_at` and no person or reason: a reason sent earlier with
`null`, before the check was judged, is cleared then, and the audit log
keeps it. When the recorded source is the portal's own scan, the uploads
became secondary without anyone choosing it, so the Team Admins of the
project get an in-app notification saying so.

A Team Admin can pin the source of a check, or go back to the default:

```
GET /v1/projects/{project_id}/security-checks/{check_type}/baseline-source
PUT /v1/projects/{project_id}/security-checks/{check_type}/baseline-source
{"baseline_source": "sarif_upload", "reason": "the team triages grype results in CI"}
```

`baseline_source` is `sarif_upload`, `self_scan`, or `null` for the default.
The reason is required. Reading needs the Viewer role, changing it the Group
Admin role. The change is recorded in the audit log with who made it and why.
`self_scan` needs a scan of that check by the portal; without one the answer
is 422 with the problem type `security-check-baseline-source-no-self-scan`,
since the check would then show no findings at all. `null` on a check that is already judged records what the default
gives at that moment, and that stays until the next change. The read answers
`origin`: `pinned` for a Team Admin's choice, `automatic` for a recorded
default, and `null` while the default still decides. Sending the same source
with another reason replaces the reason.

The Team Admins of the project get an in-app notification whenever the source
in effect changes. Changes are limited to `SECURITY_FINDING_MUTATION_RATE_LIMIT`
per person (30 a minute by default), one budget shared with the finding status
and assignment changes and the approvals on them, across every project and
check; past it the answer is 429 with `Retry-After`.

When the change makes SARIF uploads the baseline, their findings enter the
workflow at once. A finding a scan target still shows becomes `new`, marked
with `source_switched_at`, and its SLA starts at the switch, not at its first
detection. When it is a newer version of a package whose finding for the same
vulnerability the switch fixes, it takes over that finding's SLA start and
the old one is marked superseded, as in a run. A finding that already had a state from an earlier period as the
baseline keeps it and catches up with what the runs saw in between: it is
fixed if it left every scan target, and reopened if a fixed one came back.
When the change makes the portal's own scan the baseline, nothing is
rewritten. The SARIF findings keep their state, and from then on runs no
longer change it and the hold warnings leave them out. The portal's own
vulnerability findings are not changed by either direction. With
`SECURITY_FINDING_STATES_ENABLED` off, only the setting is stored.

The change waits for an upload of the same check that is being processed. If
that takes longer than 10 seconds, the answer is 503 with `Retry-After`. An
archived project refuses the change with 409. Only `sca` and `container` have
the setting; the other checks answer 422 with the problem type
`security-check-baseline-source-not-applicable`.

<!-- docs-uat: id=security-check-baseline-source-422 kind=api auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sast/baseline-source expect=status:422 tier=nightly -->
- Reading the setting of a check with one source, such as `sast`, gets 422.

<!-- docs-uat: id=security-check-baseline-source-body-422 kind=api method=PUT auth=admin url=/v1/projects/${PROJECT_ID}/security-checks/sca/baseline-source expect=status:422 tier=nightly -->
- A change without a body is refused with 422.

## Retention {#retention}

A cleanup task runs every six hours on `worker-security-check`.

| What | How long it is kept |
|---|---|
| Results and the cleaned copy of an upload | While the run is among the newest `SECURITY_CHECK_RESULT_KEEP_RUNS` (5) completed runs of its tool, scan target and ref, or younger than `SECURITY_CHECK_RESULT_RETENTION_DAYS` (90) |
| Run records and their results | `SECURITY_CHECK_RUN_RETENTION_DAYS` (400) days. This also ends the results of the newest runs above. For each project and check, the newest successful upload, the newest successful scan record and the newest finished run are kept |
| A finding no baseline run has seen | `SECURITY_CHECK_RESULT_RETENTION_DAYS` after it was last seen. Secret findings are kept |
| A finding a baseline run has seen | `SECURITY_CHECK_RUN_RETENTION_DAYS` after it was last seen |
| Upload refusal counts | 48 hours |

A finding stays as long as a stored result points at it. The run a baseline
judgement rests on is never removed while its scan target is active, which
means the target has had a baseline run within
`SECURITY_CHECK_TARGET_RETIRE_DAYS` (90). After a run loses its results, its
record and severity counts remain, but the rule breakdown is empty and there is
no copy to download.

A pass visits only the projects and checks where one of these rules has
something to remove. The portal's own scans give most projects `sca` and
`container` checks that hold only findings their scans still point at, and
the cleanup skips those.

If the run retention is shorter than the result retention, records and results
both go at the run retention. A setting of 0, or below its minimum, does not
mean "keep for ever": the default is used and a warning is logged.

## Warnings to Team Admins {#warnings}

A daily task sends in-app notifications to the Team Admins of a project:

- a baseline upload key expires within 14 days, or no longer meets the
  conditions of a baseline key (once per designation)
- the service account of a baseline key has no steward, so the key cannot be
  replaced (once per designation)
- a check has more than `SECURITY_CHECK_TARGETS_WARN` (20) active scan targets,
  or three or more new ones in 7 days (again every 7 days while it lasts)

The CI integration view of the project shows the scan target warning too. It
usually means `scan_target` contains a value that changes from run to run.

## Turning on the findings workflow {#findings-workflow-first-boot}

`SECURITY_FINDING_STATES_ENABLED` turns on finding statuses, held resolutions
and exceptions. It is on by default: an upgrade that does not set it turns the
workflow on at the first start. Set it to `false` before upgrading to keep
uploads and coverage only, in `.env` for Docker Compose (an empty value counts
as off) or with `env.securityFindingStates=false` for Helm.

What happens after the first start with the workflow on:

- **First statuses.** A task every fifteen minutes gives the findings already
  stored their first status, one project and check at a time. A finding the
  current baseline run still shows opens. One that no current run shows is
  fixed only when the portal can prove it is gone; otherwise it stays open and
  waits in a hold with the reason `initial_calc` for a Team Admin.
- **Idle scan targets.** The daily retire task (02:50 UTC) may, on the first
  day, retire every scan target without a baseline run for
  `SECURITY_CHECK_TARGET_RETIRE_DAYS` (90) and hold the findings only those
  targets still showed.
- **Alerts.** The daily security check alerts (03:10 UTC) tell the Group
  Admins about open holds, one alert per project and check. Where the
  portal's own scan becomes the baseline of `sca` or `container`, the Group
  Admins also get a notice that the uploads of that check are now the
  secondary source.
- **Processing delay.** The first calculation of a project and check with
  very many findings holds the judgment lock of that check while it runs, so
  uploads of the same check wait until it ends.

To finish the first calculation at once instead of over several passes, run
it in a maintenance window:

<!-- docs-uat: id=findings-initial-calc kind=shell ctx=host tier=manual waiver=needs-populated-database -->
```bash
docker-compose exec backend python -m scripts.security_finding_initial_calc
```

Decide before the first start whether to keep the workflow on: turning it
off later and on again is not supported cleanly (see
[Turning the workflow off](#findings-workflow-off)).

## Finding exceptions {#finding-exceptions}

:::note Switched by a setting
Exceptions are part of the findings workflow and work while
`SECURITY_FINDING_STATES_ENABLED` is on, which is the default. The screens
are described in [DevSecOps findings](../user-guide/devsecops-findings.md#exceptions).
:::

An exception accepts the risk of security check findings until a date: one
finding, a rule in a project, a path pattern in a project, or a rule in a group
and the groups below it. Every exception needs a second person, a Team Admin
of the group other than the requester, who decides it in the approval queue. A
scope wider than one finding is asked for by a Team Admin, so two Team Admins
agree to it. The fields and answers are in the
[Security findings API](../reference/security-findings-api.md#exceptions).

`SECURITY_FINDING_EXCEPTION_MAX_DAYS` (default 180, at most 1095) caps how long
an exception may last, counted from the day it is asked for, for every scope.
Lowering it does not shorten approved exceptions; requests still waiting that
no longer fit cannot be approved.

A daily task at 02:55 UTC on the security check worker ends approved
exceptions whose last day has passed, takes them off the findings, and sends
an in-app notification to the group's Team Admins and to the requester and
the approver while they can still see the project or group. The findings read
as their own status again unless another exception covers them; reads stop
treating an exception as active at the end of its last day even if the task
runs late. A group rule reaches the groups below its group only while
`GROUP_CASCADE_ENABLED` is on, and archived projects record no exception. The task does nothing while `SECURITY_FINDING_STATES_ENABLED` is
off. A failed exception is retried the next day, and the task's failure shows
in the worker log as `security_finding.exception_expiry.failed`.

Exceptions are not deleted by retention. A finding that an exception names is
kept too, so the record of an accepted risk stays readable.

## Remediation deadlines of findings {#finding-sla}

:::note Switched by a setting
Deadlines are part of the findings workflow and work while
`SECURITY_FINDING_STATES_ENABLED` is on, which is the default.
:::

Each finding with a status gets a remediation deadline (`due_on`) from its
check and severity. Set `SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>`, for
example `SECURITY_FINDING_SLA_DAYS_SAST_HIGH=14`, to give one check its own
window. Without it, secret detection uses 7, 7, 14 and 30 days for critical,
high, medium and low, and the other checks use `VULN_SLA_DAYS_<SEVERITY>`, the
windows of the vulnerability list. A value that is not a whole number from 1 to
3650 counts as unset. `info` and `unknown` findings get no deadline. The keys
are listed in the [environment reference](../reference/env-variables.md).

An approved exception with `pauses_sla` stops a finding's clock until it ends;
the deadline then moves by the days it was paused. How the deadline is counted
is in the [Security findings API](../reference/security-findings-api.md#sla).

Two tasks on the security check worker keep the deadlines and report them:

- Every hour at :05 the deadlines are recomputed for what no change announces,
  such as a window changed in the environment or an exception whose last day
  has passed. After changing a window, the new deadlines appear within the
  hour. A run that waits too long for an upload's lock leaves that check to
  the next run; a check that fails shows in the worker log as
  `security_finding.sla_refresh.failed`.
- Every day at 03:05 UTC, after the exception expiry, a sweep sends one in-app
  notification per project to everyone with a role in its group (or, with
  `GROUP_CASCADE_ENABLED`, a group above it) when open findings crossed their
  deadline since the previous successful sweep. A missed day is covered by the
  next run, up to seven days back. Findings of an archived project, of the
  secondary source and with a paused clock are not reported. A deadline that
  was already past when it was set, such as a finding reopened after a long
  time, is not reported; filter the list with `sla=overdue` instead.

Both do nothing while `SECURITY_FINDING_STATES_ENABLED` is off.

## Running the findings workflow {#findings-workflow-operations}

What the workflow guards against, and what it leaves to people, is in the
[threat model of the findings workflow](./findings-workflow-threat-model.md).
This section covers what it costs to run.

### The judgment lock {#findings-workflow-lock}

Each project and check has one judgment lock. The processing of an upload
holds it while it judges the run, and every change that can move a finding's
status takes it too: status and assignment changes, hold decisions, retiring
a scan target, exceptions and baseline source changes. A person's change waits
for it for at most 10 seconds and then answers 503 with `Retry-After`. The
`worker-security-check` worker processes one upload at a time, so a long hold
on the lock delays the uploads behind it.

These hold the lock longest:

- The first state calculation of a project and check with very many findings
  (see [Turning on the findings workflow](#findings-workflow-first-boot)).
- One release request resolves up to 50 holds of a check and keeps the lock
  of that check until it ends. Uploads of the check wait meanwhile. If people
  see 503 on hold decisions or uploads queue up behind them, release holds in
  smaller batches.
- An upload with many findings that change status at once.
- The first pass of the [package identity task](#package-identity-backfill)
  on a project and check with many package findings, once after the upgrade.

### Group rule exceptions and PostgreSQL locks {#findings-workflow-group-locks}

Approving, revoking or expiring a rule exception of a group takes the
judgment lock of every project the rule reaches, one per project and
archived projects included, inside one transaction and one 10-second budget.
PostgreSQL keeps these locks in a shared table whose size is
`max_locks_per_transaction` times `max_connections` (64 and 100 by default),
shared by every session. A rule on a group with thousands of projects below it
can fail with `out of shared memory` and the hint to raise
`max_locks_per_transaction`, and on a busy tree it can run out of time and
answer 503. This release sets no limit on the size of the tree.

- Ask for group rules on the lowest group that needs them, not on the root.
- If a group rule has to cover thousands of projects, raise
  `max_locks_per_transaction` in PostgreSQL (a restart is needed) before
  approving it.
- A failed expiry is retried the next day and logged as
  `security_finding.exception_expiry.failed`; watch for it after approving a
  wide rule.

### Audit log growth {#findings-workflow-audit-growth}

The workflow writes one audit log entry for each change of a finding's status,
assignee, ticket or recorded exception, whether a run, a task or a person made
it, and
one for each hold opened, released, dismissed or emptied, each scan target
retired or brought back, and each approval request closed with a hold. A bulk
change of 200 findings writes 200 entries, and a baseline run that resolves or
opens many findings writes one entry per finding. Values derived from others,
such as deadlines, scan target states and "no longer detected" on a secret,
write none.

The upload limits bound the growth: 60 uploads a minute per API key or user
(fixed, with no setting), at most 200 runs of a project waiting, and one upload
processed at a time on the security check worker. In practice the entries
follow the number of findings that change per run. The audit log is never
pruned automatically; plan its size as described in
[Audit log retention](./audit-log.md#retention).

### Turning the workflow off {#findings-workflow-off}

Set `SECURITY_FINDING_STATES_ENABLED=false` (`env.securityFindingStates=false`
in Helm) and restart the backend and workers. The **Findings** view is hidden,
the findings API answers 404, and the workflow's scheduled tasks do nothing.
Stored statuses, holds and exceptions stay in the database, and uploads are
still received and shown on the Status view.

Turning the workflow off and on again later is not supported cleanly.
Uploads received while it is off are not judged, and the first baseline run
after it is on again compares with the current run from before, so it may
resolve many findings at once or open drop holds.

## Monitoring

With `QUEUE_BACKLOG_METRICS_ENABLED`, `/metrics` reports the queue as
`bomlens_portal_broker_queue_backlog{queue="trustedoss.security_check"}`, and the
backlog alert uses `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD`.
New uploads are refused with 503 when a guarded disk, including this volume,
is past `DISK_HARD_LIMIT_PCT`.

## After a restore

Uploads that were still waiting when the backup was taken have no original in
it. Those runs end as failed, and their CI jobs have to upload again. See
[Backup & restore](./backup-and-restore.md).
