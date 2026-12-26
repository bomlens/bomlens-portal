---
id: security-findings-api
title: Security findings API
description: List a project's security check findings, read one finding's history, compare a run with the previous one, change a finding's status, assignee and ticket, and decide held resolutions.
sidebar_label: Security findings API
---

# Security findings API

:::note Switched by a setting
These endpoints are part of the findings workflow, which
`SECURITY_FINDING_STATES_ENABLED` turns on (the default). A deployment that
sets it to `false` gets 404 with the problem type
`security-findings-disabled` from every endpoint here, for every caller and
every project.
:::

A finding is one problem a security check reported in a project, identified by
the check and the finding's fingerprint. The same finding reported by many runs
is one finding. The first three endpoints read findings, the next four change
them (see [Changing findings](#changes)), the four after them list and decide
[holds](#holds), and the last eight ask for, read and revoke
[exceptions](#exceptions).

```
GET   /v1/projects/{project_id}/findings
GET   /v1/projects/{project_id}/findings/{finding_id}
GET   /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes
PATCH /v1/projects/{project_id}/findings/{finding_id}/status
POST  /v1/projects/{project_id}/findings:bulk-transition
PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment
POST  /v1/projects/{project_id}/findings/{finding_id}/ticket-status/refresh
GET   /v1/projects/{project_id}/security-checks/{check_type}/holds
POST  /v1/projects/{project_id}/security-checks/{check_type}/holds:release
POST  /v1/projects/{project_id}/security-checks/{check_type}/holds:dismiss
POST  /v1/projects/{project_id}/security-checks/{check_type}/targets/retire
POST  /v1/projects/{project_id}/finding-exceptions
GET   /v1/projects/{project_id}/finding-exceptions
GET   /v1/projects/{project_id}/finding-exceptions/{exception_id}
POST  /v1/projects/{project_id}/finding-exceptions/{exception_id}/revoke
POST  /v1/groups/{group_id}/finding-exceptions
GET   /v1/groups/{group_id}/finding-exceptions
GET   /v1/groups/{group_id}/finding-exceptions/{exception_id}
POST  /v1/groups/{group_id}/finding-exceptions/{exception_id}/revoke
Authorization: Bearer <access token>
```

Every endpoint takes a signed-in user's access token. Reading needs the Viewer
role or higher on the project's team, changing needs Developer or higher, and
deciding a hold or retiring a scan target needs Team Admin (see
[Holds and scan targets](#holds)). An API key gets 401.

## Answer order {#answer-order}

The API answers with the first of these that applies: authentication (401), a
query parameter outside its form or list (422), findings not enabled (404), the
project (404 when you cannot see it, the same answer as for a project that does
not exist), a `cursor` or `ref` the API cannot use (422), then the finding or
run (404). An archived project's findings stay readable.

<!-- docs-uat: id=security-findings-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/findings expect=status:401 tier=nightly -->
- Without a token, the answer is 401, whatever the project is.

<!-- docs-uat: id=security-findings-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings expect=status:404 tier=nightly -->
- For a project you cannot see, the answer is 404.

<!-- docs-uat: id=security-findings-status-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?status=open expect=status:422 tier=nightly -->
- A filter value outside its list, such as `status=open`, gets 422.

## Listing findings {#list}

`GET /v1/projects/{project_id}/findings` returns one page of findings and the
cursor of the next page.

| Parameter | Values | Keeps |
|---|---|---|
| `check_type` | `secret_detection`, `sast`, `sca`, `container`, `iac`, `dast` | Findings of these checks |
| `status` | `new`, `analyzing`, `exploitable`, `not_affected`, `false_positive`, `suppressed`, `fixed`, `none` | Findings in these statuses. `none` is a finding outside the workflow (status null) |
| `severity` | `critical`, `high`, `medium`, `low`, `info`, `unknown` | Findings of these severities |
| `source` | `sarif`, `portal` | Findings these sources reported (`observed_by`): `sarif` for uploads, `portal` for the portal's own scans |
| `assignee` | `me`, `none` or a user id | Findings assigned to you, to nobody, or to that user |
| `fingerprint_basis` | `tool`, `resource`, `line`, `package` | Findings whose fingerprint was computed from this |
| `pr_only` | `true`, `false` | `true`: findings no baseline run has seen (for the portal's own findings, no default branch scan) |
| `ref` | A branch or ref, such as `main` or `refs/pull/7/merge` | Findings a run on this ref reported, among the runs retention still keeps |
| `held` | `true`, `false` | `true`: findings whose resolution waits for a Team Admin |
| `hold_reason` | `rules_listing`, `tool_version_changed`, `drop`, `unit_retired`, `initial_calc` | Findings held for one of these reasons |
| `include_secondary` | `true`, `false` (default) | `true`: also the SCA and container findings of the secondary source, described below |
| `excepted` | `true`, `false` | `true`: findings an approved exception covers |
| `sla` | `overdue`, `due_soon`, `paused`, `none` | Findings by remediation deadline, described in [Remediation SLA](#sla) |
| `due_within_days` | 1 to 365, default 7 | The window of `sla=due_soon` |
| `priority_tier` | `urgent`, `high`, `medium`, `low` | Findings whose stored priority tier is one of these, described in [Ordering by priority](#priority). At most 4 values |
| `priority_reason` | A [reason code](../user-guide/devsecops-findings.md#priority-rules), such as `kev` or `secret` | Findings whose stored reason codes include any of these. At most 15 values, or 16 while `DEPLOYMENT_RECORDS_ENABLED` is on, the only time `deployed_production` is taken |
| `sort` | `severity` (default), `last_seen`, `first_seen`, `priority` | The order, described below |
| `limit` | 1 to 100, default 50 | Findings per page |
| `cursor` | The `next_cursor` of the previous page | The next page |

Parameters marked repeatable in the API schema (`check_type`, `status`,
`severity`, `source`, `fingerprint_basis`, `hold_reason`, `priority_tier`,
`priority_reason`) take several values, for
example `?status=new&status=analyzing`. A finding has to match every parameter
you give.

`severity` lists the worst findings first, and among findings of the same
severity the most recently seen first. `last_seen` and `first_seen` list the
newest first. Findings that tie on these keys keep a fixed order, so walking
the pages never repeats or skips one, also when new findings arrive in
between. Pass the cursor with the same `sort` that produced it; a cursor of
another sort gets 422.

`status` is the status a person or a run gave the finding. `effective_status`
is what it reads as: `suppressed` while an approved [exception](#exceptions)
covers it and `status` is `new`, `analyzing` or `exploitable`, and `status`
otherwise. `active_exception_id` names that exception, `exception_expires_on`
its last day, and `sla_paused` whether it stops the remediation clock. Once
the exception's last day has passed, all of these read as if no exception
covered the finding, also before the daily task ends it, and `excepted`
filters the same way. The findings of an archived project record no
exception. When the project is restored, the exceptions that cover its
findings then are recorded as part of the restore.

A finding's `status` is null when it is outside the workflow: no baseline run
has seen it (`pr_only` is `true`), it is an SCA or container upload of the
secondary source, or the first state calculation of its check has not run yet.

### Ordering by priority {#priority}

`sort=priority`, `priority_tier`, `priority_reason` and the priority fields
of a finding exist only while `PRIORITY_STORAGE_ENABLED` is on (off by
default; see [Environment variables](./env-variables.md)). While it is off,
`sort=priority` gets the same 422 as any value outside the list, the two
filters are ignored as any unknown parameter is, and no finding carries the
fields below, in the list, the detail or the answer of a change.

`sort=priority` lists the most urgent findings first, by the stored
priority ([how it is computed](../user-guide/devsecops-findings.md#priority)):
the tier, then the order inside the tier, then the first sighting
(`first_seen_at`, oldest first), then the finding id. A finding the portal
has not computed yet (for example one that arrived after the last
computation) comes after every finding that has a value, ordered by first
sighting and id, and moves up once it is computed. The status filter decides
which findings are listed, as for the other orders: closed findings have a
priority too.

The pages of this order have no gaps or repeats while no computation runs.
A computation between two pages (an upload, a scan, a verdict, an EPSS or
KEV refresh, the daily pass) can move a finding across the page boundary,
so it can show up on both pages or on neither; start again from the first
page when the list has to be complete. The cursor stays usable either way.
It belongs to one project: a cursor of another project's list, like one of
another sort, gets 422.

Each finding then carries:

| Field | Meaning |
|---|---|
| `priority_tier` | The stored tier, computed without a service. Null until the portal first computes it |
| `priority_reasons` | Its reason codes, in rule order |
| `priority_model` | The model that computed it: `p1`, or `p2` while [deployment records](./deployment-records-api.md) are on |
| `priority_computed_at` | When the stored value last changed. A computation that finds the same value does not move it |
| `service_priorities` | For each service the project belongs to and you can see, by service name: `service_id`, `service_name`, the service's `exposure` and `environment`, and the `priority_tier` and `priority_reasons` for that service. Empty when there is none; null while the finding has no stored value of the current model |

A finding's stored tier treats exposure and environment as unknown, which
raises it. A service's tier is computed from the stored reason codes and
what the service declares, each time the list is read, so changing a
service's exposure shows on the next read. A service you cannot see is not
named, and neither is one whose link no longer counts (the project moved out
of the service's owner group or organization, or is archived). The list
reads the services with two more statements, however long the page is.

The tier is for people deciding what to fix first. It is not a build gate
condition, and the gates do not read it.

### Remediation SLA {#sla}

Every finding with a status has a remediation deadline. `due_on` is its last
day, in UTC: the UTC day of `sla_started_at`, plus the window of its check and
severity, plus `sla_paused_days`. The clock starts at the first baseline
observation, at the first sighting for a secret, at the switch for a finding a
[baseline source](#baseline-source) change brought in, and where the replaced
finding's clock started for a finding that replaces another in the same run
(a version bump of a package, or a finding whose fingerprint depended on its
line number and moved). A finding that comes back after `fixed` keeps its
start, so it can be overdue at once.

The window is `SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>` when it is set,
then the check's default (secret detection: 7, 7, 14 and 30 days for critical,
high, medium and low), then `VULN_SLA_DAYS_<SEVERITY>`, as in the
[environment reference](./env-variables.md). `info` and `unknown` have no
window, and neither do findings outside the workflow or of the secondary
source; their `due_on` is null.

An approved exception with `pauses_sla` stops the clock. While it covers the
finding, `sla_paused` is `true` and `due_on` is null. When it ends, the days
it took are added to `sla_paused_days` and the deadline comes back that much
later, so the finding keeps the days it had left. Days are counted in whole
UTC days. An hourly task, and every change that can move a deadline, keep
`due_on` current; for up to an hour after an exception's last day the finding
can read as having no deadline.

`overdue` is `true` when the finding is open (`new`, `analyzing`,
`exploitable`), not paused, and `due_on` is before today (UTC). An archived
project's findings are never overdue or due soon. The `sla`
filter keeps:

| Value | Findings |
|---|---|
| `overdue` | `overdue` is `true` |
| `due_soon` | Open, not paused, `due_on` today or within `due_within_days` days |
| `paused` | An exception with `pauses_sla` covers it today |
| `none` | No `due_on` and no pause |

<!-- docs-uat: id=security-findings-sla-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?sla=late expect=status:422 tier=nightly -->
- A value outside the list, such as `sla=late`, gets 422.

<!-- docs-uat: id=security-findings-due-within-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?sla=due_soon&due_within_days=366 expect=status:422 tier=nightly -->
- `due_within_days` above 365 gets 422.

A daily task at 03:05 UTC sends one in-app notification per project to the
people who can see it when open findings crossed their deadline since the
previous run; see the
[administrator guide](../admin-guide/security-check-uploads.md#finding-sla).

### SCA and container: baseline source {#baseline-source}

The `sca` and `container` checks can have two sources, the portal's own scans
and SARIF uploads, and one of them is the baseline. While the portal's own scan
is the baseline, the SARIF findings of that check are the secondary source:
runs give them no state, and the list leaves them out unless `include_secondary`
is `true`. Such a finding has `secondary_source: true`. It may still show the
state it had before the source changed; runs no longer move it. The portal's
own findings of the check are on the project's Vulnerabilities tab.

Once a project's vulnerability verdicts of the check have moved to the
findings layer (`verdict_cutover` on the project) and the portal's own scan is
the baseline, this list shows the portal's findings too: one per package and
vulnerability, judged by the portal's default branch scans. Every finding says
which sources reported it in `observed_by` (`sarif`, `portal`). The rule for
the secondary source then applies per finding: a SARIF finding the portal's
scan also reported is the portal's finding, and only the ones SARIF alone
reported are secondary. Before the move, or while SARIF uploads are the
baseline, the list does not show the portal's findings at all.

<!-- docs-uat: id=security-findings-source-422 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings?source=ci expect=status:422 tier=nightly -->
- The `source` filter keeps the findings a source reported; a value other
  than `sarif` or `portal`, such as `source=ci`, gets 422.

On a check whose verdicts moved, `verdict_cut_over` is `true` and a finding
carries two states. `status` is its lifecycle: resolved when the baseline no
longer reports it, reopened when it comes back. `verdict_status` is the
verdict a person gave, `new` when nobody has, and a status change starts from
it, so `expected_status` names it. Elsewhere `verdict_cut_over` is `false`,
`verdict_status` is null and `status` is the only state. `due_source` says
which deadline `due_on` is: `manual` when the day a person committed to on the
Vulnerabilities tab is not later than the policy's, `sla` otherwise.

`baseline_sources` lists both checks, always in the order `sca`, `container`:
the source in effect (`baseline_source`), the one a Team Admin pinned
(`configured_source`, null for the default rule), and `secondary_total`, the
number of findings folded away whatever the other filters. How the source is
chosen and changed is in
[Baseline source of SCA and container](../admin-guide/security-check-uploads.md#baseline-source).
A finding that a change of the source brought into the workflow has
`source_switched_at`; its SLA starts then.

### Checks that cannot resolve findings {#baseline-key-missing}

`baseline_key_missing_check_types` lists the checks that received uploads but
have no active baseline upload key. Only a baseline run can resolve a finding,
so the findings of these checks stay open until a Team Admin designates a key.
See [Baseline upload keys](../admin-guide/security-check-uploads.md#baseline-keys).

## One finding {#detail}

`GET /v1/projects/{project_id}/findings/{finding_id}` returns the finding,
with the [priority fields](#priority) of the list while they are on, and:

- `occurrences`: the runs that reported it, newest first, at most 50.
  `occurrence_total` counts all of them. Runs that retention removed are not
  listed.
- `units`: the finding's state in each scan target (tool family and
  `scan_target`): `present`, `absent`, or `held` with the hold's reason and id.
- The first and last observation (`first_seen_at`, `last_seen_at`), when it
  entered the workflow (`first_detected_at`), when it was resolved
  (`resolved_at`, with `resolution_context`), and how often it came back
  (`reopened_count`).
- `gate_baseline_source`: the baseline source of the finding's check for `sca`
  and `container`, null for the other checks. With `secondary_source` it says
  which of the two sources the finding belongs to.
- `observations`: for `sca` and `container`, the portal's own scans that
  reported the finding, newest first, at most 50: the scan, its kind, status
  and ref, the package version it matched (`package`, and the version alone
  as `installed_version`) and the fixed version.
  `observation_total` counts all of them. Each one links to the scan's row on
  the Vulnerabilities tab (`vulnerability_finding_id`). Empty for the other
  checks and for a finding only SARIF uploads reported.

A finding of another project gets the same 404 as one that does not exist.

## Changes of one run {#run-changes}

`GET /v1/projects/{project_id}/security-checks/runs/{run_id}/finding-changes`
compares a run with the newest completed run before it that has the same
check, tool family, scan target and ref. `appeared` lists what the run
reported and that run did not, `disappeared` the other way round, worst
severity first, up to `limit` (1 to 100, default 50) each. The totals count
all of them, and `new_total` counts the findings no run had reported before.

When there is no earlier run on the same ref, every finding of the run appears
and `previous_run_id` is null. When the run has not finished processing, or
retention already removed what it or the previous run reported, `comparable`
is `false` with the reason in `not_comparable_reason`.

## Secrets {#secrets}

A secret finding (`secret` is `true`) shows the rule, the location and the
commit only. The portal never stores the matched value, and an occurrence of a
secret carries no message. `no_longer_detected` is `true` once every scan
target that showed the secret no longer does; the credential still has to be
revoked.

## Changing findings {#changes}

A finding's status follows the same workflow as an SCA vulnerability: the
same statuses, the same allowed moves, and the same rules for a reason. Two
things differ.

- No check allows `suppressed`. On the findings layer, an accepted risk is an
  exception with an expiry date, not a suppression. Asking for it gets 422
  with `reason` `invalid_transition`.
- Moving a secret to `fixed` needs `revocation_confirmed: true` and a
  `justification` of at least 10 characters that says how the credential was
  revoked. Without either, the answer is 422 with `reason`
  `revocation_required`. The portal keeps who confirmed it, when, and the note;
  leaving `fixed` clears them.

An SCA or container check whose
[baseline source](../admin-guide/security-check-uploads.md#baseline-source) is
the portal's own scan keeps its uploaded findings as the secondary source.
Their status is not changed here (on a check whose verdicts moved to the
findings layer, only the SARIF findings the portal's scan did not report): a
change gets 409 with the problem type
`security-finding-secondary-source` and `reason` `secondary_source`, a batch
reports that per finding, and asking for a two-person approval of one, or
approving a request opened before the source changed, gets 409 with that
problem type and `reason` `subject_state`. Rejecting such a request still
works.

A write is answered in this order: authentication (401), a body outside its
form (422), findings not enabled (404), the project (404 when you cannot see
it), the finding (404), the role (403), an archived project (409), then the
finding's state (409) and the workflow rules (422). An archived project's
findings cannot be changed.

<!-- docs-uat: id=security-findings-bulk-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/findings:bulk-transition expect=status:401 tier=nightly -->
- Without a token, a change gets 401.

<!-- docs-uat: id=security-findings-bulk-422 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/findings:bulk-transition expect=status:422 tier=nightly -->
- A change without a body gets 422.

Every change writes one audit log entry per changed finding, with the old and
the new values. A request that changes nothing writes none.

### One finding's status {#status}

`PATCH /v1/projects/{project_id}/findings/{finding_id}/status` takes:

| Field | Meaning |
|---|---|
| `status` | The status to move to |
| `justification` | The reason. At least 10 characters for `exploitable`, `not_affected` and `false_positive`, and for a secret's `fixed` |
| `expected_status` | Optional. The status you saw. If the finding has moved since, the answer is 409 with `reason` `status_changed` and `current_status` |
| `revocation_confirmed` | For a secret's `fixed`: the credential is revoked |

The answer is the finding as [One finding](#detail) returns it. Asking for
the status it already has changes nothing and answers 200. A finding outside
the workflow (status null) gets 409 with `reason` `no_status`. A move the
workflow does not allow gets 422 with `allowed_to`, the statuses the finding
can move to.

`fixed` records the resolution time. Moving back to `new`, `analyzing` or
`exploitable` clears it. When a later baseline run still reports a finding a
person marked `fixed`, the finding is reopened as `new` and `reopened_count`
goes up; a secret whose revocation was confirmed stays `fixed`.

A status the organization's gate policy lists in `approval_required_statuses`
is not applied at once. The answer is 202 with a two-person approval request,
and a Team Admin other than the requester applies it by approving the request
in the [approval queue](../user-guide/approvals.md). The approval checks the
workflow rules again against the finding's status at that time. Asking for a
request, here or on `POST /v1/transition-approvals`, needs the Developer role
in the project's group; a role in another group does not count. While the
project is archived, a request is neither opened nor approved (409); it can
still be rejected.

When an upload of the same check is being processed, the change waits for it
for up to 10 seconds in total, also when a batch spans several checks. If it
is still running, the answer is 503 with a `Retry-After` header.

### Many findings at once {#bulk}

`POST /v1/projects/{project_id}/findings:bulk-transition` moves up to 200
findings to one `target_status`. Choose them in one of two ways:

- `finding_ids`: the findings' ids. A repeated id counts once.
- `secret_location`: a secret's `rule_id`, `location_uri` and `ref`. This
  chooses every secret finding of that rule and location that a run on that
  ref reported, so one credential found in several commits is closed at once.

`justification` and `revocation_confirmed` apply to every finding. The answer
has `target_status`, `total`, `succeeded` and `failed`, and lists every chosen
finding in `results` in request order with its own `status_code`, and
`error` and `allowed_to` when it was refused. Findings that pass are changed
together; one refused finding does not stop the others. A `target_status` that
needs two-person approval is refused for the whole request with 409 and
`reason` `approval_required`; ask for those one finding at a time.

### Assignee and ticket {#assignment}

`PATCH /v1/projects/{project_id}/findings/{finding_id}/assignment` sets any of
`assignee_user_id`, `ticket_url` and `ticket_key`. A field you leave out stays
as it is, and `null` clears it. The assignee has to be an active member of the
group the project belongs to at the time of the change; anyone else gets 422
with `reason` `assignee_not_assignable`. A `ticket_url` has to be an `http` or
`https` address without a user name or password (422 `invalid_ticket_url`),
and a `ticket_key` may not contain control characters (422
`invalid_ticket_key`).
A new ticket clears the last ticket check.

`POST /v1/projects/{project_id}/findings/{finding_id}/ticket-status/refresh`
asks the issue tracker for the ticket's status, with the same tracker
credentials and outbound address checks as
[SCA tickets](../admin-guide/ticket-integration.md). A finding without a
ticket gets 422 with `reason` `no_ticket`. A failed check is reported in
`ticket_check_error` and keeps the last known status. If the ticket was
changed while the tracker answered, the answer is 409 with `reason`
`ticket_changed` and nothing is written.

### Rate limits {#rate-limits}

Status, bulk and assignment changes, hold decisions and scan target
retirements, asking for and revoking exceptions, the requests and decisions
on `/v1/transition-approvals`, and changes of the
[baseline source](../admin-guide/security-check-uploads.md#baseline-source)
draw on one budget per user set by `SECURITY_FINDING_MUTATION_RATE_LIMIT`
(default `30/minute`), whichever findings, project or check they name. Ticket
checks of security findings and of SCA findings
share one budget, `TICKET_STATUS_REFRESH_RATE_LIMIT`. Above the limit, the
answer is 429.

## Holds and scan targets {#holds}

Some resolutions are not recorded on their own. When a baseline run would
resolve many findings at once, when the tool's version changed, when the
run's rule list does not say whether a rule was checked, or when a scan target
stopped being scanned, the portal holds those resolutions for a person. A hold
is one batch: the resolutions one baseline run would have made in one scan
target (a tool family and scan target pair), with the reason. The findings
stay open while they are held.

### Listing holds {#holds-list}

`GET /v1/projects/{project_id}/security-checks/{check_type}/holds` returns the
check's holds, newest first, and the cursor of the next page. It needs the
Viewer role.

| Parameter | Values | Keeps |
|---|---|---|
| `status` | `open`, `released`, `dismissed` | Holds in this status. Repeatable; every status when absent |
| `limit` | 1 to 200, default 50 | |
| `cursor` | `next_cursor` of the previous page | |

Each hold has its scan target (`unit`), the run whose resolutions it holds
(`run_id`, `run_received_at`), `reason`, `finding_count` (when it opened),
`held_count` (now), `pending_approval_id` when a two-person release request
is waiting, and `designator_known` (see below).

<!-- docs-uat: id=security-findings-holds-401 kind=api url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds expect=status:401 tier=nightly -->
- Without a token, the list gets 401.

<!-- docs-uat: id=security-findings-holds-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds expect=status:404 tier=nightly -->
- For a project you cannot see, the answer is 404.

### Releasing and dismissing {#holds-decide}

`POST .../holds:release` records the held resolutions, and
`POST .../holds:dismiss` keeps the findings open. Both take up to 50
`hold_ids` and a `justification` of at least 10 characters (blanks at
either end do not count), need the Group
Admin role, and answer every hold in request order with its own
`status_code`, `error` and `hold_status`, as the bulk status change does.

A release resolves each held finding as the run that opened the hold would
have: at that run's receipt time (`run_received_at`), not at the time of the
release, and with a `resolution_context` that names the hold reason
(`drop_hold`, `tool_version_changed`, `rules_listing_hold`,
`unit_retired_hold` or `initial_calc`). A retired scan target's hold is the
exception: its run is the last one that still reported the findings, so they
resolve at the time of the release, and `unit_retired_hold` resolutions are
left out of mean time to remediate. A finding that another active scan
target of the check still reports leaves the hold without resolving. A
finding a person closed keeps its status and gets the resolution time only.
If a later baseline run reports a released finding again, it reopens as
usual.

A dismissal puts the held findings back as reported in their scan target. They
stay open, and the next baseline run of that target judges them again.

Who may release (upload contract 4.5): not the person who designated the
baseline upload key behind the hold's run, and not the person who made that
key (`error` `baseline_key_holder`, 403). When the designation no longer says
who designated it, because the key was removed with its designation or the
account was deleted, only a super admin who did not make the key may release
(`designator_unknown`, 403). A hold of the portal's own scan has no key: the
person who asked for the scan, recorded on the portal's run when the run is
stored, takes the designator's place (`baseline_key_holder`, 403, a super
admin too). The record has no link to the account or the scan, so it holds
after retention deletes the scan and after the account is removed. A
scheduled scan's requester is the schedule's last editor (its creator when
nobody has edited it since). A scan a webhook started excludes nobody (its
metadata keeps the pushing account as `vcs_sender`, for reading only), and
a portal run stored before the portal kept who started its scan is treated
as an unknown designator (`designator_unknown`). For such a hold,
`designator_known` in the list says whether the starter was recorded. The
person who retired a scan target by hand does
not release the hold that retirement opened (`target_retirer`, 403; on
`/v1/transition-approvals` the decision gets 403 with `reason`
`self_decision` and the problem type `security-finding-hold-target-retirer`). Dismissing has no such limit, because it
resolves nothing.

The other answers per hold are 404 `not_found` (not a hold of this project's
check) and, after the 403s, 409 with one of these `error` values:

| `error` | Meaning |
|---|---|
| `hold_closed` | The hold was released or dismissed already |
| `secondary_source` | The hold belongs to the secondary source: a SARIF upload's hold while the check takes its baseline from the portal's own scan, or a hold of the portal's own scan on a check that SARIF uploads judge. It is not released (dismissing still works, and a release request gets 409 with the problem type `security-finding-secondary-source`) |
| `approval_required` | The gate policy lists `fixed` in `approval_required_statuses`. Ask for the release on `POST /v1/transition-approvals` with `hold_id` and `target_status` `fixed`; approving it records the release |
| `findings_have_open_requests` | Every finding in the hold has a status request of its own waiting (`skipped_finding_ids`) |

A finding with its own waiting status request stays in the hold while the
others are released, and the hold stays open with it (`skipped_finding_ids`,
`hold_status` `open`). Release it again once that request is decided. An
approved release request follows the same rule; when it would release nothing,
approving it gets 409 `subject_state` and the request stays open.

When a hold closes in any other way (a dismissal, a direct release, a baseline
run that reports its findings again, or retention), a release request still
waiting on it is closed as rejected, with no decider and a note that says why.

<!-- docs-uat: id=security-findings-holds-release-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds:release expect=status:401 tier=nightly -->
- Without a token, a release gets 401.

<!-- docs-uat: id=security-findings-holds-release-422 kind=api method=POST auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/holds:release expect=status:422 tier=nightly -->
- A release without a body gets 422.

### Retiring a scan target {#targets-retire}

`POST .../targets/retire` retires scan targets of the check now, instead of
waiting `SECURITY_CHECK_TARGET_RETIRE_DAYS` without a baseline run. It takes
up to 50 `unit_ids` (`unit_id` in a finding's `units`, or a hold's `unit`) and
a `reason` of 10 to 500 characters, and needs the Team Admin role. Retiring
resolves nothing: findings that only the retired targets still report are
held with reason `unit_retired`, for another Team Admin to release or
dismiss. A
later baseline run of a target brings it back. A target that is not in this
check gets 404, and one that is already retired gets 409 with `reason`
`unit_retired`; either way nothing is retired.

A retirement hold that was dismissed is not opened again on the same
evidence: if the target comes back without a newer baseline run and is
retired again, its findings stay open in the retired target.

<!-- docs-uat: id=security-findings-targets-retire-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/security-checks/sast/targets/retire expect=status:401 tier=nightly -->
- Without a token, a retirement gets 401.

### Order, locks and audit {#holds-order}

The writes answer in this order: authentication (401), a body outside its
form (422), findings not enabled (404), the project (404), the role (403), an
archived project (409), then each hold or target. Like the finding changes,
they wait for an upload of the same check for up to 10 seconds and then
answer 503 with `Retry-After`. Every released finding, every hold decision,
every retired target and every request closed with its hold writes one audit
log entry, under the person who acted (with no person when an upload or
retention closed the hold).

## Exceptions {#exceptions}

An exception accepts the risk of findings until a date, with a reason and a
second person. It does not change a finding's `status`: while it applies, the
finding reads as `suppressed` in `effective_status`, and when it ends the
finding reads as its own status again. That is why no gate lets a person set
`suppressed` directly.

| `scope_kind` | Covers | Fields |
|---|---|---|
| `finding` | One finding | `security_finding_id`. The gate is the finding's |
| `project_rule` | Every finding of one rule of one gate in the project | `check_type`, `rule_id` |
| `path_pattern` | Every finding whose location matches the pattern, in every gate or one | `path_pattern`; optionally `check_type`, and `rule_id` with it |
| `group_rule` | Every finding of one rule of one gate in every project of the group and, while `GROUP_CASCADE_ENABLED` is on, of the groups below it | `check_type`, `rule_id`, asked on the group |

A path pattern is a glob over the finding's `location_uri`: `*` is any run of
characters within one directory, `?` one character within a directory, `**`
any run of characters across directories, and `**/` also matches no directory
(`src/**/test_*.py` covers `src/test_a.py`). The whole location has to match,
and a newline in a location is an ordinary character. The first directory or
file name of a pattern has to be written out without wildcards: `tests/**`
is accepted, `**/tests/*` and `*` are refused with 422 and `reason`
`path_pattern_too_wide`. A pattern holds at most 16 wildcard characters
(`*` and `?`); more gets 422 with `reason` `path_pattern_too_complex`. A
finding without a location is never covered by a pattern.

When several approved exceptions cover a finding, it records the narrowest:
`finding`, then `project_rule`, `path_pattern` and `group_rule`, and among
exceptions of one scope the one that lasts longest. When that one ends, the
finding moves to the next.

### Asking for one {#exceptions-request}

`POST /v1/projects/{project_id}/finding-exceptions` asks for one of the first
three scopes, `POST /v1/groups/{group_id}/finding-exceptions` for a group rule.
Both take:

| Field | Meaning |
|---|---|
| `justification` | Why the risk is accepted, 10 to 4000 characters |
| `decision_kind` | `accept`, or `compensating_control` when another control mitigates it |
| `expires_on` | The last day it applies (UTC). After today and at most `SECURITY_FINDING_EXCEPTION_MAX_DAYS` days ahead (default 180) |
| `pauses_sla` | Optional, default `false`. `true`: while approved, the covered findings' remediation clock stands still. Pausing the SLA is an explicit choice of the requester, visible to the approver |
| `approval_target_user_id` | Optional. A Team Admin you ask to approve it |

The answer is 201 with the exception in `requested` and `approval_id`, the
two-person approval request the same call opened. A Team Admin of the group
other than the requester approves or rejects it in the
[approval queue](../user-guide/approvals.md); a rejection needs a reason.
Approving records the exception on every finding it covers at once, and an
upload records it on the findings it brings later.

Who may ask: a Developer of the project's group for one finding. A wider
scope (`project_rule`, `path_pattern`, `group_rule`) is asked for by a Group
Admin, so two Team Admins agree to it; a Developer gets 403 with `reason`
`wide_scope_needs_group_admin`. The named approver has to be someone who can
decide (422 `approval_target_ineligible`), and not you (422
`approval_target_is_requester`).

The answers, in order: authentication (401), a body outside its form (422),
findings not enabled (404), the project or group (404 when you cannot see it),
your role (403), the finding (404), the scope's grade (403), an archived
project (409), fields the scope does not take (422 `scope_fields`) or a
pattern no scope accepts, the expiry date (422 `expiry_not_after_today` or
`expiry_beyond_cap`, with `latest_allowed`), the approver, and an exception of
the same scope that is already requested or approved (409 `exception_exists`,
with its `exception_id`).

<!-- docs-uat: id=finding-exceptions-401 kind=api method=POST url=/v1/projects/00000000-0000-0000-0000-000000000000/finding-exceptions expect=status:401 tier=nightly -->
- Without a token, asking gets 401.

<!-- docs-uat: id=finding-exceptions-404 kind=api auth=admin url=/v1/projects/00000000-0000-0000-0000-000000000000/finding-exceptions expect=status:404 tier=nightly -->
- For a project you cannot see, the answer is 404.

An SCA or container check whose baseline is the portal's own scan treats
uploads as the [secondary source](../admin-guide/security-check-uploads.md#baseline-source):
their findings have no state, so they take no exception (on a check whose
verdicts moved to the findings layer, only the SARIF findings the portal's
scan did not report; the portal's findings take exceptions, and a pausing one
pauses their SLA). Asking for an
exception of one such finding gets 409 with `reason` `secondary_source` and
the problem type `finding-exception-secondary-source`, after the project, role
and archive answers; approving a request whose check became the secondary
source meanwhile gets 409 with the same problem type. A wider scope is
accepted and records nothing on that check's findings until the check's
uploads are the baseline again, at which point it is recorded at once.

When `SECURITY_FINDING_EXCEPTION_MAX_DAYS` is lowered while a request waits, a
request that no longer fits, counted from the day it was asked for, cannot be
approved (409); it can still be rejected. An exception of an archived project
is neither asked for nor approved.

### Reading them {#exceptions-read}

`GET /v1/projects/{project_id}/finding-exceptions` lists the project's
exceptions and the group rules of its group and the groups above it, newest
first, with `inherited: true` on the group rules. `GET
/v1/groups/{group_id}/finding-exceptions` lists the group rules of the group
and of the groups above it. Both take `status` (repeatable; `requested`, `approved`, `rejected`, `expired` or `revoked`), `limit` (1 to
100, default 50) and `cursor`; the project list also takes `security_finding_id`
to read the exceptions of one finding only. `covered_finding_count` counts the findings
that record the exception now, in the project for the project list. An exception
of one finding also carries `subject_ref` (the advisory id of a package
finding, the rule id of any other), `subject_package_purl` and
`subject_location`, so a screen can name it without a second read; they are
null for the wider scopes. Reading needs the Viewer role.

A vulnerability of the SCA API (`GET /v1/vulnerability_findings/{finding_id}`)
carries `security_finding_id`, the finding an exception request names. It is
null while the row is not paired with a finding yet, and while its finding is one
only the portal's own scan has seen under uploads as the baseline source (the
findings API has no such finding to ask about).

### Revoking one {#exceptions-revoke}

`POST .../finding-exceptions/{exception_id}/revoke` with a `reason` ends an
approved exception before its day. A Team Admin of the group or the person
who asked for it may revoke it; anyone else gets 403. An exception that is not
approved gets 409 with `reason` `not_approved`, and so does an archived
project's. A group rule is revoked through its group. The findings it covered
move to the next exception that covers them, or to none.

Revoking waits for an upload of the same check for up to 10 seconds in total,
like a status change; if it is still running, the answer is 503 with a
`Retry-After` header. So does an approval, and so does a request that
PostgreSQL chose to fail to resolve a lock conflict with another change. An
exception that spans several checks or projects takes the lock of each of them,
in a fixed order, before it touches the project.

### Expiry {#exceptions-expiry}

An exception applies through its `expires_on`. A daily task (02:55 UTC, on the
security check worker) moves every approved exception whose day has passed to
`expired`, takes it off the findings that recorded it, and sends an in-app
notification to the group's Team Admins and to the requester and the
approver while they can still see the project or group.
Between the end of the day and the task, an upload no longer records it on new
findings.

Exceptions are never deleted; their record stays with the project or group.
Asking, deciding and revoking each write an audit log entry for the
exception, and every finding whose recorded exception changes gets its own
entry, whether a person, an upload or the expiry task changed it.
