---
id: finding-history
title: Finding history
description: The record of when each security check finding opened and closed and whether it met its remediation deadline, the switch that writes it, what it starts from and how long it is kept.
sidebar_label: Finding history
---

# Finding history

The finding history records, for each security check finding, every period
in which it was open: when it opened, when it closed and how, and whether it
met its remediation deadline. The time to remediate, the SLA compliance ratio
and the other remediation measures are computed from it. This release writes
the record only; nothing on the screens reads it yet.

:::note Audience
Super admins and operators of a deployment. Familiarity with `.env` editing
and recreating the backend services.
:::

## The switch {#switch}

`FINDING_HISTORY_ENABLED` turns the record on. It is on by default since
0.31.1, and only `true`, `1`, `yes` or `on` count as on. Set it to `false` to
switch it off.

- While it is off, no scan, person or task adds a row or records a change of
  a finding. Two tasks keep running on rows already written: a group delete
  still marks the rows of its projects, and the retention still removes old
  rows. A record that was never turned on has no rows, so nothing changes.
- While it is on, a row is written in the same transaction as the change of
  the finding, so a finding change and its history are saved together or not
  at all.

<!-- docs-uat: id=finding-history-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env (this is the default; set false to switch it off)
FINDING_HISTORY_ENABLED=true
FINDING_HISTORY_RETENTION_DAYS=1095
```

Set it the same way on the backend, the workers and beat (the Compose files
and the Helm chart pass it to all of them), then recreate those services (see
[Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)).

### Check that it runs {#check}

The seeding task runs hourly at minute 50. After it, its log line shows how
many episodes it opened, and a table count confirms the rows:

<!-- docs-uat: id=finding-history-seed-check kind=shell ctx=host tier=manual waiver=reads-a-live-worker-log-and-table -->
```bash
docker-compose logs worker-default | grep finding_episode_seed_done
docker-compose exec postgres psql -U trustedoss -d trustedoss -c \
  "SELECT count(*) FROM security_finding_episodes;"
```

With the switch off the same task logs `finding_episode_seed_skipped` and the
count stays at zero.

## What the record starts from {#starting-point}

The record is not rebuilt from the past. When the switch is turned on, the
hourly `trustedoss.finding_episode_seed` task (at minute 50) opens an episode
for every finding that is open at that moment, in a project that is not
archived. Findings that were already closed have no history. Such an episode
is marked `seeded` and opens at the time of the seeding. The time to
remediate is measured from:

- the finding's remediation clock start (`sla_started_at`), or for a check
  other than SCA and container, its first detection when it has none;
- nothing (unknown) when the finding had already been resolved and reopened
  before, because the start of its current period is not known.

An SCA or container finding without a remediation clock start (one only a
pull request scan has seen) gets no episode.

Later runs of the same task catch up with what changed while the switch was
off, for example after it was turned off and on again or a project was
restored:

- An episode still open for a finding that is no longer open, or no longer
  exists, is closed as `closed_unrecorded` at the time of the run. Its close
  time is not the real one, so the remediation measures leave it out. A scan
  that reports the finding again first closes it the same way.
- A finding that opened while the switch was off and already has episodes
  gets a new one. If its last episode was a close by a person or by a
  baseline source switch, that close is marked reversed and the new episode
  keeps its start; otherwise the start is unknown. Its original start is never
  used again.

A new episode never opens before the close of the one before it. When no
episode is left to close and every open finding already has an episode, the
run sees this in one query and stops; an episode it could not close because
another change held the finding is left for the next run, not taken as done.
Changes made while the switch was off are not recorded otherwise.

## When an episode opens and closes {#episodes}

| Event | Effect on the record |
|---|---|
| A scan reports a finding for the first time | An episode opens, measured from the remediation clock start. |
| A scan no longer reports it | The episode closes as `fixed_by_scan`. |
| A scan reports it again | A new episode opens, measured from that scan. |
| A person sets it to `fixed` | The episode closes as `fixed_by_person`. |
| A person closes it otherwise (`not_affected`, `false_positive`, and `suppressed` outside SCA and container) | The episode closes as `closed_by_person`. |
| A person reopens a finding they had closed | The closed episode is marked reversed and left out of the remediation time; a new episode opens with the same start (`reversed_by_person`). |
| A scan still reports a finding a person set to `fixed` | The finding reopens; as above, the person's close is marked reversed and the new episode keeps the start. |
| A scan stops or starts reporting a finding a person closed otherwise | Nothing. |
| A baseline source switch closes a finding | The episode closes as `closed_by_config`, which the remediation time leaves out. |
| A baseline source switch reopens a finding it had closed | The close is marked reversed; a new episode opens with the same start (`reversed_by_config`). |
| A resolution held for a tool version change or a large drop is released | The episode closes with the time of the run that resolved it; the record notes when it was written. |
| Moving between open statuses (`new`, `analyzing`, `exploitable`) | Nothing. |

A new episode never opens before the close it follows, even when the scan
that reopens the finding was received before a person closed it.

The remediation measures count only `fixed_by_scan` and `fixed_by_person`
episodes that are not reversed.

A closed episode is kept as it was recorded: the database refuses any change
to it except marking it reversed or its project deleted, each once. How an
episode opened (its finding, number, opening time, cause, measuring start and
paused days at opening) never changes, open or closed. An episode never
closes before it opened, and only a close by a person or by a baseline source
switch can be marked reversed, not before it closed. The retention can still
remove a row.

On SCA and container findings, `suppressed` stays open until a scan resolves
the finding, as it does for the remediation clock.

Days for which an exception paused the remediation clock are counted per
episode.

## Deadline outcomes {#deadline-outcomes}

Each episode also gets at most one deadline outcome, written once when it is
known and never changed: the database refuses any change to it. An outcome is
fixed by the deadline in force when that deadline passed. A change that lands
after it (an exception approved, more SLA days, another severity, a baseline
source switch) does not move it: before such a change clears a deadline
that has already passed or moves it earlier or later, the same transaction writes `missed` on the
deadline still in force. When that outcome cannot be written, the refresh of
that project and check fails and the deadline stays as it was until a later
run records it.

| Outcome | When |
|---|---|
| `met` | The finding was fixed (by a scan or a person's `fixed`) on or before its deadline's last day. A resolution held for a person and released later counts by the time of the run that resolved it. |
| `missed` | The deadline passed while the episode was open, or it closed after the deadline in any way. |
| `closed_by_person` | A person closed it otherwise (`not_affected`, `false_positive`, ...) on or before the deadline. This is never counted as `met`. |
| `paused` | It closed while an exception paused the remediation clock, and the pause started on or before the deadline. A pause that starts after the deadline does not take it back. |

The hourly `trustedoss.security_finding_sla_refresh` task (at minute 5)
refreshes the deadlines and then writes `missed` for each open episode whose
deadline passed. It judges only deadlines the same run refreshed: a project
and check the run left busy or failed is left out, and a later run that
refreshes it judges it. The others are judged as usual. A changed policy (SLA
days, a severity) therefore takes effect for a project and check at the first
refresh of it after the change.

The judging leaves out an episode whose clock a pause stopped in time, and a
finding that waits for a held resolution: a scan target holds a resolution
for a person and no target still shows the finding (a target where it is
absent does not count as showing it). Such a finding is judged when the hold
is released (by the time of the run that resolved it) or, when the hold is
dismissed, by the next run. If its deadline passes and is then cleared or moved
(earlier or later) while it waits, the episode keeps the deadline that passed (only the first
time), and the release or dismissal is judged on that deadline. A close writes
its outcome in the same transaction as the close.

No outcome is written for a finding without a deadline (a severity without a
remediation window, or a finding the remediation clock does not track) unless
its chain has one (below), for a close by a baseline source switch
(`closed_by_config`), for a close the record did not see (`closed_unrecorded`),
or for a resolution the remediation time leaves out (`initial_calc`,
`unit_retired_hold`, `superseded`, `advisory_withdrawn`,
`identification_review`).

An episode that opened as a recurrence or by the seeding when its deadline had
already passed is `missed` with the mark `overdue_at_start`: no time to fix it
was given, so the ratio leaves it out and shows it as a count.

A reopening that carries the start of the episode before it (a person or a
scan taking back a close, a person reopening a scan's fix, a baseline source
switch back) continues that episode, and the two count as one deadline, the
first one:

- the reopened episode is judged against the deadline of the earliest episode
  of the chain, whatever the finding's own deadline is now, and is never
  `overdue_at_start`. For a baseline source switch's close, that deadline is
  the one in force when the switch closed the finding, also when an exception
  paused the finding after that deadline had passed;
- when that deadline has already passed, the reopening is `missed` on the day
  it reopens;
- when an earlier episode of the chain is already `missed`, that outcome
  stands and the later episodes get none;
- an earlier `met`, `closed_by_person` or `paused` stays as written, but the
  measures leave it out and judge the later episode instead.

So setting a finding to `fixed` and reopening it, or switching the baseline
source away and back, cannot avoid a missed deadline. The SLA compliance ratio
is `met / (met + missed)` by the day an outcome was written; `closed_by_person`,
`paused`, `overdue_at_start`, the outcomes left out by a reopening and the
episodes waiting for a held resolution are shown beside it as counts.

## Projects and groups {#projects}

Archiving a project keeps its rows, and the seeding leaves archived projects
alone. The deadlines of an archived project are not judged; after it is
restored, the next hourly run writes the deadlines that passed meanwhile as
`missed`, on that day. Deleting a group keeps the rows of its projects and marks each with the
time of the deletion; the measures can then leave them out.

## Retention {#retention}

`FINDING_HISTORY_RETENTION_DAYS` (default 1095, three years) sets how long a
closed episode is kept, counted from when its closing was recorded. The value
must be at least 400 and at most 3650. A lower value or one that is not a
whole number uses the default, and a higher value is limited to 3650 (a
warning is logged).

The daily `trustedoss.finding_episode_retention` task (04:35 UTC) removes:

- closed episodes recorded before the retention;
- open episodes of a deleted project, once the deletion is older than the
  retention.

An episode's deadline outcome is removed with the episode and never alone.
The task removes a finding's episodes together, in one transaction, so a run
that stops partway never leaves part of a chain. An episode that a later
reopening continues (see
[deadline outcomes](#deadline-outcomes)) stays until every episode of that
chain is past the retention, so a `missed` outcome is never removed while the
deadline it decided can still be judged again. An open episode of a live
project is never removed. The task runs whether the
switch is on or off, so rows written while it was on still age out after it is
turned off.

## Cost {#cost}

Each opening and each closing of a finding adds statements to the transaction
that changes the finding. Measured on one scan that resolved 10,000 findings
at once (the median of three runs, each on a new database), its processing
took 3.3 seconds with the switch off, the same as before this release, and 3.9
seconds with it on. A row takes about 400 bytes with its indexes, so a million
episodes take about 400 MB.

## See also

- [Security check uploads](./security-check-uploads.md)
- [Environment variables](../reference/env-variables.md)
- [Data retention](./data-retention.md)
