---
id: finding-history
title: Finding history
description: The record of when each security check finding opened and closed, the switch that writes it, what it starts from and how long it is kept.
sidebar_label: Finding history
---

# Finding history

The finding history records, for each security check finding, every period
in which it was open: when it opened, when it closed and how. The time to
remediate and the other remediation measures are computed from it. This
release writes the record only; nothing on the screens reads it yet.

:::note Audience
Super admins and operators of a deployment. Familiarity with `.env` editing
and recreating the backend services.
:::

## The switch {#switch}

`FINDING_HISTORY_ENABLED` turns the record on. It is off by default, and only
`true`, `1`, `yes` or `on` turn it on. The 0.31.1 release turns it on.

- While it is off, nothing is written: no scan, person or task adds or changes
  a row.
- While it is on, a row is written in the same transaction as the change of
  the finding, so a finding change and its history are saved together or not
  at all.

<!-- docs-uat: id=finding-history-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env
FINDING_HISTORY_ENABLED=true
FINDING_HISTORY_RETENTION_DAYS=1095
```

Set it the same way on the backend, the workers and beat (the Compose files
and the Helm chart pass it to all of them), then recreate those services.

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

Later runs of the same task find what opened while the switch was off, for
example after it was turned off and on again or a project was restored, and
otherwise do nothing. Changes made while the switch was off are not recorded.

## When an episode opens and closes {#episodes}

| Event | Effect on the record |
|---|---|
| A scan reports a finding for the first time | An episode opens, measured from the remediation clock start. |
| A scan no longer reports it | The episode closes as `fixed_by_scan`. |
| A scan reports it again | A new episode opens, measured from that scan. |
| A person sets it to `fixed` | The episode closes as `fixed_by_person`. |
| A person closes it otherwise (`not_affected`, `false_positive`, and `suppressed` outside SCA and container) | The episode closes as `closed_by_person`. |
| A person reopens a finding they had closed | The closed episode is marked reversed and left out of the remediation time; a new episode opens with the same start. |
| A scan stops or starts reporting a finding a person closed | Nothing. |
| A resolution held for a tool version change or a large drop is released | The episode closes with the time of the run that resolved it; the record notes when it was written. |
| Moving between open statuses (`new`, `analyzing`, `exploitable`) | Nothing. |

On SCA and container findings, `suppressed` stays open until a scan resolves
the finding, as it does for the remediation clock.

Days for which an exception paused the remediation clock are counted per
episode.

## Projects and groups {#projects}

Archiving a project keeps its rows, and the seeding leaves archived projects
alone. Deleting a group keeps the rows of its projects and marks each with the
time of the deletion; the measures can then leave them out.

## Retention {#retention}

`FINDING_HISTORY_RETENTION_DAYS` (default 1095, three years) sets how long a
closed episode is kept, counted from when its closing was recorded. The value
must be at least 400 and at most 3650; a lower value or one that is not a
whole number uses the default.

The daily `trustedoss.finding_episode_retention` task (04:30 UTC) removes:

- closed episodes recorded before the retention;
- open episodes of a deleted project, once the deletion is older than the
  retention.

An open episode of a live project is never removed. The task runs whether the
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
