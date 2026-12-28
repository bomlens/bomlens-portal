---
id: posture-snapshots
title: Daily posture snapshots
description: Record each project's maturity, gate states and finding counts once a day, so later metrics have a history to read. The switch, what a row holds, retention, and what happens on archive and group delete.
sidebar_label: Daily posture snapshots
---

# Daily posture snapshots

The DevSecOps dashboard shows a project's posture as of now. Its inputs do not
last: run rows, scans and finding occurrences go with retention, and a
person's decision on a finding replaces the one before it. A trend that is
computed later from those inputs changes as they go.

`POSTURE_SNAPSHOTS_ENABLED` records the posture of every live project once per
UTC day in the table `posture_daily_snapshots`. A history starts on the day
it is first on (the day you upgrade to 0.31.1, or the day you turn it back on):
days before that cannot be filled in. No screen reads the rows yet.

:::note Audience
`super_admin` running the portal, with access to `.env` (or the Helm values)
and to the database.
:::

## The switch {#enable}

On by default since 0.31.1. To switch it off, set it, then create the backend,
the workers and the beat again (`docker-compose restart` does not re-read
`.env`; see
[Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)):

```bash
POSTURE_SNAPSHOTS_ENABLED=false
```

On Helm, set `env.postureSnapshots: false`. Only `true`, `1`, `yes` or `on`
count as on; any other value switches it off.

The beat task `trustedoss.posture_snapshot` runs hourly at :48 UTC and is in
the default schedule. While the setting is off the task returns before it
reads anything and writes no row. Turning it off later stops new rows and
keeps the existing ones.

### What still runs while it is off {#while-off}

Two writes do not follow the setting, so that rows recorded while it was on
stay correct after it is turned off:

- deleting a group sets `project_deleted_at` on its projects' rows;
- the retention task removes rows past the retention.

On a portal where the setting was never on the table is empty and neither
does anything you can see: the group delete runs one more `UPDATE` on the
table's primary key that changes no row, the retention task deletes nothing,
neither writes an audit entry, and no response or API description changes.

## What a row holds {#row}

One row per project and UTC day (`day`, `project_id`):

| Column | What it is |
|---|---|
| `day` | The UTC date of `measured_at`. |
| `group_id` | The project's group when it was measured. |
| `measured_at` | When the values were read. |
| `state` | `measured`, or `failed` when the measurement raised an error. |
| `maturity_level` | The level the dashboard shows. |
| `check_states` | The state of each gate (`covered`, `stale`, `failed`, `never`, `not_applicable`), as in the dashboard matrix. |
| `open_counts` | Open findings by gate and severity: `{"sast": {"high": 2}}`. |
| `overdue_counts` | Findings the findings list shows with `sla=overdue`. |
| `held_counts` | Findings the list shows with `held=true`. |
| `exception_counts` | Findings the list shows with `excepted=true`. |
| `catalog_version`, `schema_version` | The maturity catalog version and the shape of the JSON columns. |
| `project_deleted_at` | Set when the project was deleted with its group. |

The values come from the functions the dashboard
(`GET /v1/dashboard/devsecops`) and the findings list
(`GET /v1/projects/{id}/findings`) use, so a row equals what those two showed
at `measured_at`. The counts cover the findings the list shows by default: the
portal's own unjudged rows and the secondary source are left out, as on the
list. A gate and severity with no finding is left out of the object, so a
`measured` row with `{}` means zero. A `failed` row has no values at all
(every value column is NULL).

The table has no name, path or person in it.

## Once a day {#once-a-day}

- The first `measured` row of a day stays. A later run that day does not read
  the project again.
- When reading a project fails, its row is `failed` and the next hourly run
  reads it again. The first success of the day replaces the `failed` row,
  also when another run wrote that row while this one was reading. A
  failure never replaces a success.
- A day is written only on that day. A day the beat did not run, or ran with
  the setting off, stays without a row, and a day that ended `failed` stays
  `failed`.
- One run stops after 30 minutes and leaves the remaining projects to the
  next hour's run.

## Archive and delete {#archive-delete}

- An archived project gets no row from the run after it was archived. Its
  earlier rows stay. A restored project gets rows again from the next run;
  the days in between stay empty.
- Deleting a group removes its archived projects. Their snapshot rows are not
  removed: the delete sets `project_deleted_at` on them in the same
  transaction, so the organisation's past figures do not change.
- A run that is reading a project while it is archived holds the project row
  until it has written. The archive waits for that row, and a later group
  delete marks it. Once an archive has committed, no row is written for the
  project.
- The counts of a row are read at the UTC day of `measured_at`: a run that
  starts at 23:59:59 compares due dates and exception expiry with that day,
  not the next. Maturity, gate states and counts come from one consistent
  read, so a scan that lands during the measurement is either in all of them
  or in none.

## Retention {#retention}

`POSTURE_SNAPSHOT_RETENTION_DAYS` (default `1095`, three years) is how long a
row is kept. The daily task `trustedoss.posture_snapshot_retention` (04:30 UTC)
removes rows whose `day` is older than that. The minimum is 400 days, so a
yearly comparison always has its earlier year; a lower value, `0` included,
uses the default, and a value above 3650 is capped at 3650. The retention task
runs whatever `POSTURE_SNAPSHOTS_ENABLED` says, so rows written while it was on
still leave on time.

On Helm, set `env.postureSnapshotRetentionDays`.

## Check that it runs {#check}

After the first run at :48, every live project has a row for today:

```bash
docker-compose exec postgres psql -U trustedoss -d trustedoss -c \
  "SELECT state, count(*) FROM posture_daily_snapshots WHERE day = (now() AT TIME ZONE 'UTC')::date GROUP BY state;"
```

The log line `posture_snapshot.sweep_done` of `worker-default` (`docker-compose logs worker-default | grep posture_snapshot.sweep_done`) gives the counts of each run:
`measured` and `failed` (rows this run left in that state), `skipped`
(archived or deleted while the run listed it), `kept` (the day was already
`measured` by another run, so nothing changed), `unchanged` (the reading
failed and the day was already `failed`, so the row stays as it was),
`remaining` (left for the next
run) and `unrecorded` (a failure whose `failed` row could not be written
either). A project that fails is logged with
`posture_snapshot.measure_failed` and its id.

## Size {#size}

A row is about 1.1 KB. With 10,000 projects the table grows by 10,000 rows
(about 11 MB) a day and holds about 11 million rows (about 12 GB) at the
default retention.

Measured with `tests/load/posture_snapshot_load.py` on a laptop database
(PostgreSQL 17, 128 MB shared buffers):

| What | Time |
|---|---|
| Reading one project (60 findings) | 12 ms on average |
| Writing 10,000 rows, one transaction each | 29 seconds |
| One project, 90 days | 2 ms (primary key) |
| 500 projects, 90 days, open findings by gate and severity | 0.7 seconds (primary key) |
| 10,000 projects, 90 days (900,000 rows), the same totals | 4.8 seconds (`day` index) |
| 10,000 projects, one day | 0.15 seconds (`day` index) |
| Retention of one day (10,000 rows) | 1.4 seconds |

So one run over 10,000 projects takes about three minutes, well inside its
30-minute budget.
