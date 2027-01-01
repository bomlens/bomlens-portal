---
id: data-retention
title: Data retention
description: How the portal bounds the growth of refresh tokens, password-reset tokens, notifications, webhook deliveries, report downloads, and the audit log, what gets deleted, what does not, and why the audit log stays a manual purge.
sidebar_label: Data retention
---

# Data retention

[Scan retention](./scan-retention.md) bounds the `scans` table and its findings. This page covers the operational tables that are cleaned by a daily sweep and the one that is not: `refresh_tokens`, `password_reset_tokens`, `notifications`, `webhook_deliveries`, `report_downloads`, `commit_status_pendings`, `task_runs`, `gate_verdicts`, `deployment_records`, `posture_daily_snapshots` and `audit_logs`. The last, `audit_logs`, gets no automatic deletion, on purpose; see [Audit log retention: why this one stays manual](#audit-log-retention-why-this-one-stays-manual).

:::note Audience
`super_admin` operating a portal that has been running long enough for these tables to matter. Familiarity with `.env` editing and [recreating containers](../installation/docker-compose.md#apply-env-changes).
:::

## What each table deletes and keeps

| Table | Deletes | Keeps | Cadence |
|---|---|---|---|
| `refresh_tokens` | Rows past `expires_at + REFRESH_TOKEN_RETENTION_GRACE_DAYS` (default 1 day past the 7-day TTL). | Every live and recently-expired token; a rotated or revoked row survives until its original expiry (signing a user out everywhere deletes the account's rows at once), so [reuse detection](../reference/env-variables.md#authentication) still has the row to compare against. | Daily, 03:15 UTC |
| `password_reset_tokens` | Rows past `expires_at + PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS` (default 1 day past the 1-hour TTL). | Every unexpired token, used or not. | Daily, 03:15 UTC |
| `notifications` | Rows older than `NOTIFICATION_RETENTION_DAYS` (default 180), read or unread. | Six months of in-app notification history. | Daily, 03:30 UTC |
| `webhook_deliveries` | Rows older than `WEBHOOK_DELIVERY_RETENTION_DAYS` (default 90). | Three months of inbound GitHub/GitLab webhook history, for CI debugging. | Daily, 03:30 UTC |
| `report_downloads` | Rows older than `REPORT_DOWNLOAD_RETENTION_DAYS` (default 365). | A year of "who downloaded which SBOM / NOTICE / report" history. | Daily, 03:30 UTC |
| `sign_in_failure_counts` | Hours older than 90 days. There is no setting for this. In an hour that has ended, also the client addresses and accounts beyond the 500 with the most attempts. | Three months of [failed sign-ins](./users-and-teams.md#sign-in-failures) by the hour, at most about 2.2 million rows. | Daily, 03:30 UTC |
| `commit_status_pendings` | Rows older than `GATE_VERDICT_REPOST_WINDOW_DAYS` (default 30), the window the pending-status guard reads. | Every row the guard can still read. | Daily, 03:30 UTC |
| `task_runs` | Rows older than `TASK_RUN_RETENTION_DAYS` (default 90). `0` keeps none: each daily run deletes all of them. | Three months of background task run records. | Daily, 03:30 UTC |
| `operator_alert_notices` | [Alerts from the portal itself](./alerting.md#operator-alerts) recorded more than 30 days ago. There is no setting. What is being watched now is one row each in `operator_alert_states` and is not aged out. | A month of alerts. | With the check, every five minutes |
| `audit_logs` | **Nothing, automatically.** A daily report counts rows that are both already exported and older than `AUDIT_LOG_RETENTION_DAYS` (default 90); an operator purges those by hand. | Every audit row, until an operator explicitly runs the documented purge. | Report only, daily 03:45 UTC |
| `gate_verdicts` | Verdicts older than `AUDIT_LOG_RETENTION_DAYS` (default 90); a head verdict only once it is also older than `GATE_VERDICT_REPOST_WINDOW_DAYS`. `0` keeps every row. | Every verdict inside the retention, and every head verdict inside the repost window. See [Gate verdicts](#gate-verdicts). | Daily, 04:20 UTC |
| `deployment_records` | Records that a newer record of the same service, project and environment replaced and that are older than `AUDIT_LOG_RETENTION_DAYS`. See [Gate verdicts](#gate-verdicts). | The current record of each, however old. | Daily, 04:25 UTC |
| `posture_daily_snapshots` | Rows whose `day` is older than `POSTURE_SNAPSHOT_RETENTION_DAYS` (default 1095, at least 400). | Three years of [daily posture snapshots](./posture-snapshots.md), including the rows of projects deleted with their group. | Daily, 04:30 UTC |

[Anonymising a user](./user-anonymisation.md) does not wait for these sweeps: it deletes that user's tokens and notifications, and clears the client address and browser from their `report_downloads` rows, which stay until their own retention.

The notification, webhook, pending-status and task run sweeps need no schema change. The token predicates above run against an index the table already has (`ix_refresh_tokens_expires_at`, `ix_password_reset_tokens_expires_at`, `ix_webhook_deliveries_received_at`). The `report_downloads` sweep uses the index on `created_at` added for [Download history](./download-history.md). `notifications` only has composite indexes led by `user_id`, so its daily sweep falls back to a sequential scan on the plain `created_at` predicate, acceptable once a day at today's scale; see the `tasks/operational_retention.py` module docstring in the source if a deployment's table size ever makes that scan worth indexing.

## Configuration

All keys are read at runtime with `os.getenv`. Beat only queues the sweeps. `worker-default` runs them and reads the values. After you edit `.env`, create the containers again, `worker-default` and `worker-scan` included, as described in [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes) (`docker-compose restart` does not re-read `.env`). The schedule itself, 03:15 / 03:30 / 03:45 UTC, is a code constant, the same as every other beat entry. See [Environment variables → Operational data retention](../reference/env-variables.md#operational-data-retention) for the canonical reference.

<!-- docs-uat: id=data-retention-env kind=shell ctx=host tier=manual waiver=env-config-snippet-not-a-command -->
```bash
# In the portal's .env
REFRESH_TOKEN_RETENTION_GRACE_DAYS=1
PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS=1
NOTIFICATION_RETENTION_DAYS=180
WEBHOOK_DELIVERY_RETENTION_DAYS=90
REPORT_DOWNLOAD_RETENTION_DAYS=365
AUDIT_LOG_RETENTION_DAYS=90
```

:::caution Lowering a value reclaims sooner
The automated sweeps are irreversible; reclaimed rows are gone. Raise a value first, watch disk for a few days, then lower it, the same guidance [Scan retention](./scan-retention.md#retention-policy-variables) gives for its own three keys.
:::

## Audit log retention: why this one stays manual

`audit_logs` is **append-only at the database layer**. Migration `0012` attaches triggers that raise on any `UPDATE`, `DELETE`, or `TRUNCATE` against the table; see [Audit log → Schema](./audit-log.md#schema). That is a deliberate compliance control: an unattended task that can silently mass-delete the compliance trail removes exactly the human-accountability property the trigger exists to guarantee. The automated retention does not weaken it.

Instead, a daily task (`trustedoss.audit_log_retention_report`) answers the question the [documented manual purge](./audit-log.md#retention) needs answered before an operator opens that session: **how many rows are actually safe to delete right now.** A row counts only when it is both

1. already handed to your log collector, at or before the [continuous export](./audit-log.md#continuous-export) cursor, and
2. older than `AUDIT_LOG_RETENTION_DAYS`.

An unexported row is never counted, no matter its age. It is the one copy of that compliance record, and this report exists to make sure nobody purges it before it left the building. If `AUDIT_EXPORT_URL` is not configured, the report always returns zero: an organization that has exported nothing has, by construction, nothing that is safe to purge through this signal.

<!-- docs-uat: id=data-retention-audit-log-report kind=shell ctx=host tier=manual waiver=log-grep-illustrative-no-deterministic-assertion -->
```bash
docker-compose logs --tail=50 worker-default \
  | grep audit_log_retention_report_done
```

The line carries `ready_to_purge` and `retention_days`. When `ready_to_purge` is large enough to justify a maintenance window, follow [Audit log → Retention](./audit-log.md#retention) for the actual two-operator purge procedure.

## Gate verdicts {#gate-verdicts}

The portal stores each build-gate verdict it decides for a commit in `gate_verdicts`, so it can show later what it told the code host and why. A row holds:

- the project, the commit (`commit_sha`, 40 or 64 lower-case hex digits; an upper-case commit is stored in lower case) and the status name (`bomlens-portal/<project-slug>`, with the first eight hex digits of the project id added when another project of the same repository already holds that name, and more digits while that is taken too; ASCII, at most 255 characters). The name is reserved for the project the first time it is asked for and never changes afterwards, a slug change included; two projects of one repository never hold the same name. When a project's clone URL moves to another repository, it reserves a name there (its old name when that is free on the new repository) and the old reservation is kept as history;
- the per-gate results as they were when the verdict was decided (state, verdict, counts, the policy in force, reason codes), the overall answer (`pass`, `fail`, `pending`) and the state posted to the host (`success`, `failure`, `pending`, `error`);
- the evidence: every scan and security check run the per-gate results name, all of the verdict's own project (a verdict stands on one scan at most), how the commit was learnt (`sha_source`; `caller` when the CI reported it), and the finding exceptions that released findings. A verdict that cites a scan or run already gone is stored with that id in its per-gate results only;
- the delivery: the connection or app credential used, whether the host accepted the status and when, the host's response code, the number of attempts and the host account it was posted as;
- who asked for it (a user or an API key; neither for a re-evaluation by the portal) and when.

Only one row per project, commit and status name is the head, the verdict in force. A new verdict replaces the head in one transaction, and the previous one stays as history. The per-gate results hold at most 32 entries and 256 KiB, a verdict at most 500 run ids and 1000 exception ids; larger input is refused.

Retention treats verdicts in two ways:

- **Evidence.** While a head verdict is younger than `GATE_VERDICT_REPOST_WINDOW_DAYS` (default 30), [scan retention](./scan-retention.md) and [security check retention](./security-check-uploads.md) do not remove the scan and the runs it names, whatever their age; for a commit asked for as several refs, that is the scan of each ref. A verdict stored because only the gates' counts, reasons or enforcement changed keeps the window of the one it replaced, so such changes do not hold the evidence longer. Past the window only the verdict's per-gate results are kept and the evidence goes when retention would otherwise remove it. A verdict whose evidence is gone keeps its state: it never turns into `success`, and the portal refuses to write a `success` verdict whose scan or runs no longer exist, whose runs had their results removed by retention, or that names no evidence while a gate applies. A sweep that runs while a verdict is being written leaves that verdict's evidence alone, and a verdict written while a sweep is removing its evidence sees it gone.

  A scan deleted by hand is removed even inside the window. The head verdict keeps its state and its per-gate results, and the portal does not repost it on its own: the next evaluation of the commit decides a new verdict.
- **Rows.** A daily task (`trustedoss.gate_verdict_retention`, 04:20 UTC) removes verdicts older than `AUDIT_LOG_RETENTION_DAYS`, and writes an audit row for each one. A head verdict goes only once it is also older than `GATE_VERDICT_REPOST_WINDOW_DAYS`: it no longer holds evidence and is not reposted. The list of refs the commit was asked for goes with its last verdict, so a later request for that commit starts a new list. `0` keeps every row. The creation of every verdict is in the audit log as well. When a group is deleted, its projects' verdicts go with them, and one audit row per project records how many.

With no stored verdicts these rules change nothing: the scan and security check sweeps remove exactly what they removed before.

[Deployment records](../reference/deployment-records-api.md) follow the same row rule. A daily task (`trustedoss.deployment_record_retention`, 04:25 UTC) removes records that a newer record of the same service, project and environment replaced and that are older than `AUDIT_LOG_RETENTION_DAYS`, with an audit row for each. The current record is kept however old it is. `0` keeps every record. A deployment record pins no scan: scan retention may remove a reported scan, and the record then names nothing until a newer one is reported.

## Decisions about source matches {#source-match-decisions}

What people decided about [source matches](./source-matching.md) is cleaned with the
[source files of scans](./scan-retention.md), every six hours. There is no setting for it.

| What | Kept |
|---|---|
| The files and the list of a match | Those of the latest match of each branch. The earlier ones go 30 days after a newer match replaced them, and sooner when all of them together are over 5 GiB |
| A decision, with its reason and who made it | As long as the project |
| A preview that was never in force | 30 days after it ended, its decisions and lists go. What it was about and how it ended stay |
| Confirmed decisions that newer ones replaced | As long as the project, with everything they held, because finished scans were judged on them |

## Verify it worked

<!-- docs-uat: id=data-retention-verify-expired-token kind=manual tier=manual -->
1. Force an expired refresh token: log in, then update the row's `expires_at` to the past via `psql` (there is no API for this; it is a test-only step). After the next `auth-token-retention-daily` tick (or a manual `docker-compose exec worker-default celery -A tasks.celery_app call trustedoss.auth_token_retention`), the row is gone; `SELECT count(*) FROM refresh_tokens WHERE id = '<id>'` returns `0`.
<!-- docs-uat: id=data-retention-verify-fresh-notification kind=manual tier=manual -->
2. Trigger a notification (any scan completion works), then confirm it still appears in `/notifications`. The sweep only reaches rows older than `NOTIFICATION_RETENTION_DAYS`, so a fresh one is unaffected.
<!-- docs-uat: id=data-retention-verify-report-skipped kind=manual tier=manual -->
3. With `AUDIT_EXPORT_URL` unset, run `docker-compose exec worker-default celery -A tasks.celery_app call trustedoss.audit_log_retention_report` by hand, then check that the line it writes to the `worker-default` log shows `status=skipped` and `ready_to_purge=0`.

## Troubleshooting

:::info Logs to check first
`docker-compose logs --tail=200 worker-default | grep -E 'auth_token_retention_done|operational_retention_done|audit_log_retention_report_done'` shows each sweep's per-table deleted counts, or the audit report's `ready_to_purge`. The sweeps run in the worker, not in `beat`. On the dev compose the worker is `celery-worker`.
:::

### A row I expected to be reclaimed is still here

For `refresh_tokens` / `password_reset_tokens`, check `expires_at` directly. The sweep never looks at whether the row was used or revoked, only at its own expiry plus the grace period. For the three occurrence-time tables, confirm the row's `created_at` (or `received_at` for `webhook_deliveries`) is actually past the configured window; a row created an hour ago is not reclaimed by a 90-day policy.

### `ready_to_purge` stays at `0` even though the table is large

Either `AUDIT_EXPORT_URL` is not configured (the report always returns zero in that case; see [above](#audit-log-retention-why-this-one-stays-manual)), or the export cursor has not caught up yet. Check `rows_exported` and `last_run_at` on the export cursor, described in [Audit log → Continuous export](./audit-log.md#continuous-export).

## See also

- [Scan retention](./scan-retention.md), the same model applied to the `scans` table
- [Audit log](./audit-log.md), schema, immutability triggers, continuous export, and the manual purge procedure
- [Disk & health](./disk-and-health.md), workspace artefact cleanup
- [Environment variables → Operational data retention](../reference/env-variables.md#operational-data-retention)
