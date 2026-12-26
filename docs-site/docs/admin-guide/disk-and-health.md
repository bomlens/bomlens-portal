---
id: disk-and-health
title: Disk & system health
description: Read the system-health dashboard, configure the disk-pressure guard, and act on early warnings before scans start failing.
sidebar_label: Disk & health
sidebar_position: 3
---

# Disk & system health

The portal exposes two operator dashboards under `/admin`:

- **/admin/health** - current state of every container service plus the **Data feeds** box (Trivy DB freshness among them).
- **/admin/disk** — workspace and database storage usage with a configurable hard limit.

![Admin System Health - overview of postgres, redis, celery, and the vulnerability data row](/img/screenshots/admin-health-cards.png)

![Admin Disk usage — workspace + database cards with usage gauges](/img/screenshots/admin-disk-list.png)

Together they let you catch problems before users notice.

:::note Audience
`super_admin` operating the host. Familiarity with `docker-compose ps` and basic shell.
:::

## System health dashboard {#health}

<!-- docs-uat: id=health-api kind=api auth=admin url=/v1/admin/health expect=status:200 tier=nightly -->
The **/admin/health** page lists every component the portal depends on. Each row shows:

- **Component**: one of `postgres`, `redis`, `celery`, `disk`, `active_scans`, `last_24h_errors`, `vulnerability_rematch`, and `gate_verdict_repost` while `GATE_VERDICTS_ENABLED` is on. Trivy DB freshness is shown in the **Data feeds** box on the same page (see [Vulnerability data](vulnerability-data.md)).
- **State** — `ok` (green), `degraded` (yellow), `down` (red). The label rendered in the UI is locale-aware (the EN locale shows "OK / Degraded / Down"), but the API contract emits the lower-case enum above.
- **Detail** — error message or telemetry summary when the state is not `ok`.

All probes run synchronously when the page (or the API) requests them, so there is a single **Last updated** timestamp in the page header rather than a per-row "last check" — every card on the page reflects the same probe run.

The dashboard auto-refreshes via React Query polling (default 30 s; the user can pause polling from the page header). It is not a WebSocket stream — operators who want a wall display can leave the tab open and rely on the polling refresh.

### Health probes

Each row maps to a real probe in `services/admin_health_service.py`:

| Component | Probe |
|---|---|
| `postgres` | `SELECT 1` over the application's asyncpg pool. |
| `redis` | `PING` through the synchronous redis client. |
| `celery` | Celery `control.ping` answers within a fixed 2-second budget; the value is the number of workers that replied. |
| `disk` | Workspace volume usage compared to the warn / critical thresholds. |
| `active_scans` | Count of scans currently `queued` or `running`. Informational; surfaces as `degraded` when the queue length crosses an internal threshold. |
| `last_24h_errors` | Count of scans that **failed** in the last 24 h, counted by completion time. Informational. The name is historical and does not describe what is counted. |
| `vulnerability_rematch` | How the [automatic re-match](../user-guide/vulnerabilities.md#re-detection) keeps up with the current results of source scans and SBOM uploads. `degraded` when a scan waits too long for its turn: 72 hours after a new vulnerability database arrived it has not been matched with it, or its last match is more than 96 hours old (72 hours plus `TRIVY_DB_REFRESH_HOURS` with `TRIVY_DB_BOOTSTRAP_ON_START=false`) and older than the database. Only the age counts when the portal cannot tell when the database arrived. Scans that were tried without a result are reported as "could not be matched"; they make the row `degraded` only when there are at least two and they are half of the scans or more. With `VULN_REMATCH_INTERVAL_HOURS` above 48, the 72 hours become that interval plus 24. See [what to do](#cve-re-matching). |
| `gate_verdict_repost` | Minutes since the [gate verdict repost](../reference/gate-verdicts-api.md#reevaluation) beat last finished a run, read from Redis. `degraded` when the last run is 15 minutes old or more, or when no run is recorded in the last day: commit statuses whose post timed out or failed are not posted again meanwhile. Shown only while `GATE_VERDICTS_ENABLED` is on. |

The portal does not separately probe `backend`, `worker-scan`, `worker-default`, `beat`, `frontend`, or `traefik`. Their liveness is implicit: if the dashboard renders at all, the backend is up; if the `celery` row is `ok`, the worker (and the broker the worker depends on) are reachable.

### CVE re-matching row {#cve-re-matching}

- **Scans stay behind**: check that the beat and the workers run. If they do, there are more scans than the runs get through, about 600 in 72 hours by default. Raise `VULN_REMATCH_BATCH_SIZE` and recreate the worker containers.
- **Scans without a stored SBOM** are counted next to the others. Some are normal, because one archive is kept per project. When no scan is left that can be matched and stored SBOMs are missing, the row is `degraded`: check that the workspace volume is mounted and was restored with the database. With `SCAN_SOURCE_RETENTION=none`, source scans do not count for this.
- **Container scans** are never matched again and not counted.
- If the beat stops and no new database arrives either, this row stays `ok`. The Trivy DB row of the **Data feeds** box then reports the old database.

### endoflife.date snapshot row {#eol-panel}

<!-- docs-uat: id=eol-health-api kind=api auth=admin url=/v1/admin/eol/health expect=status:200 tier=nightly -->
Below the Trivy DB and KEV feed rows of the **Data feeds** box, the
**endoflife.date snapshot** row tracks the dataset behind the Components tab's
[EOL badge](../user-guide/components-and-licenses.md#end-of-life-flagging):

- **Snapshot date** — the effective dataset's build date (the newer of the
  release-vendored snapshot and, when `EOL_REFRESH_ENABLED=true`, the last
  fetched one). The row escalates to an amber **Stale** badge past 180
  days — upgrade the release or rebuild the snapshot with
  `python3 scripts/refresh_eol_snapshot.py`.
- **EOL-flagged components** — live count of catalog component versions past
  their end-of-life.
- **Recently stamped / cleared** — what the weekly beat's re-stamp pass did
  on its last tick. The re-stamp runs even when the live fetch is off — it
  is a pure-local pass that applies a newer vendored snapshot to existing
  rows and clears stamps the whitelist no longer covers.
- **Next tick** — derived from the live Celery beat schedule (Sunday 02:15
  UTC by default).

The lines under the feed name show the dataset origin (vendored vs fetched),
the product count and whether the live refresh is on. The refresh is **off by default**; see
`EOL_REFRESH_ENABLED` in [Environment variables](../reference/env-variables.md).

### Vulnerability verdicts on the finding layer {#sca-verdict-cutover-panel}

<!-- docs-uat: id=health-sca-verdict-cutover-api kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
Below the anonymisation backlog, **/admin/health** shows where the
vulnerability verdicts of each project's `sca` and `container` checks are
kept ([Moving the vulnerability verdicts](./security-check-uploads.md#sca-verdict-cutover)).
It reads `GET /v1/admin/sca-verdict-cutover` and polls every minute.
Since 0.31.0 every project and check reads its verdicts from the finding
layer, so the counts show them as moved. The panel has nothing to arm or
start: the cutover beat of 0.30.x is gone.

- **Vulnerability verdicts on the finding layer**: one count row per state
  of a project and check (`cut_over` as **Moved**, and why the rest are
  not), the same counts as `bomlens_portal_sca_verdict_pairs` and the
  cutover script's `--check`. The subtitle says how many are left. A last
  row, **Of these, finalized**, counts the moved ones that were
  [finalized](./security-check-uploads.md#sca-verdict-finalize). A note
  under the box says when `SECURITY_FINDING_STATES_ENABLED` is off.
- **Projects that need a default branch**: the projects and checks with no
  scan of their default branch, or whose default branch scans are out of
  date (`stale_baseline_scan`). Each row opens the project's **Settings**;
  set the default branch to the branch its scans use, or scan it again. The
  project's **Overview** shows its owners the same request. A project
  scanned only from uploaded archives is not listed.
- **Daily consistency check**: when the check last ran, one count row per
  kind of defect (all zero on a healthy installation), and the projects
  with a defect. When it has not run in the last three days the box says so.

The panel is not part of the static demo.

## Database diagnostics {#database}

<!-- docs-uat: id=database-diagnostics-api kind=api auth=admin url=/v1/admin/database expect=status:200 tier=nightly -->
**/admin/health/database** shows what the database is doing, so you can tell whether it is why the portal is slow or looks stuck. Open it from the **Database diagnostics** link on the PostgreSQL card. It only reads: nothing on the page ends a session or changes data. It covers the portal's own database, and it is not part of the demo.

The page reads once when you open it and again when you press **Refresh**. Each table is read on its own with a time limit of a few seconds, and the whole page with a limit of about 10 seconds. A table that cannot be read in time says so and the others still show. When the portal has no free database connection, the page waits for one at most that long and then reports every table as unread. Signing you in reads the database first, outside this limit: while a restore or a migration locks the `users` table, the page does not open until the lock is released.

The page never shows query text, client addresses, application names, account names or the names of other databases.

### Reading the tables

| Table | What it shows | Empty means |
|---|---|---|
| **Connections** | Sessions running a statement, idle, and idle inside a transaction, then all sessions on this database and on others, the server's `max_connections` and the slots reserved for privileged accounts. | Not applicable. |
| **Long transactions** | Transactions open for more than 30 seconds, oldest first: process ID, state, age of the transaction and of the running statement, what it waits on, and whether it belongs to the portal's account. | Nothing has been open that long. |
| **Lock waits** | Which process waits, which process blocks it, the table, the lock and how long. A wait for a row is listed as a `transactionid` lock. A blocker shown as **Prepared transaction** (process 0) has no process: end it with `COMMIT PREPARED` or `ROLLBACK PREPARED`. | Nothing is waiting. |
| **Largest tables** | The 20 largest by total size: indexes, estimated rows, dead rows, and when autovacuum and analyze last ran. A table that is locked exclusively, for example during a migration, makes this list unreadable until the lock is released. | A new database. |

### A transaction that stays open {#database-long-transaction}

:::warning Backups, restores and migrations are supposed to stay open
A backup (`pg_dump`), a restore (`psql`) and an upgrade's migration each keep one transaction open for as long as they run, which can be many minutes on a large database. Do not end them. Ending a backup leaves you without it, and ending a restore or a migration leaves the work undone.
:::

A transaction that stays open holds its locks and keeps autovacuum from removing dead rows. Before you end one, check in this order:

1. Whether a backup, a restore or an upgrade is running. Look at **/admin/backup** and ask whoever runs upgrades. Automatic backups start at night.
2. Whether it blocks anything, in the **Lock waits** table. If nothing waits, you can usually leave it and look again later.
3. What it is. Look up its process ID on the database server. `application_name` is `pg_dump` for a backup and `psql` for a restore or a session someone opened by hand. A migration sets no name of its own, so check whether an upgrade is running.

<!-- docs-uat: id=database-find-session kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
SELECT pid, usename, application_name, state, query FROM pg_stat_activity WHERE pid = 12345;
```

The output includes query text, so treat it as sensitive.

4. Only if it is none of the above and safe to lose, end it. `pg_cancel_backend` stops the running statement and is the gentler step. A session that is idle inside a transaction has no statement to stop, so it needs `pg_terminate_backend`, which closes the session and rolls its transaction back.

<!-- docs-uat: id=database-end-session kind=sql ctx=postgres tier=nightly waiver=ends-a-live-session -->
```sql
SELECT pg_cancel_backend(12345);
SELECT pg_terminate_backend(12345);
```

A portal transaction that stays open and is none of the above usually points to a stuck request or task. Check the backend and worker logs for the same period.

### Running out of connections

Compare **All sessions on this database** plus **All sessions on other databases** with the server limit minus the reserved slots. If they are close, new requests fail or wait. Either lower the pool sizes (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_SYNC_POOL_SIZE`, `DB_SYNC_MAX_OVERFLOW`) or raise `max_connections`; [PostgreSQL tuning](./postgres-tuning.md) has the formula. When the portal cannot see other accounts' sessions, these two counts can include their parallel query workers, which take no connection slot, so the real use can be lower. Many sessions idle inside a transaction are a different problem: see the section above.

### A table with many dead rows

Updated and deleted rows stay in the table until autovacuum removes them. A dead row count that is a large share of the estimated rows and an old **Last autovacuum** are worth a look. First check for a long transaction, which stops the removal. Then you can run a vacuum by hand:

<!-- docs-uat: id=database-vacuum kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
VACUUM (ANALYZE) scan_components;
```

### What the portal cannot see {#database-visibility}

An installation that runs the portal as a separate, limited account (`DATABASE_URL_APP`) cannot see the state or timing of other accounts' sessions. The page then says **Cannot see**, or **At least** next to a count, instead of showing zero. It also cannot tell another account's parallel query workers from its sessions, so the session counts and the number of hidden open transactions can include them. Lock waits and table sizes are complete for every account.

The account is `trustedoss_app` unless you chose another name (`POSTGRES_APP_USER` with compose, `postgres.auth.appUsername` with Helm, the user in `DATABASE_URL_APP` with an external database). To check what each account that can sign in may read:

<!-- docs-uat: id=database-visibility-check kind=sql ctx=postgres expect=ok tier=nightly -->
```sql
SELECT rolname, pg_has_role(rolname, 'pg_read_all_stats', 'USAGE') AS reads_all_stats FROM pg_roles WHERE rolcanlogin ORDER BY rolname;
```

To let the portal's account see them, grant it the built-in `pg_read_all_stats` role. In the commands below, replace `trustedoss_app` with your account, and the `trustedoss` user and database with yours if you changed them.

With compose:

<!-- docs-uat: id=database-grant-stats kind=shell ctx=host tier=nightly waiver=needs-a-role-separated-install -->
```bash
docker-compose -f docker-compose.yml exec postgres psql -U trustedoss -d trustedoss \
  -c "GRANT pg_read_all_stats TO trustedoss_app;"
```

With Helm and the bundled PostgreSQL (`kubectl get statefulset` shows its name):

<!-- docs-uat: id=database-grant-stats-helm kind=shell ctx=host tier=nightly waiver=needs-a-kubernetes-cluster -->
```bash
kubectl exec -n <namespace> statefulset/<postgres-statefulset> -- \
  psql -U trustedoss -d trustedoss -c "GRANT pg_read_all_stats TO trustedoss_app;"
```

With an external database, connect as a superuser, or as an account that holds `pg_read_all_stats` with the admin option (a managed service's administrator account usually does), and run:

<!-- docs-uat: id=database-grant-stats-external kind=sql ctx=postgres tier=nightly waiver=needs-an-external-database -->
```sql
GRANT pg_read_all_stats TO trustedoss_app;
```

:::caution What the grant allows
The account can then read the statistics views in full, including the query text of every session on that PostgreSQL server, other databases included. This page does not show query text, but anyone who gets the account's password could read it. Leave the grant out if the server is shared and that is not acceptable.
:::

To undo it, run the same command with `REVOKE pg_read_all_stats FROM trustedoss_app;`.

A server with `track_activities` turned off records no session states or transaction ages for any account. The page says so, and the grant does not change it.

## Disk dashboard {#disk}

<!-- docs-uat: id=disk-api kind=api auth=admin url=/v1/admin/disk expect=status:200 tier=nightly -->
**/admin/disk** renders one card per filesystem the portal cares about. The actual cards from v0.10.0 are: **workspace**, **trivy_db**, **postgres**, **redis** (the API returns them as `items: AdminDiskItem[]` and the page renders one card per item). The earlier **dt_volume** card was removed when Dependency-Track was retired.

Each card has a warn threshold and a critical threshold:

| Threshold | Default | Effect |
|---|---|---|
| **Warn** | 80% | Yellow card, no other side effect. |
| **Critical** | 90% | Red card. No notification is sent ([Notification triggers](#notification-triggers)). |

Override in `.env`:

<!-- docs-uat: id=disk-threshold-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
DISK_THRESHOLD_WARNING_PCT=80
DISK_THRESHOLD_CRITICAL_PCT=90
```

Separately, the **scan disk-guard** uses a single `DISK_HARD_LIMIT_PCT` (default `95`) to **block new scans** when the workspace volume crosses that line. Cross-reference is intentional: the dashboard warns earlier (80% / 90%), the scan guard kicks in later (95%) to stop the bleed without surprising the operator.

<!-- docs-uat: id=disk-hard-limit-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
DISK_HARD_LIMIT_PCT=95
```

The accepted range is `50` to `100`. Below 50 the guard would refuse every scan on a volume that is mostly empty, which reads as "nothing is scanning" rather than as a threshold; 100 leaves it effectively off. A value outside the range is clamped to the nearest bound, and a value that is not a number falls back to `95.0`. Both cases log a WARNING naming the variable, so `docker-compose logs backend | grep DISK_HARD_LIMIT_PCT` tells you whether the deployment is running the number you wrote.

### What "scans blocked" means

When `DISK_HARD_LIMIT_PCT` trips, `POST /v1/projects/{id}/scans` returns:

```json
{
  "type": "about:blank",
  "title": "Workspace Disk Full",
  "status": 503,
  "detail": "Workspace is at 96% (hard limit 95%). Free space and try again.",
  "instance": "/v1/projects/01H…/scans"
}
```

Existing in-flight scans are **not** killed; only new submissions are rejected. This avoids losing work but stops the bleed.

## What to do when disk fills up

### 1. Identify the offender

The scan workspace lives at `WORKSPACE_HOST_PATH`. The production compose
(`docker-compose.yml`) sets it to `/workspace` inside the container; if you
overrode it in `.env`, substitute your path. Each scan creates a
`${WORKSPACE_HOST_PATH}/<scan_id>/` directory.

<!-- docs-uat: id=disk-identify-offender kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml exec backend \
  du -sh "${WORKSPACE_HOST_PATH:-/workspace}"/*  | sort -h | tail -20
```

Most often a single scan's source clone (`<scan_id>/source/`) + scancode license-detection output (`<scan_id>/scancode/scancode.json`) dominates the workspace. The `cdxgen` cache (`<scan_id>/cdxgen/`) also grows over time.

Uploaded SBOMs are kept too, in `sbom-ingest/<project_id>/`, up to 32 MiB each (`SBOM_INGEST_MAX_BYTES`), because the [automatic re-match](../user-guide/vulnerabilities.md#re-detection) reads them. Do not delete them by hand: a cleanup that runs every 6 hours removes a file more than 24 hours old whose scan was removed by [scan retention](../reference/env-variables.md), and scans with a release label are kept for good. The directory is part of the workspace, so workspace backups grow with it.

### 2. Free space

<!-- docs-uat: id=disk-free-space kind=shell ctx=host tier=nightly waiver=destructive-prune-on-production-compose -->
```bash
# Drop scancode result JSON older than 30 days (safe — rebuilt on next scan).
docker-compose -f docker-compose.yml exec backend \
  find "${WORKSPACE_HOST_PATH:-/workspace}" -name "scancode.json" -mtime +30 -delete

# Drop cdxgen SBOM caches older than 30 days (safe — rebuilt on next scan).
docker-compose -f docker-compose.yml exec backend \
  find "${WORKSPACE_HOST_PATH:-/workspace}" -type d -name "cdxgen" -mtime +30 -exec rm -rf {} +

# Drop the entire workspace directory for one finished scan.
docker-compose -f docker-compose.yml exec backend \
  rm -rf "${WORKSPACE_HOST_PATH:-/workspace}/<scan-id>/"
```

### 3. Verify

After cleanup, **/admin/disk** updates within ~10 seconds. Once below the hard threshold, scans are accepted again automatically — no service restart needed.

### 4. Long-term remediation

- Move `WORKSPACE_HOST_PATH` to a larger volume (edit `.env`, then `docker-compose -f docker-compose.yml up -d backend worker-scan worker-default`).
- If local backups are eating space, lower `BACKUP_RETENTION_DAYS` for the backups `scripts/backup.sh` writes, and delete manual backups you no longer need from **/admin/backup**. The nightly automatic backups are kept for a fixed 7 days and do not read `BACKUP_RETENTION_DAYS`.
- Move backups off-host (S3, NFS) and skip local pruning.

## Notification triggers

Disk pressure does not generate a notification today; operators are expected to monitor `/admin/disk` directly. A `disk_pressure` notification kind is on the roadmap.

## /admin/scans — Scan queue and worker monitoring

The `/admin/scans` page (super-admin only) lists every running, queued, succeeded, and failed scan across the org. Operators can:

- Inspect any task's full progress payload + last log frame.
- Force-cancel a stuck scan (`POST /v1/admin/scans/{scan_id}/cancel`).
- Filter by status, kind, or project name. (There is no per-worker filter — scans do not record which worker picked them up.)

Backend: `apps/backend/api/v1/admin/scans.py`. UI: `apps/frontend/src/features/admin/scans/AdminScansPage.tsx`.

## Scraping metrics {#metrics}

Off by default. Set `METRICS_ENABLED=true` and the portal serves the
Prometheus text format at `/metrics`.

Off means the path answers 404 rather than 403. A monitoring endpoint that
says "not allowed" tells whoever asked what this host is and who runs it, so a
deployment that has not asked for a scrape target looks like one without the
feature. A wrong token answers 404 for the same reason.

<!-- docs-uat: id=metrics-off-by-default kind=api url=/metrics expect=status:404 tier=nightly -->
What it publishes is a fixed list of aggregate counts:

| Series | Labels | What it counts |
|---|---|---|
| `bomlens_portal_projects_total` | | Projects, archived ones included |
| `bomlens_portal_scans_total` | `status` | Scans by status; queued and running are the ones to watch |
| `bomlens_portal_vulnerability_findings_open` | `severity` | Open findings, counted per project rather than per CVE |
| `bomlens_portal_component_approvals_pending` | | Approvals waiting on somebody |
| `bomlens_portal_users_active` | | Accounts that can sign in |
| `bomlens_portal_service_accounts_active` | | Automation identities that can still authenticate |
| `bomlens_portal_workspace_disk_used_ratio` | | Workspace volume in use, 0 to 1 |
| `bomlens_portal_task_runs_24h` | `task`, `outcome` | Background task runs in the last day. `outcome=running` counts runs that started and never reported an end |
| `bomlens_portal_task_run_duration_seconds_p50_24h` | `task` | Median duration of runs that finished in the last day |
| `bomlens_portal_task_run_duration_seconds_p95_24h` | `task` | Same at the 95th percentile |
| `bomlens_portal_vuln_db_last_update_timestamp_seconds` | | Unix time the vulnerability database was last updated upstream, `0` when none has been downloaded |
| `bomlens_portal_vuln_db_refresh_interval_hours` | | Configured hours between refresh attempts |
| `bomlens_portal_task_runs_last_recorded_timestamp_seconds` | | Unix time of the newest task-run row, `0` when the table is empty |
| `bomlens_portal_scans_finished_24h` | `status` | Scans that reached `succeeded`, `failed` or `cancelled` in the last day. The denominator for the three series below |
| `bomlens_portal_scan_stages_degraded_24h` | `stage`, `reason` | Scans finished in the last day on which an optional stage degraded, the same list the project Overview shows. A stage and reason pair appears once a scan in the window records it |
| `bomlens_portal_scan_scancode_skipped_24h` | `reason` | Scans finished in the last day on which license detection in the project's own files did not run. Turned off on purpose is not counted |
| `bomlens_portal_scan_license_lookups_skipped_24h` | `reason` | License lookups not made by scans finished in the last day, summed, so one scan that skipped 300 lookups counts 300 |
| `bomlens_portal_rematch_scans` | `state` | Current scan results by where they stand with the [automatic re-match](../user-guide/vulnerabilities.md#re-detection): `current`, `overdue` (waiting too long, as defined for the [`vulnerability_rematch` probe](#health)), `failing` (as late, but tried since the last match without a result), `no_sbom` (the SBOM is not stored, so it cannot be matched) and `container` (never matched again). With the default `VULN_REMATCH_BATCH_SIZE` of 50, the runs get through about 600 scans in 72 hours. A lasting `overdue` count means the beat has stopped or there are more: check the beat, then raise it |
| `bomlens_portal_sca_verdict_pairs` | `state` | Projects and package gates (SCA, container) by where their vulnerability verdicts live: `cut_over` to the finding layer, or still on the scan rows and why: `pending` (the next run moves it), `unlinked_rows` (waiting for the link backfill), `no_baseline_scan` (no scan of the default branch yet, so set the default branch), `stale_baseline_scan` (the default branch scans are older than `SECURITY_CHECK_TARGET_RETIRE_DAYS` and newer scans are of other branches, so check the default branch), `upload_only` (only uploaded source archives, which no default branch helps), `no_unit_target` (no default branch scan says what it scanned), `units_held` (every image or SBOM subject dropped too many findings at once in its latest default branch scan), `states_disabled` (the finding workflow is off), `unit_already_judged` (a scan of the pair was already judged as a verdict unit before the move, so the move would not know what the unit holds; report it, it is not expected) |
| `bomlens_portal_sca_verdict_consistency_defects` | `check_type`, `kind` | What the daily consistency check of the vulnerability verdicts found, summed over projects. All zero on a healthy installation: `unlinked_rows` (scan rows of a moved pair that belong to no finding), `identity_verdict_not_cut_over` (a pair not moved, or moved back, whose findings still hold a person's verdict), `open_conflicts` (findings the identity backfill could not merge), `old_kind_pending_approvals` (requests still waiting on a scan row of a moved pair), `unjudged_scans` (default branch scans of a moved pair that were never judged), `untargeted_rows` (findings a unit's current scan shows that its judgment did not record). No samples until the check has run; the admin status (`GET /v1/admin/sca-verdict-cutover`, `consistency`) lists the pairs |
| `bomlens_portal_sca_verdict_consistency_checked_timestamp_seconds` | none | When that check last ran. No sample until it has run, or once its result is more than three days old |
| `bomlens_portal_sca_verdict_time_budget_pairs` | `repeated` | Projects and package gates the cutover beat rolled back for running past their time budget on its last runs: `repeated="true"` once four runs in a row did, which also fails the beat's run; move those with the cutover script ([Moving the vulnerability verdicts](./security-check-uploads.md#sca-verdict-cutover)). No samples when the count cannot be read |

No project, package, repository or person's name appears anywhere in the
output, and the list is held to a fixture in the repository, so a series
cannot be added without somebody deciding it is safe to publish.

The four task-run series are gauges over a fixed one-day window, not counters.
Task history is swept on a retention schedule, so a cumulative count would go
down when the sweep runs and a collector reads a falling counter as a restart.
The window is in the name because changing it changes what the series means.

The two vulnerability-database series belong together: the timestamp says when
the data stopped changing, the interval says how long that is supposed to be
able to go on. Neither answers on its own, because an air-gapped install
mirroring on a slower cadence is not broken and only the interval separates it
from one that is. No staleness verdict ships in the metrics, and the fresh /
stale wording the panel uses is deliberately not published: that bucketing is
for a screen somebody is reading, and a series carrying it would put the
judgement beyond your collector's reach.

This one deserves an alert because a stale database is silent. Scans keep
running, keep finding what the database knew when it stopped, and report
success. One deployment was found 46 days behind with every scan green, and
what surfaced it was somebody looking at the disk for an unrelated reason.

`bomlens_portal_task_runs_last_recorded_timestamp_seconds` is worth an alert of its
own. It watches the recorder rather than the work: recording history is
designed never to fail a task, so a missing database grant or an unrun
migration produces no error anywhere, and the symptom is only that this value
stops moving while everything else looks healthy. No threshold ships with it,
because schedules here run anywhere from every five minutes to weekly and
which ones a deployment enables is a local fact. Compare it against your own
busiest schedule.

The four scan series answer what a single project's Overview cannot: whether
a stage is failing everywhere. A worker image that lost scancode shows as a
notice on each project, and only `bomlens_portal_scan_scancode_skipped_24h` rising
against `bomlens_portal_scans_finished_24h` shows it as one problem. They are gauges
over a one-day window of `completed_at`, for the same reason as the task-run
series: scans are swept by retention. A stage or reason this release does not
know (a record left by another version, or a malformed one) is counted under
`unknown` rather than dropped. No threshold ships with them; a share of
skipped stages that is normal for one deployment's projects is an incident for
another's.

`METRICS_TOKEN` sets a bearer token the scraper must present. Leave it empty
when `/metrics` is off your public ingress and the monitoring system reaches
it on the internal network, which is the usual arrangement; a shared secret
that lives in a scraper config is one more thing to rotate. Set it when the
endpoint is reachable from somewhere you do not control. Both
`Authorization: Bearer <token>` and the bare token are accepted, because
scrapers differ.

The endpoint takes no portal session. Requiring one would mean the monitoring
system holds an account, which is a worse credential to leave in a config file
than the optional token.

## Verify it worked

After making changes:

<!-- docs-uat: id=disk-verify-health-green kind=manual tier=manual -->
1. **/admin/health** is all green.
<!-- docs-uat: id=disk-verify-disk-warn kind=manual tier=manual -->
2. **/admin/disk** is below the warn line.
<!-- docs-uat: id=disk-verify-test-scan kind=manual tier=manual -->
3. A test scan against any project succeeds end-to-end.

## Troubleshooting

:::info Logs to check first
- `docker-compose logs --tail=200 backend | grep disk_threshold` — the threshold check task's last verdict.
- `/admin/disk` API — per-card breakdown JSON (workspace, trivy_db, postgres, redis).
- Host: `df -h /opt/trustedoss && docker system df`.
:::

### Health page says everything is `healthy` but users complain

The dashboard is a snapshot of liveness, not full functionality. Liveness can pass while:

- The worker has accepted tasks but is hung on a sub-process (very rare). Restart the worker.
- The Trivy DB is on disk but has not been refreshed in a long time — see [Vulnerability data — Troubleshooting](./vulnerability-data.md#troubleshooting) for the weekly-refresh check.

### Disk gauge is wrong

The gauge reads the host-mounted volume from inside the backend container. If you changed `WORKSPACE_HOST_PATH` recently and did not recreate the containers, the gauge points at the old volume. Run `docker-compose -f docker-compose.yml up -d backend worker-scan worker-default`.

### Hard limit is too aggressive

Raise it. 95% is a conservative default for `DISK_HARD_LIMIT_PCT` that gives operators room to react before the host runs out. If your monitoring catches issues earlier, you can lower it. Routinely operating above the warn threshold (80%) is a sign you should add disk.

## Roadmap

The following affordances are referenced in early docs but are **not** shipped in this release:

- Per-component liveness probes for `backend`, `worker-scan`, `worker-default`, `beat`, `frontend`, and `traefik` on the health dashboard (today these are inferred from the dashboard rendering and the `celery` row).
- WebSocket-streamed health updates (today the dashboard uses React Query polling).
- Multi-shot consecutive-miss state machine for components beyond the `vulnerability_data` row planned.

## See also

- [Vulnerability data (Trivy DB)](./vulnerability-data.md)
- [Backup & restore](./backup-and-restore.md)
- [Environment variables](../reference/env-variables.md)
