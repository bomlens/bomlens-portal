---
id: disk-and-health
title: Disk & system health
description: Read the system-health dashboard, configure the disk-pressure guard, and act on early warnings before scans start failing.
sidebar_label: Disk & health
---

# Disk & system health

The portal exposes two operator dashboards under `/admin`:

- **/admin/health** - current state of every container service plus the **Data feeds** box (Trivy DB freshness among them).
- **/admin/disk** — workspace and database storage usage with a configurable hard limit.

![Admin System Health: the data feeds and status boxes, then status cards for PostgreSQL, Redis, the Celery worker, disk, active scans, errors and CVE re-matching](/img/screenshots/admin-health-cards.png)

![Admin Disk usage — workspace + database cards with usage gauges](/img/screenshots/admin-disk-list.png)

Together they let you catch problems before users notice.

:::note Audience
`super_admin` operating the host. Familiarity with `docker-compose ps` and basic shell.
:::

## System health dashboard {#health}

<!-- docs-uat: id=health-api kind=api auth=admin url=/v1/admin/health expect=status:200 tier=nightly -->
The **/admin/health** page lists every component the portal depends on. Each row shows:

- **Component**: `postgres`, `redis`, `celery`, `beat`, `disk`, `active_scans`, `last_24h_errors`, `vulnerability_rematch`, `backup`, `migrations`, `queues` and `worker_build`, plus `engine` where an install scans with the BomLens engine, `audit_export` while `AUDIT_EXPORT_URL` is set, and `gate_verdict_repost` while `GATE_VERDICTS_ENABLED` is on. Cards that are `down` come first, then `degraded`, and a card links to the screen where you can look further. `postgres`, `redis` and `migrations` have no such screen. Trivy DB freshness is shown in the **Data feeds** box on the same page (see [Vulnerability data](vulnerability-data.md)).
- **State** — `ok` (green), `degraded` (yellow), `down` (red). The label rendered in the UI is locale-aware (the EN locale shows "OK / Degraded / Down"), but the API contract emits the lower-case enum above.
- **Detail**: error message or telemetry summary. A check that cannot read its source is `degraded` with no value; it is not reported as zero or as healthy.

All probes run synchronously when the page (or the API) requests them, so there is a single **Last updated** timestamp in the page header rather than a per-row "last check". Every card on the page reflects the same probe run. Admins who ask at the same time share one run.

Every probe has a time limit, so PostgreSQL or Redis that accepts connections and then says nothing is reported within about 20 seconds. The limit does not cover the step before the probes: the portal first looks up your account in PostgreSQL, and while PostgreSQL is silent the page can wait there without an answer. Then check PostgreSQL on the host.

The dashboard auto-refreshes via React Query polling (default 30 s; the user can pause polling from the page header). It is not a WebSocket stream — operators who want a wall display can leave the tab open and rely on the polling refresh.

### Health probes

Each row maps to a real probe in `services/admin_health_service.py`:

| Component | Probe |
|---|---|
| `postgres` | `SELECT 1` over a connection opened for this check, not one from the application's pool. `down` when it fails or does not answer in 5 seconds. |
| `redis` | `PING` through the synchronous redis client. |
| `celery` | Which queues the workers that answer within 2 seconds consume (`scan`, `default`, `security_check`). `degraded` when none of those that answered consumes one of them, and when no worker answers: a busy worker may not reply in time, so silence alone is not read as "down". `down` when no worker answers and there is a second sign: messages are waiting in those queues, or beat has been publishing for more than 15 minutes and no task has started in the last 15. The engine worker answers no control command and is not asked. Where the scan worker scales to zero, `scan` is listed as not consumed while nothing runs. |
| `disk` | The workspace, the Trivy database volume, the container's root filesystem and Redis memory (when `maxmemory` is set) compared to the warn / critical thresholds. The worst one is shown. |
| `active_scans` | Count of scans currently `queued` or `running`. Informational. The row is `degraded` from 50 and `down` from 200 (`HEALTH_ACTIVE_SCANS_WARN`, `HEALTH_ACTIVE_SCANS_CRIT`): a backlog that large usually means stuck scans. |
| `last_24h_errors` | Count of scans that **failed** in the last 24 h, counted by completion time, or by creation time for a scan that could not be put on the queue. Informational. The name is historical and does not describe what is counted. |
| `vulnerability_rematch` | How the [automatic re-match](./vulnerability-data.md#re-detection) keeps up with the current results of source scans and SBOM uploads. `degraded` when a scan waits too long for its turn: 72 hours after a new vulnerability database arrived it has not been matched with it, or its last match is more than 96 hours old (72 hours plus `TRIVY_DB_REFRESH_HOURS` with `TRIVY_DB_BOOTSTRAP_ON_START=false`) and older than the database. Only the age counts when the portal cannot tell when the database arrived. Scans that were tried without a result are reported as "could not be matched"; they make the row `degraded` only when there are at least two and they are half of the scans or more. With `VULN_REMATCH_INTERVAL_HOURS` above 48, the 72 hours become that interval plus 24. See [what to do](#cve-re-matching). |
| `beat` | The last publish of the scheduler, judged the same way as the header of [Scheduled tasks](./scheduled-tasks.md). `down` when it has not published for 15 minutes, or has published nothing since it started although its shortest interval has passed. A beat that has just started is `ok`; with no publish on record (new install, emptied Redis) the row is `degraded`, not `down`. |
| `gate_verdict_repost` | Minutes since the [gate verdict repost](../reference/gate-verdicts-api.md#reevaluation) beat last finished a run, read from Redis. `degraded` when the last run is 15 minutes old or more, or when no run is recorded in the last day: commit statuses whose post timed out or failed are not posted again meanwhile. Shown only while `GATE_VERDICTS_ENABLED` is on. |
| `backup` | The last finished **automatic** backup, from the audit log. A backup you take by hand does not count. `degraded` when the latest scheduled run, plus six hours, has no completed backup, when a failure is newer than the last success, or when none is recorded. Not flagged before the first night of a new install, or after a restore (from the app or with `scripts/restore.sh`) until the next run is due. A restore from the app that replaced the database and then failed to unpack the files counts as one. |
| `audit_export` | The position of the [audit export](./audit-log.md) for the configured destination. `degraded` when nothing was delivered for 15 minutes although the export had rows to send or did not run, or when rows wait and the position does not move. A destination that refuses the rows reads the same as an export that does not run, so look at its runs and their errors in [Scheduled tasks](./scheduled-tasks.md). The address is never shown. |
| `migrations` | The database revision against the one this release expects. `down` when they differ. When the database is behind, run `alembic upgrade head`. When it is at a revision this release does not know, for example after going back to an older image, run the release the database was upgraded with, or restore a backup taken before the upgrade: there is no downgrade. |
| `queues` | Messages waiting in the `scan`, `default` and `security_check` queues, against the `QUEUE_BACKLOG_ALERT_*_THRESHOLD` values. One reading: a long queue that is draining is flagged too. |
| `engine` | Scans waiting in the engine queue, since its worker cannot be asked. `degraded` when their number reaches the scan threshold, or when a scan has waited longer than the scan time limit and no engine scan has started in that time. It is also `degraded` when nothing has read the queue for that long: beat sends the engine worker a clean-up message every 5 minutes. A long wait behind other scans is not flagged. |
| `worker_build` | Whether `worker-scan` reaches [`worker-build`](./scan-engine.md#build-worker), which runs the build tools of in-process source scans and Go reachability analysis. `worker-scan` checks it every minute and the row shows how many answered. When none does, the row is `down` with `SCAN_ENGINE=inprocess`, because source scans fail, and `degraded` with the BomLens engine. It is also `degraded` when no `worker-scan` has reported for five minutes. |

The portal does not separately probe `backend`, `frontend` or `traefik`: if the dashboard renders, they are up. Workers are judged by the queues they consume, not container by container. `worker-build` consumes no queue, so its row shows what `worker-scan` reports.

### CVE re-matching row {#cve-re-matching}

- **Scans stay behind**: check that the beat and the workers run. If they do, there are more scans than the runs get through, about 600 in 72 hours by default. Raise `VULN_REMATCH_BATCH_SIZE` and recreate the worker containers.
- **Scans without a stored SBOM** are counted next to the others. Some are normal, because a project keeps the archive of its latest scan and, from 0.31.1, that of its newest default branch scan when that is another scan. The second is dropped when the two together reach `SCAN_SOURCE_PROJECT_QUOTA_BYTES` (default 1 GiB). When no scan is left that can be matched and stored SBOMs are missing, the row is `degraded`: check that the workspace volume is mounted and was restored with the database. With `SCAN_SOURCE_RETENTION=none`, source scans do not count for this.
- **Container scans** are never matched again and not counted.
- **An upload has lost its original**: the newest SBOM upload of a branch has no stored file. Uploads are kept until their scan is deleted, so check the workspace volume, or upload the SBOM again. It is noticed when the scan's next turn to be matched comes.
- A stopped beat shows in the `beat` row, not here.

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
kept ([Moving the vulnerability verdicts](../installation/upgrade.md#sca-verdict-cutover-removal)).
It reads `GET /v1/admin/sca-verdict-cutover` and polls every minute.
Since 0.31.0 every project and check reads its verdicts from the finding
layer, so the counts show them as moved. The panel has nothing to arm or
start: the cutover beat of 0.30.x is gone.

- **Vulnerability verdicts on the finding layer**: one count row per state
  of a project and check (`cut_over` as **Moved**, and why the rest are
  not), the same counts as `bomlens_portal_sca_verdict_pairs` and the
  cutover script's `--check`. The subtitle says how many are left. A last
  row, **Of these, finalized**, counts the moved ones that were
  [finalized](../installation/upgrade.md#sca-verdict-finalize). A note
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

## Diagnostics file {#diagnostics}

**Download diagnostics** on **/admin/health** makes one JSON file about the state of the installation, to hand to whoever helps you find a problem. Only a super admin can make it. The dialog says what is in the file before you make it.

| In the file | Left out |
|---|---|
| Versions of the product, the database schema, PostgreSQL, Redis and Python | Passwords, tokens, keys, addresses, host names and paths |
| The state of each health component, with its code | The text beside a component, and every other error message |
| Vulnerability database age, queue lengths, how many workers answered, disk use | Worker names, volume paths, the address of the vulnerability database |
| Each scheduled task's state, its last run, how that run ended and the listed reason it was skipped | What a task recorded about projects, and its error text |
| Counts of waiting, running and finished scans, and of scan stages that were cut short | Names and email addresses of people, teams, projects, repositories and components |
| The main settings, as the backend container has them. One that is a choice, a number or on/off comes with its value | The value of an address, a name or a secret. The file says only whether it is set |
| The size of the main tables, as an order of magnitude | Exact row counts |

The file has the settings on the portal's own list, not all of them. One it does not name may still be set, and so may one that only a worker gets, such as `NPM_CONFIG_USERCONFIG`. Look for those in `.env` or in the values of the chart.

Each setting that comes with its value has a state beside it:

| State | Meaning |
|---|---|
| `default` | The value that applies is the default in the code |
| `set` | Another value applies. One that `docker-compose.yml` or the Helm chart fills in counts as `set` too, even when nobody changed `.env` |
| `overridden` | The value is valid, but another setting decides. The file shows what applies instead: `false` for a switch, and no value where none is in use |
| `invalid`, `out_of_range` | The portal cannot use what was written, or it is outside the range the file shows. What was typed is not shown |
| `not_shown` | A rate limit in a form the file does not write out, such as two limits at once |

These settings are used only together with another one. While that one does not allow it they read `overridden`, a default that nobody changed included, so a few of them are normal in every file:

| Setting | Used only with |
|---|---|
| `COMMIT_STATUS_PENDING_ENABLED`, `COMMIT_STATUS_FORGERY_CHECK_ENABLED` | `GATE_VERDICTS_ENABLED` |
| `DEPLOYMENT_RECORDS_ENABLED` | `SERVICES_ENABLED` |
| `EOL_REFRESH_ENABLED` | `EOL_ENABLED` |
| `MALICIOUS_REFRESH_ENABLED` | `MALICIOUS_ENABLED` |
| `LOGIN_THROTTLE_FAILURES` | `LOGIN_THROTTLE_ENABLED` |
| `QUEUE_BACKLOG_ALERT_ENABLED`, `SCAN_QUEUE_SLOT_COUNT` | `QUEUE_BACKLOG_METRICS_ENABLED` |
| `REACHABILITY_ENABLED` | `SCAN_SOURCE_RETENTION=latest` |
| `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED` | `SCAN_SCOPE_FILTER_ENABLED` |
| `SCAN_SCOPE_FILTER_MAVEN_ENABLED`, `SCAN_SCOPE_FILTER_NODE_ENABLED` | `SCAN_SCOPE_FILTER_ENABLED`, and `SCAN_ENGINE=inprocess` |
| `SCAN_EXECUTOR`, `SCANOSS_ENABLED` | `SCAN_ENGINE=inprocess` |
| `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT` | `SCAN_ENGINE=bomlens` |

`SCAN_HARD_TIME_LIMIT_SECONDS` also reads `overridden` when `SCAN_SOFT_TIME_LIMIT_SECONDS` raises it, with the raised number. All rate limits read `overridden` while `RATELIMIT_DISABLED` is on.

For addresses, names and secrets the file has only `configured`: whether the variable holds anything, a value from `docker-compose.yml` included. A percentage is rounded to one decimal. A value that is not on the portal's own list reads `other`. The size of a table reads `unknown` until PostgreSQL has collected statistics about it, which is common on a small or new installation.

**Open the file and check it before you hand it over, and give it only to someone you trust.** It has the state of security settings and exact versions. It is plain JSON. Short values are shown as they are, so a value made of digits only that somebody put into a number setting by mistake can appear when it fits that setting's range.

If a part cannot be read in time, the file is still made. `incomplete_sections` names those parts, and the part itself says `timeout`, `busy` or `error`. The PostgreSQL and Redis components can also say `refused`, `auth_failed`, or `unresolved` when their host name is not known, which with Docker Compose usually means that the container is not running. A vulnerability database whose `metadata.json` is damaged reads `error`; one that was never downloaded has the freshness `unknown`. The screen names them after the download. One server process makes one file at a time; a second request gets a `429` with `Retry-After`.

Every file made on the screen leaves an audit row (`diagnostics.exported`) before it is sent. If that row cannot be written, no file is sent. The row records that the file was sent out, not that it arrived, and a row can remain even when the answer was a `503`.

### On the server {#diagnostics-command}

The screen cannot give you the file while PostgreSQL is down, because the sign-in check and the audit row need it. The same file can be made on the server, whatever is down:

<!-- docs-uat: id=diagnostics-command kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose, in the directory of docker-compose.yml
docker-compose -f docker-compose.yml exec -T backend python -m scripts.diagnostics > diagnostics.json
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.diagnostics > diagnostics.json
```

When the backend container does not stay up, start one for the command: `docker-compose -f docker-compose.yml run --rm --no-deps -T --entrypoint python backend -m scripts.diagnostics > diagnostics.json`.

The command writes no audit row: whoever runs it already has access to the server. What could not be read is listed on the terminal, not in place of the file.

### When you need the logs too

The file says that something failed and what kind of failure it was, not the message. For a scan that fails, a task that ends in `failed`, or a component that reads `error`, look at the logs of that container as well (see [Logs](./logs.md)). Logs hold names, paths and addresses, so check them separately before you hand them over.

## Disk dashboard {#disk}

<!-- docs-uat: id=disk-api kind=api auth=admin url=/v1/admin/disk expect=status:200 tier=nightly -->
**/admin/disk** renders one card per filesystem the portal cares about. The cards in this release are: **workspace**, **trivy_db**, **root_fs** (the root filesystem of the backend container), **postgres**, **redis** (the API returns them as `items: AdminDiskItem[]` and the page renders one card per item). The earlier **dt_volume** card was removed when Dependency-Track was retired.

Each card has a warn threshold and a critical threshold:

| Threshold | Default | Effect |
|---|---|---|
| **Warn** | 80% | Yellow card, and an [alert to super admins](./alerting.md#operator-alerts) once it has lasted 15 minutes. |
| **Critical** | 90% | Red card, and an alert after 15 minutes at this level, also when the warning was already sent ([Notification triggers](#notification-triggers)). |

Override in `.env` (the compose file passes both on):

<!-- docs-uat: id=disk-threshold-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
DISK_THRESHOLD_WARNING_PCT=80
DISK_THRESHOLD_CRITICAL_PCT=90
```

Separately, the **scan disk-guard** uses a single `DISK_HARD_LIMIT_PCT` (default `95`) to **block new scans** when the workspace volume crosses that line. The two are separate on purpose: the dashboard warns earlier (80% / 90%), and the scan guard acts later (95%) so that the volume does not fill up completely.

From 0.31.1, set it in `.env`; on 0.31.0, set it for `backend`, `worker-default` and `worker-scan` in an [override file](../reference/env-variables.md#reading-order). Then create the containers again: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)). On Helm, put it in `env.extraEnv`.

<!-- docs-uat: id=disk-hard-limit-env kind=shell ctx=host tier=nightly waiver=env-config-snippet-not-a-command -->
```bash
# .env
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

Existing in-flight scans are **not** killed; only new submissions are rejected. This avoids losing work while the volume stops growing.

## What to do when disk fills up

### 1. Identify the offender

The scan workspace is the `workspace` volume, mounted at `/workspace` in the
containers. The production compose (`docker-compose.yml`) fixes that path, so
`WORKSPACE_HOST_PATH` in `.env` does not move it. A scan works in a `/workspace/<scan_id>/` directory. When the scan ends, it empties the directory except for `scan.log`, which [Download log](../user-guide/scans.md#scan-log-download) serves. A cleanup that runs every 30 minutes then removes the directory of a finished scan once it is older than `WORKSPACE_ORPHAN_MAX_AGE_SECONDS` (default 900), and one whose scan is no longer in the database after twice that time. It never touches a queued or running scan. A directory that holds more than `scan.log` after its scan ended comes from a worker that was stopped abruptly, and the same cleanup removes it. What stays for good are the top-level directories `scan-sources/` (for each project, the preserved source and SBOM of the latest scan and, from 0.31.1, of the newest default branch scan), `sbom-ingest/` (uploaded SBOMs), `sbom-signatures/` (signed SBOMs) and `archives/` (uploaded source archives).

<!-- docs-uat: id=disk-identify-offender kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml exec backend \
  sh -c 'du -sh /workspace/* | sort -h | tail -20'
```

Most often `scan-sources/` or `archives/` dominates the workspace.

Uploaded SBOMs are kept too, in `sbom-ingest/<project_id>/`, up to 32 MiB each (`SBOM_INGEST_MAX_BYTES`), because the [automatic re-match](./vulnerability-data.md#re-detection) reads them. Do not delete them by hand: a cleanup that runs every 6 hours removes a file more than 24 hours old whose scan was removed by [scan retention](../reference/env-variables.md), and scans with a release label are kept for good. The directory is part of the workspace, so workspace backups grow with it.

### 2. Free space

Do not delete files in `/workspace` by age: the four directories above are data the portal still uses. Deleting `scan-sources/` or `sbom-ingest/` removes the stored SBOMs behind the [automatic re-match](./vulnerability-data.md#re-detection), which then stops for those scans (`no_stored_sbom`), and it removes source viewing; deleting `sbom-signatures/` removes the signed SBOM downloads. Reduce the part that is large at its source instead:

- Shorten [scan retention](./scan-retention.md), so that old scans and their preserved sources are removed by the sweep.
- Lower `SCAN_SOURCE_PROJECT_QUOTA_BYTES` (preserved source per project, default 1 GiB), or set `SCAN_SOURCE_RETENTION=sbom-only` to keep only the SBOM.
- Lower `SOURCE_ARCHIVE_RETENTION_HOURS` (default 24) for `archives/`.

Apply a changed value by creating the containers again (`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`), so that `worker-engine` reads it too.

The cleanup removes the `/workspace/<scan_id>/` directories of finished scans by itself. To get the space back sooner, remove the directory of a scan that is no longer running (check **/admin/scans**). Its log can no longer be downloaded after that:

<!-- docs-uat: id=disk-free-space kind=shell ctx=host tier=nightly waiver=destructive-prune-on-production-compose -->
```bash
docker-compose -f docker-compose.yml exec backend rm -rf /workspace/<scan-id>/
```

### 3. Verify

After cleanup, **/admin/disk** updates within ~10 seconds. Once below the hard threshold, scans are accepted again automatically — no service restart needed.

### 4. Long-term remediation

- Move the workspace to a larger disk: [Keep the workspace in a host directory](#workspace-host-directory).
- If local backups are eating space, lower `BACKUP_RETENTION_DAYS` for the backups `scripts/backup.sh` writes, and delete manual backups you no longer need from **/admin/backup**. The nightly automatic backups are kept for a fixed 7 days and do not read `BACKUP_RETENTION_DAYS`.
- Move backups off-host (S3, NFS) and skip local pruning.

### Keep the workspace in a host directory {#workspace-host-directory}

Define the `workspace` volume so that it points at the directory. Do not mount
the directory on the services (`- /data/bomlens/workspace:/workspace`): the
BomLens engine, the default under compose, mounts the workspace by volume name,
and with a plain directory mount its scans fail with "the engine image could not
be started".

1. Create the directory. The containers run as uid 1000 and must be able to
   write to it; otherwise SBOM uploads return `500` and scans fail with
   `Permission denied`.

   ```bash
   sudo mkdir -p /data/bomlens/workspace
   sudo chown 1000:1000 /data/bomlens/workspace
   ```

2. Define the volume in an override file next to `docker-compose.yml`. Give it a
   new name, because Docker does not change a volume that exists:

   ```yaml
   # docker-compose.override.yml
   volumes:
     workspace:
       name: bomlens-portal_workspace_host
       driver: local
       driver_opts:
         type: none
         o: bind
         device: /data/bomlens/workspace
   ```

3. Name the same volume in `.env`, so the engine mounts it too:

   ```bash
   SCAN_WORKSPACE_VOLUME=bomlens-portal_workspace_host
   ```

4. The new directory starts empty. To keep the existing scan files, run
   `bash scripts/backup.sh` before steps 2 and 3, then restore that backup with
   `scripts/restore.sh`, which also recreates the containers. See
   [Backup & restore](./backup-and-restore.md).

## Notification triggers

When a volume stays at or above `DISK_THRESHOLD_WARNING_PCT` or `DISK_THRESHOLD_CRITICAL_PCT`, cannot be read or does not answer, for 15 minutes, every active super admin is notified. The PostgreSQL and Redis rows of the disk page are not part of this. On Kubernetes the root filesystem is not either. See [Alerts from the portal itself](./alerting.md#operator-alerts).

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
| `bomlens_portal_build_info` | `version`, `commit`, `built_at` | Which image is running. Always 1; the labels carry the information |
| `bomlens_portal_build_time_seconds` | | Unix time the running image was built, `0` when unknown |
| `bomlens_portal_broker_queue_backlog` | `queue` | Messages waiting in each Celery queue, read from the broker. Only with `QUEUE_BACKLOG_METRICS_ENABLED=true`. The `trustedoss.engine` queue is not counted |
| `bomlens_portal_scan_queue_wait_seconds` | | Age in seconds of the oldest scan still queued, `0` when none is. Only with `QUEUE_BACKLOG_METRICS_ENABLED=true` |
| `bomlens_portal_task_runs_24h` | `task`, `outcome` | Background task runs in the last day. `outcome=running` counts runs that started and never reported an end. The other values are under [How a run ended](#task-run-outcomes) |
| `bomlens_portal_task_run_duration_seconds_p50_24h` | `task` | Median duration of runs that finished in the last day |
| `bomlens_portal_task_run_duration_seconds_p95_24h` | `task` | Same at the 95th percentile |
| `bomlens_portal_vuln_db_last_update_timestamp_seconds` | | Unix time the vulnerability database was last updated upstream, `0` when none has been downloaded |
| `bomlens_portal_vuln_db_refresh_interval_hours` | | Configured hours between refresh attempts |
| `bomlens_portal_task_runs_last_recorded_timestamp_seconds` | | Unix time of the newest task-run row, `0` when the table is empty |
| `bomlens_portal_scans_finished_24h` | `status` | Scans that reached `succeeded`, `failed` or `cancelled` in the last day. The denominator for the three series below |
| `bomlens_portal_scan_stages_degraded_24h` | `stage`, `reason` | Scans finished in the last day on which an optional stage degraded, the same list the project Overview shows. A stage and reason pair appears once a scan in the window records it |
| `bomlens_portal_scan_scancode_skipped_24h` | `reason` | Scans finished in the last day on which license detection in the project's own files did not run. Turned off on purpose is not counted |
| `bomlens_portal_scan_license_lookups_skipped_24h` | `reason` | License lookups not made by scans finished in the last day, summed, so one scan that skipped 300 lookups counts 300 |
| `bomlens_portal_rematch_scans` | `state` | Current scan results by where they stand with the [automatic re-match](./vulnerability-data.md#re-detection): `current`, `overdue` (waiting too long, as defined for the [`vulnerability_rematch` probe](#health)), `failing` (as late, but tried since the last match without a result), `no_sbom` (the SBOM is not stored, so it cannot be matched) and `container` (never matched again). With the default `VULN_REMATCH_BATCH_SIZE` of 50, the runs get through about 600 scans in 72 hours. A lasting `overdue` count means the beat has stopped or there are more: check the beat, then raise it |
| `bomlens_portal_sca_verdict_pairs` | `state` | Projects and package gates (SCA, container) by where their vulnerability verdicts live: `cut_over` to the finding layer, or still on the scan rows and why: `pending` (the next run moves it), `unlinked_rows` (waiting for the link backfill), `no_baseline_scan` (no scan of the default branch yet, so set the default branch), `stale_baseline_scan` (the default branch scans are older than `SECURITY_CHECK_TARGET_RETIRE_DAYS` and newer scans are of other branches, so check the default branch), `upload_only` (only uploaded source archives, which no default branch helps), `no_unit_target` (no default branch scan says what it scanned), `units_held` (every image or SBOM subject dropped too many findings at once in its latest default branch scan), `states_disabled` (the finding workflow is off), `unit_already_judged` (a scan of the pair was already judged as a verdict unit before the move, so the move would not know what the unit holds; report it, it is not expected) |
| `bomlens_portal_sca_verdict_consistency_defects` | `check_type`, `kind` | What the daily consistency check of the vulnerability verdicts found, summed over projects. All zero on a healthy installation: `unlinked_rows` (scan rows of a moved pair that belong to no finding), `identity_verdict_not_cut_over` (a pair not moved, or moved back, whose findings still hold a person's verdict), `open_conflicts` (findings the identity backfill could not merge), `old_kind_pending_approvals` (requests still waiting on a scan row of a moved pair), `unjudged_scans` (default branch scans of a moved pair that were never judged), `untargeted_rows` (findings a unit's current scan shows that its judgment did not record). No samples until the check has run; the admin status (`GET /v1/admin/sca-verdict-cutover`, `consistency`) lists the pairs |
| `bomlens_portal_sca_verdict_consistency_checked_timestamp_seconds` | none | When that check last ran. No sample until it has run, or once its result is more than three days old |
| `bomlens_portal_sca_verdict_time_budget_pairs` | `repeated` | Left over from the cutover beat of 0.30.x, which counted the projects and package gates it rolled back for running past their time budget. Since 0.31.0 no beat runs the cutover, so nothing updates this series and its value does not change. Moving the remaining pairs is done with the cutover script ([Moving the vulnerability verdicts](../installation/upgrade.md#sca-verdict-cutover-removal)) |
| `bomlens_portal_beat_last_published_timestamp_seconds` | | Unix time beat last put a scheduled task on a queue |
| `bomlens_portal_beat_started_timestamp_seconds` | | Unix time the running beat started |
| `bomlens_portal_installed_timestamp_seconds` | | Unix time this installation was set up |
| `bomlens_portal_backup_auto_last_completed_timestamp_seconds` | | Unix time the last automatic backup finished. Manual backups do not count |
| `bomlens_portal_backup_last_restored_timestamp_seconds` | | Unix time a backup was last restored, in the portal or by `scripts/restore.sh`. Includes a restore in the portal that replaced the database and then failed to unpack the files |
| `bomlens_portal_audit_export_last_run_timestamp_seconds` | | Unix time of the last [audit export](./audit-log.md) run that completed, `0` when none has. Only with `AUDIT_EXPORT_URL` |
| `bomlens_portal_audit_export_last_advanced_timestamp_seconds` | | Unix time the export position last moved |
| `bomlens_portal_audit_export_oldest_pending_timestamp_seconds` | | Unix time of the oldest audit row not yet exported. No sample when none waits |
| `bomlens_portal_audit_export_pending_rows` | | Audit rows not yet exported, counted up to 10001 |
| `bomlens_portal_audit_export_lag_seconds` | | `AUDIT_EXPORT_LAG_SECONDS`. Only with `AUDIT_EXPORT_URL` |
| `bomlens_portal_schema_at_head` | | `1` when the database is at the revision this release expects, `0` when not |
| `bomlens_portal_rematch_uploads_without_original` | | Newest SBOM uploads whose stored original is gone |
| `bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds` | | Unix time the gate verdict repost last finished a run, `0` when none did in the last day. Only while `GATE_VERDICTS_ENABLED` |
| `bomlens_portal_engine_scans_queued` | | Scans queued for the BomLens engine, counted in the database (the engine queue also holds housekeeping messages). Only where the engine runs scans |
| `bomlens_portal_engine_queue_non_scan_messages` | | Engine queue messages beyond the queued scans (the clean-up sent every five minutes) |
| `bomlens_portal_engine_scan_started_within_limit` | | `1` when an engine scan started within the longest a scan may run |
| `bomlens_portal_engine_scan_time_limit_seconds` | | The longest a scan may run |
| `bomlens_portal_sign_in_failures_last_full_hour` | `outcome` | [Failed sign-ins](./users-and-teams.md#sign-in-failures) in the last hour that has ended: `wrong_password`, `wrong_code`, `account_paused` or `rate_limited`. Never an address or an account |
| `bomlens_portal_worker_build_answering` | | How many [`worker-build`](./scan-engine.md#build-worker) containers answered the last check of `worker-scan`, made every minute. Only with `SCAN_ENGINE=inprocess`, whose source scans fail at `0`. With several `worker-scan` containers, the last report. No sample when no `worker-scan` has reported for five minutes |
| `bomlens_portal_metrics_source_up` | `source` | `1` when `database`, `redis` or `disk` answered and every value the alert rules use was read from it, `0` when not |
| `bomlens_portal_metrics_optional_read_up` | `read` | The same for each other database count, so that a slow one is not read as the database being down |

A series that cannot be read has no sample, never a zero.
`bomlens_portal_metrics_source_up` names the source and
`bomlens_portal_metrics_optional_read_up` the count. While the database does
not answer at all, `bomlens_portal_build_info` has no sample either. A scrape
reads over database connections of its own and gives up after eight seconds.

No project, package, repository or person's name appears anywhere in the
output, and the list is held to a fixture in the repository, so a series
cannot be added without somebody deciding it is safe to publish.

The four task-run series are gauges over a fixed one-day window, not counters.
Task history is swept on a retention schedule, so a cumulative count would go
down when the sweep runs and a collector reads a falling counter as a restart.
The window is in the name because changing it changes what the series means.

The sign-in series covers a whole clock hour (UTC). Attempts from the last
seconds of an hour are added up to 15 seconds after it ends, and a rise shows
up a little over an hour after it begins at the latest. The screen shows the
hour that is still running.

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

### How a run ended {#task-run-outcomes}

Each execution of a background task is one row in the `task_runs` table, and
`outcome` says how it ended. [Scheduled tasks](./scheduled-tasks.md) shows the
runs on screen.


| `outcome` | Meaning |
| --- | --- |
| `succeeded` | The task finished |
| `skipped` | It ran and did no work. `skipped_reason` says why, for example `disabled` for a task that is switched off. Some tasks also report their own failure this way, see below |
| `retrying` | This attempt failed and another one follows, in a row of its own. None follows if the task is cancelled or expires while it waits |
| `failed` | It failed and is not run again. An alert on failed runs belongs here, not on `retrying` |
| `interrupted` | The portal learned that the run will not report an end. `result.detail_code` says how, when that is known: `task_run.redelivered` (its worker was stopped and the queue delivered the task again), `task_run.cancelled` or `task_run.expired` |
| empty | Still running, or its worker was stopped and nothing has noticed yet |

Scheduled tasks that refresh a catalog or the vulnerability database, and a few
others, do not end as `failed` when their work fails. They keep the data they have and
end as `skipped`, with a reason such as `trivy_failed`, `trivy_timeout`,
`feed_unavailable` or `unexpected:` and the exception's type. An alert on
`outcome="failed"` does not see these, and the metric does not carry the
reason, so read `skipped_reason` to tell them from `disabled`. For the
vulnerability database, alert on its age: the example rule
`TrustedOSSVulnDbStale` does.

For an interrupted run `finished_at` is when the portal noticed, so the run
stopped at that time or earlier; the duration series leaves these runs out. A
task that runs longer than the queue's delivery timeout is delivered again
while it is still working. Its row then reads `interrupted` until it ends and
writes its own result. No later delivery comes for a task whose worker was
stopped just as the task was being acknowledged, so such a row stays open.

`schedule_name` is the schedule entry that sent the run. It is empty for a run
that a person or another task started.

`error` says what a `failed` or `retrying` run raised: the exception's type,
the errors that caused it, and the place in the portal's code. The exception's
own message is stored only for a few types whose text the portal writes itself,
such as a notification that could not be delivered. For the others you see the
type and at most a status (an HTTP status, a system error, an SQL error code),
because a message can contain database values, URLs or command lines. In the
stored messages, passwords, tokens and API keys are replaced with `***`. Such a
filter knows only the forms it was written for, so treat the column as
you treat the logs. The full message is in the worker's log: search
it for the row's `celery_task_id`. The message is on the plain-text line
`Task <name>[<id>] raised ...`, or `Task <name>[<id>] retry: ...` for an attempt
that was retried.

Rows written before 0.32.0 are not changed: `error` and `schedule_name` are
empty in them, a retried attempt reads `failed`, a task that was switched off
can read `succeeded`, and a run whose worker was stopped can hold the result of
the run after it.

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
- `docker-compose logs --tail=500 backend | grep scan.disk_guard_blocked`: each refused scan, with the usage and the limit.
- `/admin/disk` API — per-card breakdown JSON (workspace, trivy_db, postgres, redis).
- Host: `df -h "$(docker info -f '{{.DockerRootDir}}')" && docker system df`. The first command shows the filesystem that holds Docker's volumes, which is where the workspace lives.
:::

On Kubernetes, see [Commands on Kubernetes](./oncall-runbook.md#kubernetes).

### Health page says everything is `healthy` but users complain

The dashboard is a snapshot of liveness, not full functionality. Liveness can pass while:

- The worker has accepted tasks but is hung on a sub-process (very rare). Restart the worker.
- The Trivy DB is on disk but has not been refreshed in a long time — see [Vulnerability data — Troubleshooting](./vulnerability-data.md#troubleshooting) for the weekly-refresh check.

### Disk gauge is wrong

The gauge reads the workspace volume from inside the backend container. If you pointed the volume somewhere else and did not recreate the containers, the gauge still shows the old one. Run `docker-compose stop`, `docker-compose rm -f`, then `docker-compose up -d`.

### Hard limit is too aggressive

Raise it. 95% is a conservative default for `DISK_HARD_LIMIT_PCT` that gives operators room to react before the host runs out. If your monitoring catches issues earlier, you can lower it. Routinely operating above the warn threshold (80%) is a sign you should add disk.

## Roadmap

The following affordances are referenced in early docs but are **not** shipped in this release:

- Liveness probes for `frontend` and `traefik`, and per container for the workers.
- WebSocket-streamed health updates (today the dashboard uses React Query polling).
- Multi-shot consecutive-miss state machine for components beyond the `vulnerability_data` row planned.

## See also

- [Vulnerability data (Trivy DB)](./vulnerability-data.md)
- [Backup & restore](./backup-and-restore.md)
- [Environment variables](../reference/env-variables.md)
