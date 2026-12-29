---
id: oncall-runbook
title: On-call runbook
description: First-response playbook for PagerDuty / production alerts targeting BomLens Portal.
sidebar_label: On-call runbook
---

# On-call runbook

Quick-reference playbook for the most common PagerDuty / notification
alerts against a production BomLens Portal stack. Each scenario lists:

- **Symptom** — what triggered the page
- **Customer impact** — what users can/cannot do right now
- **Diagnose** — exact commands to run (host + container)
- **Recover** — ordered remediation steps
- **Escalate** — when to wake the portal dev team

The PagerDuty alert names below are examples, not something this repository
wires up on its own: it publishes the underlying data (`/metrics`, Slack/Teams
webhooks) but ships no Prometheus server, Alertmanager, or paging
integration. See [Alerting](./alerting.md) for an example rule file that
produces alerts with these same names from an already-running Prometheus, and
for which scenarios below have no metric behind them yet.

All commands assume `docker-compose` V1 (hyphen) and a `bash` host shell.

:::tip Get a super-admin token (used by most curl examples)
<!-- docs-uat: id=oncall-auth-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-placeholder-creds -->
```bash
# Replace EMAIL/PASSWORD with the super-admin you created at install.
EMAIL=admin@example.com
PASSWORD=...
ACCESS_TOKEN=$(curl -fsS -X POST "https://<your-host>/auth/login" \
  -H "Content-Type: application/json" \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" | jq -r '.access_token')
```

For an account with multi-factor authentication turned on, the login answers `202` with `mfa_required` and an `mfa_token` instead of `access_token`, so `ACCESS_TOKEN` stays `null`. Use an account without it for these commands.
:::

## Scenario 1 — Trivy DB stale or missing

### Symptom
PagerDuty: `TrustedOSSVulnDbStale` (example rule, see [Alerting](./alerting.md)) or `BomLens Portal Trivy DB missing on worker`. The Trivy DB row of the **Data feeds** box on `/admin/health` shows the same freshness classification.

### Customer impact
- New scans CAN still be queued, but while the database is missing they fail at vulnerability matching and leave no result ([what each engine does](./vulnerability-data.md#db-missing)). A database that is only old does not stop scans on the in-process engine; the BomLens engine fails them past the allowed age.
- New CVE detections stop landing until the DB refresh succeeds.
- Existing `vulnerability_findings` rows are unchanged — the gap is forward-only.

### Diagnose
<!-- docs-uat: id=oncall-trivy-db-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 0. If METRICS_ENABLED, this is what actually fired the alert - confirms the
#    page before you go looking at the worker.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E 'bomlens_portal_vuln_db_(last_update_timestamp_seconds|refresh_interval_hours)'
# 1. Is the DB on disk?
docker-compose -f docker-compose.yml exec worker-scan \
  ls -lh /var/lib/trivy/db/
# 2. DB metadata (UpdatedAt timestamp)
docker-compose -f docker-compose.yml exec worker-scan \
  cat /var/lib/trivy/db/metadata.json
# 3. Recent download / refresh logs
docker-compose -f docker-compose.yml logs --tail=500 worker-scan worker-default | grep trivy_db
docker-compose -f docker-compose.yml logs --tail=500 beat | grep trivy_db_refresh
# 4. Outbound HTTPS to ghcr.io reachable? 401 means the connection works
#    (the registry root asks for credentials); no number or a timeout is the fault.
docker-compose -f docker-compose.yml exec worker-scan \
  curl -sS https://ghcr.io/v2/ -o /dev/null -w "%{http_code}\n"
```

### Recover (in order)
1. **Force a one-shot refresh** (preferred — single command, no restart):
   ```bash
   docker-compose -f docker-compose.yml exec worker-default \
     celery -A tasks.celery_app call trustedoss.trivy_db_refresh
   sleep 30
   docker-compose -f docker-compose.yml exec worker-scan \
     cat /var/lib/trivy/db/metadata.json | jq '.UpdatedAt'
   ```
2. **Wipe + re-download** (if metadata is corrupted):
   ```bash
   docker-compose -f docker-compose.yml exec worker-scan \
     rm -rf /var/lib/trivy/db
   docker-compose -f docker-compose.yml restart worker-scan
   ```
   The boot-time `trivy --download-db-only` runs and re-populates the directory within 1–3 minutes. With `TRIVY_DB_BOOTSTRAP_ON_START=false` (air-gapped installs) nothing downloads on boot, so the directory stays empty and scans have no vulnerability database until you put one back; do not wipe it there, replace it as described in [Vulnerability data](./vulnerability-data.md#air-gapped).
3. **Mirror fallback** (if `ghcr.io` is unreachable from the worker): point `TRIVY_DB_REPOSITORY` at your internal mirror — see [Vulnerability data — Air-gapped operation](./vulnerability-data.md#air-gapped).

After recovery, the automatic re-match finds the missed CVEs of source scans and uploaded SBOMs over its next runs. Container images have to be scanned again.

### Escalate
- If two refresh attempts fail with the same error, OR
- If the internal mirror itself reports `unauthorized` despite recent `trivy registry login`, OR
- If `metadata.json` exists but `Results` on a spot scan is empty across multiple ecosystems (suggests a schema mismatch).

Page the portal dev team with: worker logs (`docker-compose logs --tail=2000 worker-scan worker-default`), the `metadata.json` content, and the output of `trivy --version` from inside the worker.

## Scenario 2 — Auto-backup failed for 3 days

### Symptom
PagerDuty: `TrustedOSSAutoBackupNotSucceeding` (example rule, see [Alerting](./alerting.md)).

### Customer impact
- All in-portal data is at risk if the host crashes (no recent backup to restore from). Plan downstream tasks (compliance freezes, etc.) accordingly until a fresh backup lands.

### Diagnose

[Scheduled tasks](./scheduled-tasks.md) shows whether `daily-auto-backup` is late and why.

After the portal was stopped for more than three days, the alert fires an hour after the start and clears once the next scheduled backup has finished.

<!-- docs-uat: id=oncall-backup-beat-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-logs -->
```bash
# 0. If METRICS_ENABLED, these are the times that fired the alert: when the
#    last automatic backup finished (no line: none has), and when the
#    installation was set up or last restored. A restore from the app or with
#    scripts/restore.sh holds the alert for three days. A curl error is different: 404
#    means METRICS_ENABLED is off. Ask the backend directly, because Compose
#    does not route /metrics to the public address.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E '^bomlens_portal_(backup_|installed_|metrics_source_up)'
# 1. Celery Beat schedule heartbeat
docker-compose logs --tail=500 beat | grep daily-auto-backup
# 2. Worker logs for backup task runs
docker-compose logs --tail=2000 worker-security-check | grep 'backup\.' | tail -20
# 3. Backups on disk, newest first, and whether each is complete
curl -fsS "https://<your-host>/v1/admin/backup" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.items[0:5]'
# 4. Disk free on the backup volume (BACKUPS_ROOT is mounted at
#    /opt/trustedoss/backups in the backend container)
docker-compose -f docker-compose.yml exec backend df -h /opt/trustedoss/backups
```

### Recover
1. **Manual trigger** (UI: `/admin/backup` → **Run manual backup now**, or):
   ```bash
   curl -fsS -X POST "https://<your-host>/v1/admin/backup" \
     -H "Authorization: Bearer $ACCESS_TOKEN"
   ```
2. **If manual also fails — run the host backup script directly**:

   `scripts/backup.sh` is a **host** script: it shells out to
   `docker-compose ... exec` for `pg_dump` and tars the workspace mount, so run
   it on the host (not inside a container). It writes to `BACKUP_DIR` when set,
   otherwise `backups/<stamp>` under the repo root on the host. That directory is
   not the `backups-data` volume the daily job and the UI write to; see
   [Backup & restore](./backup-and-restore.md#what-is-in-a-backup).
   ```bash
   # From the deploy directory on the host (where docker-compose.yml + .env live).
   BACKUP_DIR=backups/debug-$(date +%Y%m%d-%H%M%S) bash scripts/backup.sh --no-prune 2>&1
   ```
   - `.env not found` → run from the deploy directory, or the install is incomplete.
   - `pg_dump` errors → `pg_dump` runs inside the postgres container, so the host needs no PostgreSQL client. Read `docker-compose logs postgres` and the script's output.
   - Disk full → see Scenario 4.

### Escalate
- If `bash scripts/backup.sh` fails for non-disk, non-permission reasons, OR
- If the most recent successful backup is older than 7 days (auto-purge window — restore options narrowing).

## Scenario 3 — Scan stuck in `running` for ≥ 4 hours

### Symptom
PagerDuty: `BomLens Portal scan running > 4h for project X`. No rule in [Alerting](./alerting.md#what-is-not-covered-here-and-why) produces this yet, since `/metrics` publishes a count of scans by status, not how long any one of them has been running, so this page currently has to come from your own query against the API or database rather than `/metrics`.

### Customer impact
- That project: blocked from new scans (one-running-at-a-time).
- Other projects: unaffected unless worker concurrency = 1 (default 2).

### Diagnose
<!-- docs-uat: id=oncall-scan-stuck-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
# 1. Which stage is it stuck at?
curl -fsS "https://<your-host>/v1/scans/<scan_id>" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.status, .progress_percent, .current_step'
# 2. In the default installation the BomLens engine runs the scan on worker-engine
#    (SCAN_ENGINE=bomlens). Look at its log; `celery inspect` does not reach it,
#    because remote control is turned off on that worker.
docker-compose logs --tail=200 worker-engine
docker-compose exec worker-engine ps -ef
# 3. With SCAN_ENGINE=inprocess the scan runs on worker-scan instead:
docker-compose exec worker-scan celery -A tasks.celery_app inspect active
docker-compose exec worker-scan ps -ef | grep -E 'scancode|trivy'
#    and its build tools on worker-build, one build at a time:
docker-compose logs --tail=100 worker-build
```

### Recover
1. **Force-cancel the scan** (preferred — no worker-wide impact):
   ```bash
   curl -fsS -X POST "https://<your-host>/v1/admin/scans/<scan_id>/cancel" \
     -H "Authorization: Bearer $ACCESS_TOKEN"
   ```
2. **If cancel doesn't release the task (worker truly hung)**:
   ```bash
   # Last resort - stops all in-flight tasks on this worker. Use worker-scan
   # instead of worker-engine when SCAN_ENGINE=inprocess. Without -t, the
   # stop waits up to the scan time limit (70 minutes) for the running scans.
   docker-compose restart -t 60 worker-engine
   ```
   Other in-flight scans on the same worker will be marked failed and require manual re-run.

### Escalate
- If the same project hangs at the same stage twice in a row (suggests a content-side issue: large git history, malformed lockfile, or `trivy sbom` timeout). Page portal dev team with `<scan_id>` and the last 200 lines of `worker-scan` logs filtered to that task.

## Scenario 4 — Host disk ≥ 95%

### Symptom
PagerDuty: `TrustedOSSWorkspaceDiskCritical` (example rule, see [Alerting](./alerting.md); covers only the workspace mount; a host-wide disk alert needs a node-level exporter, since `/metrics` does not publish that).

### Customer impact
- In-flight scans continue. New scans are **rejected** at the `DISK_HARD_LIMIT_PCT` threshold (default 95%): `POST /v1/projects/{id}/scans` answers `503` ("Workspace Disk Full"), and nothing is queued. A CI job retries later.

### Diagnose
<!-- docs-uat: id=oncall-disk-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-host-df -->
```bash
# 0. If METRICS_ENABLED, this is the workspace-mount half of what fired.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep bomlens_portal_workspace_disk_used_ratio
# 1. Host-wide: the filesystem that holds Docker's data, and Docker's own usage
df -h "$(docker info -f '{{.DockerRootDir}}')"
docker system df
# 2. Per-card breakdown via the portal
curl -fsS "https://<your-host>/v1/admin/disk" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq
# 3. Workspace breakdown (most common offender)
docker-compose exec worker-scan sh -c 'du -sh /workspace/*' | sort -h | tail -10
# 4. Postgres database size
docker-compose exec postgres psql -U trustedoss -d trustedoss \
  -c "SELECT pg_size_pretty(pg_database_size('trustedoss'));"
```

### Recover
1. **Find what holds the space, then reduce it at the source.** Do not delete files in `/workspace` by age. A cleanup removes a scan's working folder within about 45 minutes of its end, so what is old there is data the portal still uses: `scan-sources/` and `sbom-ingest/` hold the stored SBOMs behind automatic CVE re-matching (without one, re-matching stops for that scan with `no_stored_sbom`), `sbom-signatures/` holds signed SBOMs, and `archives/` serves source downloads. Deleting them loses those features.
   ```bash
   docker-compose exec worker-scan sh -c 'du -sh /workspace/* | sort -h'
   ```
   Then shrink the part that is large: shorten [scan retention](./scan-retention.md), lower `SCAN_SOURCE_PROJECT_QUOTA_BYTES` (per-project ceiling on preserved source, default 1 GiB) or set `SCAN_SOURCE_RETENTION=sbom-only` (keeps only the SBOM, so re-matching keeps working but the file tree is not kept), or lower `SOURCE_ARCHIVE_RETENTION_HOURS` (default 24). Apply a changed value by creating the containers again, as in step 4 below, so that `worker-engine` reads it too.
2. **Postgres bloat** (if `pg_database_size` > 2 GB and growth is recent): VACUUM the heavy tables. A plain `VACUUM` marks the space reusable without locking the tables. `VACUUM FULL` returns space to the disk, but it locks the table and needs free space for a full copy of it, so run it only in a maintenance window and not on a nearly full disk.
   ```bash
   docker-compose exec postgres psql -U trustedoss -d trustedoss \
     -c "VACUUM audit_logs, vulnerability_findings;"
   ```
3. **Trivy DB volume** (if `/admin/disk` shows `trivy_db` at fault): the Trivy DB is ~500 MB and should not grow further; if it has, prune the cache and re-download (`docker-compose -f docker-compose.yml exec worker-scan rm -rf /var/lib/trivy/db && docker-compose restart worker-scan`). Do not do this with `TRIVY_DB_BOOTSTRAP_ON_START=false`: nothing downloads on boot there, and the database stays missing.
4. **Temporary threshold raise** (only as a stop-gap, NOT a fix):
   ```bash
   # in .env (from 0.31.1): DISK_HARD_LIMIT_PCT=98
   docker-compose stop
   docker-compose rm -f
   docker-compose up -d
   ```
   On 0.31.0, set it for `backend`, `worker-default` and `worker-scan` in an [override file](../reference/env-variables.md#reading-order) instead. The backend and the workers read the value when their containers are created. Remove the line once space is free.

### Escalate
- After workspace cleanup, disk still > 90%, OR
- Postgres growth is from `audit_logs` doubling every 24 hours (root cause needed — possibly a runaway integration emitting events).

## Scenario 5 - Queue backlog alert fired

### Symptom
A Slack/Teams message titled "Queue backlog alert" for `trustedoss.scan` or `trustedoss.default` (the existing notification channels, this is not a new integration). `TrustedOSSEngineQueueBacklogHigh` is the same situation for scans waiting for the BomLens engine, whose service is `worker-engine`; it needs no switch besides `METRICS_ENABLED`, and there is no Slack/Teams message for it. `TrustedOSSEngineNotReading` is different: nothing reads the engine queue, so the engine worker is stopped or hung. Restart `worker-engine` rather than scaling it. The Slack/Teams message requires `QUEUE_BACKLOG_ALERT_ENABLED` + `QUEUE_BACKLOG_METRICS_ENABLED` to both be on; see [Environment variables - Queue backlog alert](../reference/env-variables.md) and [Docker Compose - Scan capacity](../installation/docker-compose.md#scan-capacity-sizing-and-scaling).

### Customer impact
- `trustedoss.scan`: new scans queue behind existing ones and take longer to start. Nothing fails outright, this is a capacity signal, not an error.
- `trustedoss.default`: notifications, backups, audit export, and ticket webhooks are delayed. If sustained, treat it as a possible stuck worker rather than pure overload (see Diagnose).

### Diagnose
<!-- docs-uat: id=oncall-queue-backlog-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 1. Current backlog and oldest-queued-scan wait (needs METRICS_ENABLED too)
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E 'bomlens_portal_broker_queue_backlog|bomlens_portal_scan_queue_wait_seconds|bomlens_portal_engine_scans_queued'
# 2. Are the worker-scan replicas actually up and consuming?
docker-compose -f docker-compose.yml ps worker-scan
docker-compose -f docker-compose.yml exec worker-scan celery -A tasks.celery_app inspect active
# 2b. The default engine's queue, trustedoss.engine, is not measured by the
#     metrics above. Count it in Redis and check the engine worker:
docker-compose exec redis redis-cli LLEN trustedoss.engine
docker-compose ps worker-engine
# 3. Recent scan throughput - are scans finishing, or piling up?
curl -fsS "https://<your-host>/v1/admin/scans?status=queued" \
  -H "Authorization: Bearer $ACCESS_TOKEN" | jq '.total'
```

### Recover
1. **This is arrival rate over capacity (the common case)**: scale the worker service the alert named. `worker-scan` for scan throughput, `worker-default` for everything else; scaling the wrong one does nothing (see the capacity guide linked above):
   ```bash
   # .env: WORKER_REPLICAS=4 (WORKER_DEFAULT_REPLICAS=N for worker-default), then
   docker-compose stop
   docker-compose rm -f
   docker-compose up -d
   ```
   In the default installation scans do not run on `worker-scan`. The BomLens engine runs them on `worker-engine`, whose concurrency is `ENGINE_CONCURRENCY` (default 2): raise it in `.env` and create the containers again (`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`). Scaling `worker-scan` speeds up scans only with `SCAN_ENGINE=inprocess`. The alert above does not measure the `trustedoss.engine` queue, so no alert comes when `worker-engine` falls behind.
2. **This is a stuck worker, not real load**: if `celery inspect active` shows a task that has been running far longer than a normal scan (compare against `SCAN_HARD_TIME_LIMIT_SECONDS`), follow Scenario 3's recovery steps for that scan first. Clearing the stuck task frees the slot without permanently adding capacity you don't need.
3. **Confirm it clears**: the alert re-fires on a cooldown (`QUEUE_BACKLOG_ALERT_COOLDOWN_SECONDS`, default 1h) while still breached, and stops once the backlog drops back at or under its threshold on a later beat tick (checked every 5 minutes).

### Escalate
- If scaling `worker-scan` does not bring the backlog down within one scan-duration cycle (suggests the bottleneck is elsewhere: disk, Postgres, or the broker itself), OR
- If the alert keeps re-firing (past its cooldown) for the same queue across multiple days.

## Scenario 6 - A worker restarts on boot with `task_registry.empty`

### Symptom
A worker container will not stay up. Its log ends with a line naming
`task_registry.empty`, or on the process's own stderr:

```
FATAL task_registry.empty: this worker registered none of the portal's tasks
```

Under Compose the service restarts in a loop; under Kubernetes the pod reports
CrashLoopBackOff. This has to page from your orchestrator's own restart-count
signal (Kubernetes, cAdvisor, `kube-state-metrics`), not from `/metrics`: a
worker crash-looping on boot never reaches the code that endpoint lives in
long enough to be scraped. See [Alerting](./alerting.md#what-is-not-covered-here-and-why).

The container exits with **78**. If the log shows nothing at all, that number
alone is the diagnosis: the worker stopped because it had none of the portal's
tasks. A plain `1` is what the process reports for almost any other reason it
dies, so 78 is reserved for this one and every step of the refusal is written
to survive an output failure.

### Customer impact
Scans queued for that worker do not run. They stay queued rather than
disappearing, which is the point of the worker stopping: a worker with no tasks
that keeps running takes those messages, cannot execute them, and discards
them, and a healthy worker started afterwards finds nothing left to do.

If another worker of the same kind is healthy it will pick the work up and
there is no customer impact at all, only a restarting container.

### Diagnose
The worker's task list is built from an include list in the application, so
this is a deployment or packaging fault rather than a configuration one. It
means either that the list is empty or that no module on it imported.

<!-- docs-uat: id=oncall-task-registry-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 1. What the worker says on the way down
docker-compose -f docker-compose.yml logs --tail=50 worker-scan | grep -i task_registry
# 2. Whether the modules import at all in that image
docker-compose -f docker-compose.yml run --rm --entrypoint python worker-scan \
  -c "from tasks.celery_app import celery_app; celery_app.loader.import_default_modules(); \
      print(len([t for t in celery_app.tasks if t.startswith('trustedoss.')]))"
```

The second command prints the count the guard would see. A healthy image prints
a number in the dozens. Zero, or a traceback, is the fault.

### Recover
1. **A mismatched or partial image**: pull the tagged image again and recreate
   the service. An image built from an incomplete tree is the usual cause.
2. **A module that fails to import**: the second command above prints the
   traceback. That is a defect in the release rather than something to
   configure around; roll back to the previous tag.

### Escalate
Immediately if the second command shows a traceback on an official release
image: every worker of that kind in every deployment on that tag is affected.

## Scenario 7 - Redis readiness field reports `degraded` {#redis-degraded}

### Symptom
`GET /health/ready` keeps returning `200`, but its body carries
`"redis": "degraded"` instead of `"ok"`. This is not itself a PagerDuty
trigger, since nothing pages on it today - the field lives on `/health/ready`,
not `/metrics`, so it is also not in [Alerting](./alerting.md)'s example rule
file - but it shows up while diagnosing something else (a support ticket
about slow or missing rate limiting, or a sweep from Scenario 5's
queue-backlog investigation that turns out to be Redis-shaped), or an
operator adds their own monitor on the field and it fires.

### Customer impact
None of the request path's controls fail closed on Redis, so nothing stops
working. What degrades silently:

- **Rate limiting** (`core/ratelimit.py`) and the **login-guess throttle**
  (`core/login_throttle.py`) both fail open: every request is allowed as if
  it had never been rate-limited, for as long as Redis stays unreachable.
- The **WebSocket connection registry** (`core/ws_registry.py`) also fails
  open: a new connection is admitted uncapped rather than refused, and the
  per-user/global connection caps are not enforced for as long as Redis
  stays unreachable. Live scan-progress streaming itself is unaffected
  either way, since scan state lives in Postgres.
- Anything else in the deployment that reads Redis (Celery's broker/result
  backend) is a separate failure with its own symptoms. A queue backlog
  alert (Scenario 5) is the more likely page for that, not this field.

`redis` is a live ping and can read `"ok"` on a check that happens to land
between failures. When present, the response also carries a
`redis_fail_open` object (`{"ratelimit": {...}, "login_throttle": {...},
"ws_registry": {...}}`, each entry shaped `{"count": N, "last_degraded_at":
"<ISO 8601>", "worker_pid": P}`), one entry per control that has actually
fallen back to fail-open on the request path, independent of this call's
own ping. Its absence means none of the three controls has degraded since
the process started; a non-empty `last_degraded_at` older
than the current `redis: "ok"` reading is the signature of an intermittent
problem (a flaky network path, a misconfigured `REDIS_URL` password that
some commands reject and others do not) rather than the outage having
already ended.

This state is per-process: with `UVICORN_WORKERS` greater than 1, each
worker keeps its own copy, and one HTTP response only reflects whichever
worker answered it. `worker_pid` names that worker, so polling the endpoint
a few times and seeing the field appear, disappear, and reappear under
different `worker_pid` values means several workers have each independently
hit the outage, not that it started and stopped repeatedly. Nothing here
aggregates counts across workers; add up `count` per `worker_pid` by hand if
that total is needed.

### Diagnose
<!-- docs-uat: id=oncall-redis-degraded-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-placeholder-creds -->
```bash
# 1. Confirm the field and read the schema-readiness side too (this endpoint
#    is unauthenticated - no token needed).
curl -fsS https://<your-host>/health/ready | jq

# 2. Is Redis actually unreachable from the backend container?
docker-compose -f docker-compose.yml exec backend python -c \
  "from redis import Redis; from core.config import redis_url; print(Redis.from_url(redis_url(), socket_timeout=1).ping())"

# 3. Is the Redis container itself up?
docker-compose -f docker-compose.yml ps redis
docker-compose -f docker-compose.yml logs --tail=100 redis
```

### Recover
1. **Redis container down or restarting**: bring it back
   (`docker-compose up -d redis`) and confirm step 2
   above returns `True`. `/health/ready`'s `redis` field flips to `"ok"` on
   the next poll: there is no cache to clear or service to restart on the
   backend side, the field is read live on every request.
2. **Redis up but unreachable from `backend`** (network policy, DNS, wrong
   `REDIS_URL`): fix the network path or the URL and redeploy the backend
   config; this is the same `REDIS_URL` the rate limiter and login throttle
   use, so fixing it restores all three at once.
3. **Redis up and reachable, field still `degraded`**: the probe uses a 1s
   connect/socket timeout (`core/readiness.py`), so a Redis under enough load
   to answer `PING` slower than that will also read as degraded. Check Redis's
   own latency/CPU before assuming a network fault.

### Escalate
Only if `degraded` persists for an extended period (hours) with no
corresponding Redis outage found in steps 2-3 above. That is a bug in the
probe itself, not an infrastructure incident.

## Scenario 8 - Metrics cannot read a source {#metrics-source}

### Symptom
`TrustedOSSMetricsSourceUnreadable`, with the `source` label `database`,
`redis` or `disk`. The series that source feeds have no sample, so their rules
are quiet until it reads again. `TrustedOSSMetricsReadFailing` (warning) is
narrower: one database count, named in its `read` label, keeps failing while
the database itself answers.

### Diagnose
<!-- docs-uat: id=oncall-metrics-source-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
# 1. Which source, and what the backend logged about it.
docker-compose -f docker-compose.yml exec -T backend \
  sh -c 'curl -fsS -H "Authorization: Bearer $METRICS_TOKEN" http://localhost:8000/metrics' \
  | grep -E '^bomlens_portal_metrics_(source_up|optional_read_up)'
docker-compose -f docker-compose.yml logs --tail=2000 backend | grep -E 'metrics_(database|redis|vuln_db)|admin\.disk'
# 2. database
docker-compose -f docker-compose.yml exec postgres pg_isready -U trustedoss -d trustedoss
# 3. redis
docker-compose -f docker-compose.yml exec backend python -c \
  "from redis import Redis; from core.config import redis_url; print(Redis.from_url(redis_url(), socket_timeout=1).ping())"
# 4. disk
docker-compose -f docker-compose.yml exec backend df -h /workspace
```

### Recover
Start or repair the store that failed (`docker-compose -f docker-compose.yml up -d postgres redis`), or restore the workspace mount. `pg_isready` only shows that PostgreSQL accepts connections. A `database` source that reads 0 while it succeeds has a read that failed: the log line `metrics_database_read_failed` names the read and the error type, for example a time limit (`TimeoutError`, check the load and locks on the database), a missing grant or table (`ProgrammingError`, check the application role's privileges and the schema revision) or too many connections. A failing count in `TrustedOSSMetricsReadFailing` is read the same way; on a large installation it is usually the time limit, and the other metrics are unaffected.

## Scenario 9 - Scheduled tasks stopped {#scheduler-stopped}

### Symptom
`TrustedOSSBeatNotPublishing`, `TrustedOSSBeatNeverPublished` or
`TrustedOSSGateVerdictRepostStalled`. Backups, database refreshes and other
scheduled work do not happen, and no task fails.

### Diagnose
<!-- docs-uat: id=oncall-beat-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
docker-compose -f docker-compose.yml ps beat worker-default
docker-compose -f docker-compose.yml logs --tail=200 beat
docker-compose -f docker-compose.yml logs --tail=500 worker-default | grep gate_verdict_repost
```

### Recover
`docker-compose -f docker-compose.yml up -d beat`, or `restart beat` when it runs but logs no `Scheduler: Sending due task`. Only one beat may run. For the repost, check that `worker-default` is up: [Scheduled tasks](./scheduled-tasks.md) shows the last run.

## Scenario 10 - Audit export stopped {#audit-export-stopped}

### Symptom
`TrustedOSSAuditExportNotRunning` or `TrustedOSSAuditExportStuck`. Audit rows
stay in the portal; the collector falls behind.

### Diagnose
<!-- docs-uat: id=oncall-audit-export-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
docker-compose -f docker-compose.yml logs --tail=2000 worker-default | grep audit_export
# A session left in a transaction holds the export back.
docker-compose -f docker-compose.yml exec postgres psql -U trustedoss -d trustedoss \
  -c "SELECT pid, usename, state, xact_start FROM pg_stat_activity WHERE xact_start IS NOT NULL ORDER BY xact_start LIMIT 5"
```

### Recover
Fix the collector when the log shows a rejected or unreachable delivery. End a session that has been in a transaction for hours once you know what it is. Rows are sent in order after that; none is skipped.

## Scenario 11 - Database schema behind {#schema-behind}

### Symptom
`TrustedOSSSchemaBehind`, usually after an upgrade that did not finish.

### Diagnose
<!-- docs-uat: id=oncall-schema-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
curl -sS -i "https://<your-host>/health/ready"
docker-compose -f docker-compose.yml logs --tail=500 backend | grep -i -E 'alembic|readiness'
```

### Recover
Finish the upgrade with `scripts/upgrade.sh` ([Upgrade](../installation/upgrade.md)). Do not downgrade the schema.

## Scenario 12 - Stored upload lost {#upload-lost}

### Symptom
`TrustedOSSUploadOriginalLost`. The newest SBOM upload of a branch has no
stored file, so new CVEs are not matched against it.

### Diagnose
<!-- docs-uat: id=oncall-upload-lost-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose -->
```bash
docker-compose -f docker-compose.yml exec backend ls /workspace/sbom-ingest
```

### Recover
Upload the SBOM again, or restore the workspace from a backup ([Backup and restore](./backup-and-restore.md)). The alert clears once the newer upload is the current result.

## Scenario 13 - Build worker does not answer {#build-worker-not-answering}

### Symptom
`TrustedOSSBuildWorkerNotAnswering`. `worker-scan` has not reached
[`worker-build`](./scan-engine.md#build-worker) for fifteen minutes. **Administration >
System Health** shows `worker_build` as `down`. The rule applies with
`SCAN_ENGINE=inprocess` only.

### Customer impact
New source scans fail and name `worker-build`. Container and SBOM scans go on.

### Diagnose
<!-- docs-uat: id=oncall-build-worker-check kind=shell ctx=host tier=nightly waiver=runbook-diagnostic-prod-compose-worker -->
```bash
# 1. Is it running? When it refuses to start it says why.
docker-compose -f docker-compose.yml ps worker-build
docker-compose -f docker-compose.yml logs --tail=100 worker-build
# 2. What worker-scan sees
docker-compose -f docker-compose.yml logs --since=1h worker-scan | grep build_worker
```

### Recover
1. **It is stopped**: `docker-compose up -d worker-build`.
2. **It does not start**: its log names the reason, for example a setting of the portal that it must not have. Remove the setting from `worker-build` in your override file, then create the container again: `docker-compose rm -sf worker-build`, then `docker-compose up -d worker-build`.
3. **It runs but is not used**: `WORKER_BUILD_URL` is empty or missing on `worker-scan`, `worker-build` has the request key of another `SECRET_KEY`, or one of several was started without `WORKER_BUILD_PUBLIC_KEY`. The error of a failed scan says which. See [more than one build at a time](../installation/docker-compose.md#build-worker-capacity).
4. Start the failed scans again.

## Commands on Kubernetes {#kubernetes}

The scenarios above show Compose commands. On a Helm install the same checks use `kubectl`. Every workload carries the label `app.kubernetes.io/component=<service>`, where `<service>` is the Compose service name (`backend`, `worker-scan`, `worker-build`, `worker-engine`, `worker-default`, `worker-security-check`, `beat`, `postgres`, `redis`, `frontend`), so the commands do not depend on the release name:

| Compose | Kubernetes |
|---|---|
| `docker-compose logs --tail=200 worker-engine` | `kubectl -n trustedoss logs -l app.kubernetes.io/component=worker-engine --tail=200` |
| `docker-compose exec backend <command>` | `kubectl -n trustedoss exec $(kubectl -n trustedoss get deploy -l app.kubernetes.io/component=backend -o name) -- <command>` |
| `docker-compose restart worker-engine` | `kubectl -n trustedoss rollout restart deployment -l app.kubernetes.io/component=worker-engine` |
| `docker-compose ps` | `kubectl -n trustedoss get pods` |
| `WORKER_REPLICAS=4` in `.env` | set `worker.scan.replicaCount` (scans with `SCAN_ENGINE=inprocess`) or `worker.engine.replicaCount` (the default engine) and run `helm upgrade` with the values you installed with, see [Helm](../installation/helm.md) |
| change a value in `.env` | change the Helm values (or `env.extraEnv`) and run `helm upgrade` with the same `-f` files and `--set` values you installed with |

Settings that the chart has no value for, such as `DISK_HARD_LIMIT_PCT`, go into the `env.extraEnv` map of the values file, which reaches the backend, the workers and the beat.

## Standard escalation form

When paging the portal dev team, attach:

- Scenario number and PagerDuty alert URL.
- Portal version: the `IMAGE_TAG` in `.env`, or the `bomlens_portal_build_info` series on `/metrics`.
- Last 2000 lines of the relevant container: `docker-compose logs --tail=2000 <svc>`
- For Trivy DB issues: the worker's `/var/lib/trivy/db/metadata.json` content and `docker-compose logs --tail=500 worker-scan worker-default | grep trivy_db`.
- For scan issues: `<scan_id>` and `/v1/scans/<scan_id>` full JSON.

## See also

- [Hardening](./hardening.md) - the checklist to work through before this runbook is needed for real traffic.
- [Postgres sizing and connection tuning](./postgres-tuning.md) - the connection-budget model behind the `connection_budget.over_max_connections` warning.
- [Alerting](./alerting.md) - the example Prometheus rules behind the PagerDuty alert names above, and which scenarios have none yet.
- [Vulnerability data (Trivy DB)](./vulnerability-data.md) — DB lifecycle and troubleshooting.
- [Backup and restore](./backup-and-restore.md) — backup retention + restore flow.
- [Disk and health](./disk-and-health.md) — disk threshold model + Health dashboard.
- [Docker Compose - Scan capacity](../installation/docker-compose.md#scan-capacity-sizing-and-scaling) - slot capacity formula and scaling `worker-scan` / `worker-default`.
