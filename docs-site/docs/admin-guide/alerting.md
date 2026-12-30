---
id: alerting
title: Alerting
description: Example Prometheus alerting rules covering the /metrics series this deployment already publishes, and which on-call runbook scenarios each one maps to.
sidebar_label: Alerting
---

# Alerting

This repository ships an operational [metrics endpoint](./disk-and-health.md#metrics)
(`/metrics`, off by default) but no Prometheus server, Alertmanager, or paging
integration - those are yours to run and configure. This page ships one thing
to close that gap: an example rule file covering the series `/metrics`
already publishes, so the [on-call runbook](./oncall-runbook.md)'s named
alerts have something real behind them instead of assuming a page arrived
with context. The portal also
[tells super admins about a few problems itself](#operator-alerts).

Download: [`bomlens-portal-alerts.rules.yml`](/prometheus/bomlens-portal-alerts.rules.yml)

This file needs BomLens Portal 0.32.0 or later. An earlier portal does not
publish most of the series it watches, so those rules stay quiet;
`TrustedOSSMetricsSourceMissing` reports that. This site can show a newer file
than your release, so check the version before you copy it.

## Load it

Replace `<your-host>` with the address of your portal.

Drop the file where your Prometheus server's `rule_files` glob picks it up
and reload:

```yaml
# prometheus.yml
rule_files:
  - /etc/prometheus/rules/bomlens-portal-alerts.rules.yml
scrape_configs:
  - job_name: bomlens-portal
    metrics_path: /metrics
    # bearer_token: "<METRICS_TOKEN, if you set one>"
    static_configs:
      # Compose does not route /metrics publicly: attach Prometheus to the
      # `trustedoss` network. Through the Helm Ingress, use `scheme: https`
      # and "<your-host>:443" instead.
      - targets: ["backend:8000"]
```

Wiring the firing alerts to a page (Alertmanager routes, PagerDuty/Slack
receivers, and so on) is a separate step this file does not attempt - every
deployment's paging setup is different, and the runbook only needs an alert
*name* to reference, not a specific receiver.

Rules with a `for:` read their series over a few minutes
(`last_over_time`, or an average for the up/down series), so a missed scrape
does not start the count again. The ranges suit a scrape every minute, the
Helm chart's default. If yours is longer, widen the ranges and `for:`
together: some rules may otherwise never fire when scrapes are missed.

Copy the file again when you upgrade. A portal from this release answers a
scrape while its database is down, so a rule file from an earlier release
learns of it only from `TrustedOSSMetricsAbsent`.

## What each rule covers

| Rule | Series | Runbook scenario |
|---|---|---|
| `TrustedOSSMetricsAbsent` | `bomlens_portal_build_info` (absent for 10 minutes: the scrape stopped, the database does not answer, or the rules name series this release does not publish) | (no numbered scenario) |
| `TrustedOSSMetricsSourceMissing` | `bomlens_portal_build_info` without `bomlens_portal_metrics_source_up` (a portal older than 0.32.0) | (no numbered scenario) |
| `TrustedOSSVulnDbStale` | `bomlens_portal_vuln_db_last_update_timestamp_seconds`, `bomlens_portal_vuln_db_refresh_interval_hours` | [Scenario 1](./oncall-runbook.md#scenario-1--trivy-db-stale-or-missing) |
| `TrustedOSSTaskRunRecorderStalled` | `bomlens_portal_task_runs_last_recorded_timestamp_seconds` | (no numbered scenario - see disk-and-health.md's own callout on this series) |
| `TrustedOSSAutoBackupNotSucceeding` | `bomlens_portal_installed_timestamp_seconds`, `bomlens_portal_backup_auto_last_completed_timestamp_seconds`, `bomlens_portal_backup_last_restored_timestamp_seconds` | [Scenario 2](./oncall-runbook.md#scenario-2--auto-backup-failed-for-3-days) |
| `TrustedOSSWorkspaceDiskCritical` | `bomlens_portal_workspace_disk_used_ratio` (the rule fires above 0.95, so exactly 95% does not fire; the scan guard already blocks new scans at 95%) | [Scenario 4](./oncall-runbook.md#scenario-4--host-disk--95) |
| `TrustedOSSScanQueueBacklogHigh` / `TrustedOSSDefaultQueueBacklogHigh` | `bomlens_portal_broker_queue_backlog` (opt-in, `QUEUE_BACKLOG_METRICS_ENABLED`) | [Scenario 5](./oncall-runbook.md#scenario-5---queue-backlog-alert-fired) |
| `TrustedOSSEngineQueueBacklogHigh` | `bomlens_portal_engine_scans_queued` (only where the BomLens engine runs scans) | [Scenario 5](./oncall-runbook.md) |
| `TrustedOSSEngineNotReading` | `bomlens_portal_engine_queue_non_scan_messages`, `bomlens_portal_engine_scan_started_within_limit`, `bomlens_portal_engine_scan_time_limit_seconds` | [Scenario 5](./oncall-runbook.md) |
| `TrustedOSSBuildWorkerNotAnswering` | `bomlens_portal_worker_build_answering` (only with `SCAN_ENGINE=inprocess`) | [Scenario 13](./oncall-runbook.md#build-worker-not-answering) |
| `TrustedOSSMetricsSourceUnreadable` | `bomlens_portal_metrics_source_up` | [Scenario 8](./oncall-runbook.md#metrics-source) |
| `TrustedOSSMetricsReadFailing` (warning) | `bomlens_portal_metrics_optional_read_up` | [Scenario 8](./oncall-runbook.md#metrics-source) |
| `TrustedOSSBeatNotPublishing` / `TrustedOSSBeatNeverPublished` | `bomlens_portal_beat_last_published_timestamp_seconds`, `bomlens_portal_beat_started_timestamp_seconds` | [Scenario 9](./oncall-runbook.md#scheduler-stopped) |
| `TrustedOSSGateVerdictRepostStalled` | `bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds` (only while `GATE_VERDICTS_ENABLED`) | [Scenario 9](./oncall-runbook.md#scheduler-stopped) |
| `TrustedOSSAuditExportNotRunning` / `TrustedOSSAuditExportStuck` | `bomlens_portal_audit_export_*` (only with `AUDIT_EXPORT_URL`) | [Scenario 10](./oncall-runbook.md#audit-export-stopped) |
| `TrustedOSSSchemaBehind` | `bomlens_portal_schema_at_head` | [Scenario 11](./oncall-runbook.md#schema-behind) |
| `TrustedOSSSignInFailuresHigh` (warning) | `bomlens_portal_sign_in_failures_last_full_hour`. The threshold is a starting point, set it above your normal weeks | (no numbered scenario, see [Sign-in failures](./users-and-teams.md#sign-in-failures)) |
| `TrustedOSSUploadOriginalLost` | `bomlens_portal_rematch_uploads_without_original` | [Scenario 12](./oncall-runbook.md#upload-lost) |

Each threshold either matches a documented app default exactly (the disk and
queue-backlog rules) or is a starting point the rule file's own comment says
how to retune (vulnerability-database staleness, task-recorder stall). None
of them is tuned against a real production fleet - read the comment next to
each `expr:` before trusting the number.

## Alerts from the portal itself {#operator-alerts}

Every five minutes the portal looks at its own disks, automatic backup, audit
export and background schedule, and tells every active super admin when one of
them needs a hand. There is nothing to switch on.

| Alert | When | Told again | Opens |
|---|---|---|---|
| Disk, warning | A volume reaches `DISK_THRESHOLD_WARNING_PCT` | After 7 days | `/admin/disk` |
| Disk, critical | A volume reaches `DISK_THRESHOLD_CRITICAL_PCT`, cannot be read or does not answer | After 24 hours | `/admin/disk` |
| Automatic backup | The health page shows the backup as failed or overdue | After 24 hours | `/admin/health` |
| Audit log export | The health page shows the export as stopped. Not watched without `AUDIT_EXPORT_URL` | After 24 hours | `/admin/health` |
| Scheduled tasks | An entry of the default or security check queue was due and did not start, also after the time a long task may hold the queue | After 7 days | `/admin/tasks` |
| Source matching | [Matching](./source-matching.md#unavailable) is paused because the match service kept failing. Not watched without a service that is turned on | After 24 hours | `/admin/source-match` |

- A problem is told once it has lasted 15 minutes. New problems of the same row
  found by one check share one message.
- A volume that goes from warning to critical is told once more, after 15 minutes
  at critical.
- The end is told after 30 minutes without a problem, once everything told before
  in that group is over. A relapse within the 30 minutes is the same problem and is not
  told.
- A volume that does not answer counts as one that cannot be read. One slow answer is
  not told: it has to last the 15 minutes too. Any other value that cannot be read
  for a while neither starts nor ends an alert.
- After a restore, everything is watched from the start. That includes one that
  replaced the database and then failed to unpack the files.

Each super admin gets it in the inbox and by email, as their
[preferences](../user-guide/notifications.md#preferences) allow. Slack and Teams get one
message, whatever the number of admins. The [ticket webhook](./ticket-integration.md)
gets the event `operator_alert` for a new problem only, not for a repeat or
the end. [Routing rules](../user-guide/notifications.md#routing-rules) do not
apply: an alert belongs to no project.

### What these alerts cannot tell you {#operator-alerts-limits}

They run on the parts they watch. Use the rules on this page as well, from a
Prometheus outside the portal, because the alerts stop when:

- beat, Redis, PostgreSQL or the worker of the default queue stops, or
- the default queue is always more than five minutes behind. A check that
  waited that long is dropped.

They also miss or misjudge the following:

- **Kubernetes:** the disk of the node and the volume of the backup job are not
  watched. The vulnerability database cache is watched only as the worker of the default queue
  sees it, so with a volume per pod the others can fill up unnoticed. The same goes for
  the workspace with `workspace.persistence.enabled=false`.
- **A restore** that is still unpacking files can alert about the state before
  it. A restore from the command line whose audit entry could not be
  written is not noticed, and alerts continue from the restored records.
- **Runs that fell due while the portal was down** are not told. The
  [Scheduled tasks](./scheduled-tasks.md) screen shows them as Missed.
- **A notice that could not be queued within an hour** is dropped. A problem that
  goes on is told again, and a problem nobody was told about gets no notice of its end.
  Once an alert was queued for at least one receiver, it is not dropped, and neither is
  the notice that the problem is over. Everybody gets both, in that order, once the
  queue works again, however late.
- **Slack, Teams and email** can, rarely, get a message twice: when queuing it was
  interrupted and the first copy was still being sent. The inbox and the
  ticket webhook get it once, unless Redis refused writes at the time.
- **Scheduled tasks** are not told with `TASK_RUN_RETENTION_DAYS=0`: with no run
  history, a missing run proves nothing.
- **Email** needs a mail server of your own. `.env.example` names one as an
  example, so clear `SMTP_HOST` if you do not send mail. Otherwise the portal
  tries that server for each alert, and the attempts show as failed.

## What is NOT covered here, and why {#what-is-not-covered-here-and-why}

Three runbook scenarios have no example rule:

- **Scenario 3** (scan stuck running for hours): no series tracks how long
  the oldest running scan has been running. `bomlens_portal_scans_total{status=...}`
  is a count, not an age.
- **Scenario 6** (a worker crash-loops on boot): this is a container restart
  signal your orchestrator already has (Kubernetes' own restart count,
  `cAdvisor`, `kube-state-metrics`), not something this application's own
  `/metrics` can see from inside a process that never finishes starting.
- **Scenario 7** (Redis `degraded` on `/health/ready`): which controls fell
  back to fail-open is tracked in each process and is not published.
  `TrustedOSSMetricsSourceUnreadable` covers Redis not answering at all.

A worker that stops has no rule of its own either. Beat keeps publishing, so
watch `TrustedOSSTaskRunRecorderStalled` and, with
`QUEUE_BACKLOG_METRICS_ENABLED`, the queue rules.
`TrustedOSSBuildWorkerNotAnswering` also needs a running `worker-scan`, which
reports on `worker-build`. With several `worker-scan` containers only the last
report is kept. If they reach `worker-build` differently, the value can change
from one report to the next and the rule may not fire.

With the BomLens engine that rule stays quiet. Only Go reachability analysis
uses `worker-build` there, and a scan keeps its result without it. To watch for
it, alert on
`bomlens_portal_scan_stages_degraded_24h{stage="reachability",reason="unavailable"}`.

Filing a gap here beats a rule that looks like it covers a scenario but
quietly does not.

## See also

- [Disk and health - Scraping metrics](./disk-and-health.md#metrics): the full series list, and why two of them (vulnerability-database staleness, the task-run recorder) are called out as worth an alert.
- [On-call runbook](./oncall-runbook.md): what to do once one of these fires.
- [Environment variables](../reference/env-variables.md): `METRICS_ENABLED`, `METRICS_TOKEN`, `QUEUE_BACKLOG_METRICS_ENABLED`, and the queue-backlog threshold/sustain/cooldown knobs the two backlog rules mirror.
