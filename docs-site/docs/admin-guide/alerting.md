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
with context.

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
| `TrustedOSSMetricsSourceUnreadable` | `bomlens_portal_metrics_source_up` | [Scenario 8](./oncall-runbook.md#metrics-source) |
| `TrustedOSSMetricsReadFailing` (warning) | `bomlens_portal_metrics_optional_read_up` | [Scenario 8](./oncall-runbook.md#metrics-source) |
| `TrustedOSSBeatNotPublishing` / `TrustedOSSBeatNeverPublished` | `bomlens_portal_beat_last_published_timestamp_seconds`, `bomlens_portal_beat_started_timestamp_seconds` | [Scenario 9](./oncall-runbook.md#scheduler-stopped) |
| `TrustedOSSGateVerdictRepostStalled` | `bomlens_portal_gate_verdict_repost_last_run_timestamp_seconds` (only while `GATE_VERDICTS_ENABLED`) | [Scenario 9](./oncall-runbook.md#scheduler-stopped) |
| `TrustedOSSAuditExportNotRunning` / `TrustedOSSAuditExportStuck` | `bomlens_portal_audit_export_*` (only with `AUDIT_EXPORT_URL`) | [Scenario 10](./oncall-runbook.md#audit-export-stopped) |
| `TrustedOSSSchemaBehind` | `bomlens_portal_schema_at_head` | [Scenario 11](./oncall-runbook.md#schema-behind) |
| `TrustedOSSUploadOriginalLost` | `bomlens_portal_rematch_uploads_without_original` | [Scenario 12](./oncall-runbook.md#upload-lost) |

Each threshold either matches a documented app default exactly (the disk and
queue-backlog rules) or is a starting point the rule file's own comment says
how to retune (vulnerability-database staleness, task-recorder stall). None
of them is tuned against a real production fleet - read the comment next to
each `expr:` before trusting the number.

## What is NOT covered here, and why {#what-is-not-covered-here-and-why}

Three runbook scenarios have no rule above:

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

Filing a gap here beats a rule that looks like it covers a scenario but
quietly does not.

## See also

- [Disk and health - Scraping metrics](./disk-and-health.md#metrics): the full series list, and why two of them (vulnerability-database staleness, the task-run recorder) are called out as worth an alert.
- [On-call runbook](./oncall-runbook.md): what to do once one of these fires.
- [Environment variables](../reference/env-variables.md): `METRICS_ENABLED`, `METRICS_TOKEN`, `QUEUE_BACKLOG_METRICS_ENABLED`, and the queue-backlog threshold/sustain/cooldown knobs the two backlog rules mirror.
