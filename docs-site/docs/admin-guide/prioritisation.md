---
title: Turning on prioritisation
description: The settings for finding priority, services and risk model v2, the order to turn them on and what each one costs.
sidebar_label: Turning on prioritisation
---

# Turning on prioritisation

:::note Audience
Super admins and operators of a deployment. What users see is described in
[What to fix first](../user-guide/prioritisation.md).
:::

## The settings {#settings}

| Setting | Helm value | Default | What turning it on does | Supported from |
|---|---|---|---|---|
| `PRIORITY_STORAGE_ENABLED` | `env.priorityStorage` | `false` | Every finding keeps a tier and reason codes. The findings list takes the priority sort and filters | 0.31.0 |
| `SERVICES_ENABLED` | `env.services` | `false` | The [services API](../reference/services-api.md) and the **Services** screens appear | 0.31.0 |
| `RISK_V2_ENABLED` | `env.riskV2` | `false` | The project overview and governance responses carry `risk_v2`, and the Overview tab shows it | 0.32.0 |

Only `true`, `1`, `yes` or `on` turns a setting on. Set each one in `.env` and
create the containers again: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)).
With Helm, set the value and upgrade the release. `PRIORITY_STORAGE_ENABLED` has to reach the backend, the workers and
beat.

All three build on the findings workflow, `SECURITY_FINDING_STATES_ENABLED`
(on by default). While it is off, the findings list is not available and every
check axis of risk model v2 is unknown.

<!-- docs-uat: id=prioritisation-services-off kind=api url=/v1/services expect=status:404 tier=nightly -->
With the default settings, `GET /v1/services` answers 404.

## The order to turn them on {#order}

1. Upgrade the portal. The migrations add the tables and columns and compute
   nothing ([upgrade note](../installation/upgrade.md#priority-columns)).
2. Turn on `PRIORITY_STORAGE_ENABLED` and compute the first values
   ([below](#first-computation)).
3. Turn on `SERVICES_ENABLED`. Team Admins then create services, link projects
   and declare exposure and environment. The service page lists findings only
   while priority storage is on.
4. Turn on `RISK_V2_ENABLED`. The Dashboard lists services by risk only while
   this and `SERVICES_ENABLED` are both on.

## The first computation {#first-computation}

Findings that existed before the setting was turned on have no priority until
the daily pass at 03:35 UTC. To compute them at once, send the same task by
hand:

<!-- docs-uat: id=prioritisation-backfill kind=manual tier=manual -->
```bash
docker-compose exec worker-security-check \
  celery -A tasks.celery_app call trustedoss.finding_priority_backfill
```

The task runs on the queue of SARIF uploads. It starts no new project and check
after 60 seconds and sends itself again for the rest, so uploads waiting on
that queue get a turn between the parts. It skips archived projects. After it,
the portal computes priorities again when an input changes
([When the priority is computed](../user-guide/devsecops-findings.md#priority-storage)).

## What it costs {#cost}

The figures below were measured on one development machine with a local
PostgreSQL. They show the order of size, not a promise for your hardware.

**Computing priorities.** One project and check with 10,000 findings took
0.80 s the first time, when every row changes, and 0.10 s when nothing
changed. Uploads of that project and check wait while it runs. An upload or a
status change computes the findings it touched inside its own transaction, up
to 1,000 of them (about 0.1 s for 1,000); a larger set goes to the task after
the save.

**Reading risk model v2.** For a project with 10,000 open findings (210,000
findings in the database), median response time:

| Request | Off | On |
|---|---|---|
| Overview, PostgreSQL 16 | 8.7 ms | 39.2 ms |
| Governance, PostgreSQL 16 | 14.9 ms | 42.0 ms |
| Overview, PostgreSQL 17 | 17.2 ms | 39.9 ms |
| Governance, PostgreSQL 17 | 29.0 ms | 54.9 ms |

**Dashboard.** The services box sends one request per linked project, four at a
time, for at most 8 services and 10 projects of each, and does not refresh by
itself.

## Why they are off by default {#default-on}

The settings stay off until a release supports them (the table above). One
limit has to go before risk model v2 or services are turned on by default: the
Dashboard's services box reads project by project, so it shows only the first 8
services and 10 projects of each. It needs a server-side total per service.

## See also

- [Threat model of the findings workflow](./findings-workflow-threat-model.md#prioritisation)
- [Environment variables](../reference/env-variables.md)
- [What to fix first](../user-guide/prioritisation.md)
