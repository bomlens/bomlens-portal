---
id: architecture
title: Architecture
description: "BomLens Portal architecture: services and networks, the path of a scan with each engine, where data is stored, what leaves the network, and the path of a gate verdict."
sidebar_label: Architecture
---

# Architecture

This page shows how the services of BomLens Portal fit together, how a scan and a gate verdict travel through them, where data is kept, and which connections leave your network. It is the place to start if you want to extend the portal, integrate it into an existing platform, or review it against an internal architecture standard.

:::note Audience
Architects, platform engineers, and security reviewers. Familiarity with FastAPI, PostgreSQL, Celery, and Docker.
:::

## Services and networks {#services}

The production compose stack runs twelve services on three networks. `trustedoss` carries every service except the socket proxy and `worker-build`. `docker-api` is an internal network with no route out; only the engine worker and the socket proxy are on it. `trustedoss-scan-build` connects `worker-scan` and `worker-build`, and nothing else. <span id="network"></span>One more network, `trustedoss-scan-egress`, is created by `install.sh` and `upgrade.sh` and is used by stage 1 of a BomLens source scan and by BomLens image scans, as described in [Scan engine](../admin-guide/scan-engine.md).

| Service | Image | Role |
|---|---|---|
| `traefik` | `traefik:v3.6.1` | Edge proxy. The only service that publishes ports (80 and 443). TLS through Let's Encrypt HTTP-01, HTTP to HTTPS redirect. |
| `postgres` | `postgres:17.2-alpine` | Primary store. All persistent state. |
| `redis` | `redis:7.4-alpine` | Celery broker and result backend, WebSocket publish and subscribe, and the short-lived merge of gate re-evaluation requests. |
| `backend` | `ghcr.io/bomlens/bomlens-portal-backend:<tag>` | FastAPI on uvicorn. Reached through Traefik on `/v1`, `/auth`, `/ws` and `/health`. |
| `frontend` | `ghcr.io/bomlens/bomlens-portal-frontend:<tag>` | nginx serving the Vite build. Reached through Traefik on `/`. |
| `worker-scan` | `ghcr.io/bomlens/bomlens-portal-backend-worker:<tag>` | Queues `trustedoss.scan` and `trustedoss.default`. In-process source scans, container scans and SBOM uploads. |
| `worker-build` | same worker image | No queue. Runs build preparation, `cdxgen` and `govulncheck` on the source `worker-scan` sends it, with none of the portal's settings. One build at a time. See [Build worker](../admin-guide/scan-engine.md#build-worker). |
| `worker-default` | same worker image | Queue `trustedoss.default`: notifications, retention sweeps, catalog and Trivy DB refreshes. |
| `worker-security-check` | same worker image | Queue `trustedoss.security_check`: uploaded security check results, backup and restore. One task at a time. |
| `worker-engine` | same worker image | Queue `trustedoss.engine`: BomLens engine scans. The only worker on `docker-api`, and it never runs the in-process build tools. |
| `docker-socket-proxy` | pinned by digest | Lets the engine worker call a narrow part of the Docker API. The only service that mounts the Docker socket besides Traefik, which mounts it read-only to find its routes. |
| `beat` | same worker image | Celery Beat scheduler: Trivy DB refresh weekly, vulnerability re-match every 6 hours, backup daily, and the other sweeps. |

Image tags are pinned; no service uses `:latest`. The Helm chart has the same services as Deployments, with a StatefulSet for PostgreSQL, optional network policies, and migration and configuration check Jobs; see [Helm chart](../installation/helm.md).

```mermaid
flowchart TB
  user([Browser and CI jobs])
  user -->|"80 / 443"| traefik["traefik"]
  traefik --> frontend["frontend"]
  traefik --> backend["backend"]
  backend --> postgres[("postgres")]
  backend --> redis[("redis")]
  redis --> scanw["worker-scan"]
  redis --> defw["worker-default"]
  redis --> secw["worker-security-check"]
  redis --> engw["worker-engine"]
  beat["beat"] --> redis
  scanw -->|"trustedoss-scan-build"| buildw["worker-build"]
  scanw --> postgres
  defw --> postgres
  secw --> postgres
  engw --> postgres
  engw -->|"docker-api (internal)"| proxy["docker-socket-proxy"]
  proxy --> dockerd["Docker daemon"]
  dockerd -.->|"stage 1 and image scans"| egress["trustedoss-scan-egress"]
  scanw --- ws[("workspace volume")]
  engw --- ws
  backend --- ws
```

The backend answers requests and queues work; it does not run scanners. A task is routed to a queue by its name (`apps/backend/tasks/celery_app.py`), and each worker takes only the queues in its `-Q` list.

:::note
The backend has a `/metrics` endpoint. It is off by default and answers `404` until `METRICS_ENABLED` is set; a `METRICS_TOKEN` can protect it. The Helm chart has a `ServiceMonitor` and an Ingress path for it. See [Environment variables](./env-variables.md).
:::

## Where data is stored {#data-layout}

PostgreSQL is the single source of truth for everything the screens show. Files that do not belong in a table live on named volumes.

| Place | What it holds |
|---|---|
| PostgreSQL | Identity and access (`users`, `groups`, `memberships`, `api_keys`), projects and scans, components and licenses, `vulnerability_findings` with their VEX state, obligations and approvals, security check runs and findings, `gate_policies` and `gate_verdicts`, `audit_logs`, and notifications. Migrations are forward-only Alembic. |
| Volume `workspace` | Scan working folders, deleted by a cleanup after each scan, and the preserved source and SBOM of each project's latest successful scan and, from 0.31.1, newest default branch scan (`scan-sources/`), the uploaded SBOMs (`sbom-ingest/`) and the signed SBOMs (`sbom-signatures/`). Re-matching and the source tree view read the first two. |
| Volume `trivy-cache` | The Trivy vulnerability database. The scan workers and the engine worker read it; the backend mounts it read-only. |
| Volume `security-checks-data` | Uploaded security check documents. Mounted only by the backend and the security check worker. |
| Volume `backups-data` | Backups written by the daily task and the ones made from the screen. |
| Volumes `postgres-data`, `redis-data`, `traefik-acme` | Database files, the Redis append-only file, and the certificates from Let's Encrypt. |

`audit_logs` is append-only: a database trigger and the privileges of the application role both refuse updates and deletes. See [Backup & restore](../admin-guide/backup-and-restore.md) for what a backup contains.

## The path of a scan {#scan-pipeline}

A request to scan reaches the backend, which writes a `scans` row in state `queued` and sends one Celery task. The task chosen depends on the kind of scan and on two settings read at that moment: `SCAN_ENGINE` for source scans and `SCAN_CONTAINER_ENGINE` for container scans. Each is `bomlens` or `inprocess`; compose and Helm install with `bomlens`, and an offline install writes `inprocess`.

```mermaid
flowchart LR
  api["backend<br/>queues the scan"] --> pick{"scan kind and<br/>engine setting"}
  pick -->|"source, inprocess"| s1["worker-scan<br/>scan_source"]
  pick -->|"container, inprocess"| s2["worker-scan<br/>scan_container"]
  pick -->|"SBOM upload"| s3["worker-scan<br/>ingest_sbom"]
  pick -->|"source or container, bomlens"| e1["worker-engine<br/>scan_source_engine /<br/>scan_container_engine"]
  s1 --> db[("PostgreSQL")]
  s2 --> db
  s3 --> db
  e1 --> db
  e1 -->|"docker-socket-proxy"| ctr["engine containers<br/>plan, stage 1, stage 2"]
```

Both engines end the same way: the results are written to PostgreSQL stage by stage, the scan moves to a terminal state, `scan.<id>.progress` frames reach the browser over WebSocket, and notification triggers fire.

### In-process engine

The stages run inside `worker-scan` (`tasks/scan_source.py`); `prep` and `cdxgen` send the source to `worker-build` and take the SBOM back:

```
1. bootstrap     workspace setup
2. fetch         git clone, fetch and checkout (or an uploaded archive)
3. prep          workspace layout and build preparation
4. cdxgen        CycloneDX SBOM and declared licenses
5. sign          cosign signature of the SBOM
6. scancode      licenses detected in first-party source (best effort)
7. approvals     conditional-licence components enter the approval queue
8. scanoss       off by default: identifies vendored open source
9. trivy         trivy sbom matches the SBOM against the local Trivy DB
10. finalize     marks the scan as succeeded
```

A container scan runs `bootstrap`, `trivy` (OS and language package vulnerabilities), `persist` and `finalize`. An SBOM upload runs `bootstrap`, `conformance`, `components`, `trivy` and `finalize`; it takes the same back half as a source scan.

### BomLens engine

The engine worker fetches the source, then starts containers one after another through the socket proxy: a plan step that reads the source read-only, stage 1 that resolves dependencies (with network access, on `SCAN_BOMLENS_NETWORK`), and stage 2 that detects licenses and runs Trivy against the worker's database (with network access only for [source matching](../admin-guide/source-matching.md)). The worker checks the result manifest, then persists the SBOM and the Trivy report through the same code as an in-process scan, and keeps signing, the approval queue and source preservation (`tasks/scan_source_bomlens.py`). A container scan on the engine runs one container in image mode and reads the image straight from its registry. Details, limits and the settings are in [Scan engine](../admin-guide/scan-engine.md).

After a successful source scan, a separate task adds reachability data for Go projects, and the re-match task, which runs every 6 hours, later matches the preserved SBOM against a newer Trivy database. Container scans are not re-matched.

## What leaves the network {#outbound}

These are the outbound connections of the portal. Each one that names a setting can be switched off or pointed at an internal mirror; see [Hardening](../admin-guide/hardening.md#data-protection-and-egress) and [Offline install](../admin-guide/offline-install.md).

| Connection | From | Sends | Setting |
|---|---|---|---|
| Source host (git) and package registries | The scan worker or the engine worker (source); `worker-build` or stage 1 (packages) | The repository address and package requests that the build makes | `SCAN_BOMLENS_NETWORK` for stage 1, proxy variables |
| Container registry | The scan worker or the engine container | The image reference and the credential you stored, for the in-process engine | `CONTAINER_SCAN_ALLOWED_REGISTRIES` |
| Trivy database registry | Workers at start, and a worker on the default queue every week | A download request | `TRIVY_DB_REPOSITORY` (an internal mirror is possible) |
| CISA KEV feed | A worker on the default queue | A download request, once a day | `KEV_REFRESH_ENABLED` (on by default), `KEV_FEED_URL` |
| EPSS, end-of-life and malicious package feeds | A worker on the default queue | A download request | `EPSS_REFRESH_ENABLED`, `EOL_REFRESH_ENABLED`, `MALICIOUS_REFRESH_ENABLED` (off by default) |
| License lookups in package registries and deps.dev search | The scan worker, the engine worker, the backend | A package identifier | `LICENSE_FETCH_ENABLED`, `EXTERNAL_PACKAGE_LOOKUP_ENABLED` (on by default) |
| BomLens engine images (`ghcr.io`) | The engine worker, through the Docker daemon | An image pull request | The `SCAN_BOMLENS_*` image settings; an offline install uses the in-process engine |
| Audit log export | A worker on the default queue | Audit log entries, to your collector | `AUDIT_EXPORT_URL` (empty means no export) |
| External sign-in providers | The backend | The sign-in exchange with GitHub, Google or your OIDC provider | `GITHUB_CLIENT_ID`, `GOOGLE_CLIENT_ID`, `OIDC_ISSUER` (empty means off) |
| Sigstore (Fulcio and Rekor) | The worker that signs the SBOM | The signing request | `COSIGN_KEYLESS`, or `COSIGN_KEY_REKOR_UPLOAD_ENABLED` for Rekor alone (both off by default) |
| Let's Encrypt | `traefik` | The certificate request | The Traefik certificate settings |
| SCANOSS | The scan worker | Fingerprints of the source files | `SCANOSS_ENABLED` (off by default) |
| Code host API | The backend and workers | Commit statuses, pull request comments, remediation pull requests | The VCS connection and the features that use it |
| Notifications and ticket systems | A worker on the default queue; the backend for ticket status reads | Messages to email, Slack, Teams and your ticket system | The settings of each channel |

## The path of a gate {#gate-path}

A gate judges one commit from the findings the portal holds. Two paths read the same findings.

```mermaid
sequenceDiagram
  participant CI as CI job
  participant API as backend
  participant W as worker-security-check
  participant DB as PostgreSQL
  participant Host as Code host
  CI->>API: upload security check results
  API->>DB: store the document
  API-)W: queue ingest
  W->>DB: write findings
  CI->>API: GET gate-result
  API->>DB: evaluate the build gate
  API-->>CI: gate true or false (exit code)
  CI->>API: POST gate-verdicts for a commit
  API->>DB: per-gate checks, store the verdict
  API->>Host: post the commit status
  API->>DB: record whether it was delivered
```

- The exit-code path is `GET /v1/projects/{id}/gate-result` (`api/v1/policy_gate.py`). It judges the latest successful scan and answers at once. This is what the CI templates use by default.
- The verdict path is `POST /v1/projects/{id}/gate-verdicts` (`api/v1/gate_verdicts.py`), switched by `GATE_VERDICTS_ENABLED`. It writes a verdict row for the commit first, then posts the commit status through the project's code host connection, under a lock per project, commit and status name so that two writes post in the order they were written. A post that fails or has an unknown result is posted again by a periodic task.
- A change that can move a verdict (an approved or ended exception, a policy change, a finding verdict, a re-match) asks for the open verdicts of the projects it reaches to be computed again. Requests are merged in Redis for a short time, so a burst of changes queues one task.

See [Merge gates and gate verdicts](../user-guide/merge-gates.md) and [Running merge gates](../admin-guide/merge-gate-operations.md).

## License-tier classification {#ort-rules}

:::note Default classification source
The built-in default tier (`forbidden` / `conditional` / `allowed` / `unknown`) comes from the
`_LICENSE_CATEGORY_DEFAULTS` dictionary in `apps/backend/tasks/scan_source.py`;
there is no rule file to edit. A team or the organization changes a tier at run
time with a [license policy](./license-policies.md).
:::

The classifier maps SPDX IDs to tiers as follows (representative
subset — see `_LICENSE_CATEGORY_DEFAULTS` for the canonical list):

```python
_LICENSE_CATEGORY_DEFAULTS: dict[str, str] = {
    # forbidden
    "AGPL-3.0-only": "forbidden",
    "AGPL-3.0-or-later": "forbidden",
    "GPL-2.0-only":  "forbidden",
    "GPL-2.0-or-later": "forbidden",
    "GPL-3.0-only":  "forbidden",
    "GPL-3.0-or-later": "forbidden",
    "SSPL-1.0": "forbidden",
    "BUSL-1.1": "forbidden",
    # conditional
    "LGPL-2.1-only": "conditional",
    "LGPL-2.1-or-later": "conditional",
    "LGPL-3.0-only": "conditional",
    "LGPL-3.0-or-later": "conditional",
    "MPL-2.0": "conditional",
    "EPL-1.0": "conditional",
    "EPL-2.0": "conditional",
    "CDDL-1.0": "conditional",
    # ... permissive entries omitted
}
# Lookup is exact-match; missing keys (including suffix-less variants
# like "LGPL-3.0") fall through to "unknown" and need human review.
```

That dictionary is only the built-in default. Teams and the organization change the tier of a license at run time, without a rebuild; see [License policies](./license-policies.md).

The portal does not auto-re-classify historical scans — the historical record is preserved with the classification that was in effect at scan time.

## Vulnerability matching (Trivy) {#trivy}

CVE matching uses Trivy directly, with no external engine. The worker image ships with the `trivy` binary; the Trivy DB (NVD, OSV and GHSA advisories; EPSS scores and the CISA KEV catalog are synced separately, see [Data sources](./data-sources.md)) lives at `/var/lib/trivy/db/` on a persistent volume.

- **Boot-time DB download** — `trivy --download-db-only` runs once before Celery picks up tasks.
- **Weekly DB refresh**: a Celery Beat task pulls the latest bundle on Sundays at 03:00. `TRIVY_DB_REFRESH_HOURS` (default `168`) is not the schedule; it sets how old the database may be before a BomLens engine scan fails.
- **Automatic re-match**: every 6 hours a beat task matches the stored SBOMs of source scans and SBOM uploads again and writes new `vulnerability_findings` rows. Container scans are not re-matched.
- **Air-gapped operation** — `TRIVY_DB_REPOSITORY` swaps the upstream OCI registry for an internal mirror; per-scan matching is fully offline.

See [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md) for the operator lifecycle and [Data sources](./data-sources.md) for the per-source matrix.

## Authentication & sessions

- **Password**: bcrypt cost 12, NIST 800-63B banned-password list, at least 8 characters for users (12 for the first administrator account).
- **Access token** — JWT, 30-minute lifetime, `HS256` signed (symmetric, `SECRET_KEY`), in-app memory only.
- **Refresh token**: 7-day lifetime, **rotation with reuse detection**. HttpOnly + SameSite=Lax cookie; the `Secure` attribute is set when `APP_ENV` is `prod`.
- **API keys**: `tos_<prefix>_<secret>` accepted via `Authorization: Bearer …`, stored as an HMAC-SHA256 digest keyed by `API_KEY_HMAC_SECRET` (bcrypt remains only for keys issued before that); the full key is shown once at creation.
- **CSRF posture**: the SPA uses bearer tokens (CSRF-immune by construction). The refresh cookie is HttpOnly + SameSite=Lax (and Secure in `prod`), which blocks the cross-site POST attack class without an explicit CSRF token. No separate CSRF token endpoint exists in this release.
- **Rate limit** — IP-keyed 5/minute on login and forgot-password, 429 with `Retry-After`. Per-address cooldown on password-reset emails.

## Authorization (RBAC)

`super_admin` (org), Team Admin (`group_admin`, per team), `developer` (per team) and `viewer` (per team, read only). See [Users & teams → roles](../admin-guide/users-and-teams.md#roles).

A request's effective role is derived from `(user, target_team)`. A call that targets another team's resource is answered 403 or, where the resource must not be revealed, 404.

Admin endpoints additionally use the **404-existence-hide** pattern: a `developer` requesting an admin URL receives 404, not 403, so the URL surface is not enumerable.

## Errors — RFC 7807

Every 4xx / 5xx response uses `application/problem+json`:

```json
{
  "type":     "about:blank",
  "title":    "Last Super Admin Protected",
  "status":   422,
  "detail":   "At least one super_admin must remain in the organization.",
  "instance": "/v1/admin/users/01H…/role",
  "last_super_admin_protected": true
}
```

Domain-specific extensions are `snake_case` and modelled in OpenAPI. `type` is `about:blank` for many errors; see [API overview](./api-overview.md#errors--rfc-7807).

## Logging

`structlog` JSON lines, one event per line. The middleware seeds `request_id` (from `X-Request-ID` or a generated UUIDv4), `user_id`, `team_id`, and (in Celery) `task_id`. PII is masked through the `mask_pii` helper before log emission: passwords, tokens, API keys, and full email addresses never appear in logs.

## Observability

Out of the box:

- **Logs** — `docker-compose logs <service>` (structured JSON, `structlog`).
- **Health** — `/health` (backend), `/healthz` (frontend container), `/admin/health` UI for the operator dashboard.
- **Metrics**: the backend serves a Prometheus `/metrics` endpoint when `METRICS_ENABLED` is on (off by default), with [example alerting rules](../admin-guide/alerting.md). Traefik also writes an access log.

OpenTelemetry tracing is not in this release.

## Deployment topologies

The reference deployment is a **single-host docker-compose** install. Variations:

- **Single-host (default)**: the services above; the Trivy DB downloads on worker boot.
- **Air-gapped** — point `TRIVY_DB_REPOSITORY` at an internal OCI mirror so the worker never reaches the public registry. See [Vulnerability data — Air-gapped operation](../admin-guide/vulnerability-data.md#air-gapped).

A **Helm chart** ships with each release (the chart version follows the release). It adds:

- Optional autoscaling of the scan worker, off by default: CPU-based, or queue-based when KEDA is installed in the cluster.
- StatefulSet for PostgreSQL with PVC.
- ServiceMonitor for the Prometheus operator.
- Ingress + cert-manager for TLS.

Multi-host docker-compose (e.g. workers on separate machines) is technically possible but not the supported path; use the Helm chart for that scale.

## Backup model

`pg_dump --clean --if-exists | gzip` for the database, `tar.gz` for the workspace and for the uploaded security check documents (`security-checks.tar.gz`), plus a manifest with the Alembic head. See [Backup & restore](../admin-guide/backup-and-restore.md) for the full procedure.

## Security posture summary

- Apache-2.0 licensed; SBOM published at GA.
- OWASP Top 10 reviewed (security review and manual audit).
- Dependencies pinned via `pip-tools` (backend) and `package-lock.json` (frontend); `pip-audit` and `npm audit` run in CI.
- Trivy scan on every image build.
- TLS-only in production (Traefik enforces HTTPS).
- Secrets never logged; `mask_pii` enforced via test fixtures.

## See also

- [Environment variables](./env-variables.md)
- [API overview](./api-overview.md)
- [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md)
- [Data sources](./data-sources.md)
- [Glossary](./glossary.md)
