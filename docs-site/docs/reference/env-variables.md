---
id: env-variables
title: Environment variables
description: "Complete reference for the .env keys BomLens Portal reads: defaults, validation, and runtime semantics."
sidebar_label: Environment variables
---

# Environment variables

The portal reads its configuration from `.env`. The bundled `.env.example` lists the keys that `docker-compose.yml` passes to the containers; the reading order below says which keys stay out. The install wizard (`scripts/install.sh`) populates the required keys with strong defaults; the rest you set as needed.

:::note Audience
Operators tuning a deployment. Familiarity with `.env` files and Docker Compose's variable substitution.
:::

## Reading order

1. `.env` in the repo root is loaded by `docker-compose` automatically.
2. Backend code calls `os.getenv()` **at runtime**, never at module import time. Compose reads `.env` only when it creates a container, so to apply a change, create the containers again: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes)). `docker-compose restart` keeps the old values. No rebuild is needed.
3. Compose substitutes `${VAR}` references in `docker-compose.yml` from `.env` at `docker-compose up` time.
4. A key in `.env` reaches a container only if `docker-compose.yml` lists it in that service's `environment`; compose does not hand the whole file over. On 0.31.0, put a key that `docker-compose.yml` does not list under the `environment` of the services that read it in `docker-compose.override.yml`. From 0.31.1, every key in `.env.example` is passed to the backend, the workers and beat, or to the backend alone when only API requests use it, except these, which stay out on purpose: the keys compose reads itself (image tag, replica counts, queues, host paths, Traefik settings), the build metadata baked into the image (`TRUSTEDOSS_VERSION`, `TRUSTEDOSS_COMMIT`, `TRUSTEDOSS_BUILT_AT`, `CDXGEN_VERSION`, and the scancode library paths), the keys only host scripts read (`BACKUP_RETENTION_DAYS`, `BACKUP_OFFSITE_*`), the composed-DSN parts and `DATABASE_URL_OWNER` described under Database, and `RATELIMIT_DISABLED`, which only `docker-compose.dev.yml` passes.
5. A value exported in the shell that runs `docker-compose` takes precedence over `.env`. A personal `GITHUB_TOKEN` or `GITLAB_TOKEN` exported for command-line tools therefore reaches the portal, which then posts pull request comments with it. Run `docker-compose` from a shell where they are not exported. Setting `TRUSTEDOSS_GITHUB_TOKEN` / `TRUSTEDOSS_GITLAB_TOKEN` does not help, because the plain names are read first.
6. A rate limit is written as a count and a period: `5/minute`, `100/hour`. The period is `second`, `minute`, `hour`, `day`, `month` or `year`. For any other form (`5`, `5/min`, `off`) the portal keeps the default and logs `config.rate_limit_invalid`, and the configuration check that `install.sh`, `upgrade.sh` and the Helm hook run before the start fails and names the key.

Every key listed below is read by the backend code (`apps/backend/core/config.py` and the module named in the column), `docker-compose.yml`, or `scripts/*`; the **Read by** column tells you which. The page lists the keys an operator is expected to set. Keys for internal tuning, and a few operator keys that are described only on the page of their feature, are not all here.

## Required keys

These must be present and non-empty. The wizard sets them. When you write `.env` by hand instead of running the wizard, set all six.

| Key | Set by | Read by | Notes |
|---|---|---|---|
| `SECRET_KEY` | wizard (`openssl rand -hex 32`) | `config.py` | JWT signing key (HS256). Minimum 32 chars in non-dev. Rotating invalidates every refresh token. |
| `DATABASE_URL` | wizard | `config.py`, `docker-compose.yml` | `postgresql+asyncpg://user:pass@postgres:5432/trustedoss`. Must use the `postgres` host (compose service name). |
| `CORS_ALLOWED_ORIGINS` | wizard | `config.py` | Comma-separated. Production must enumerate origins explicitly — `*` is rejected at boot when `allow_credentials=true`. |
| `DOMAIN` | wizard | `docker-compose.yml`, `config.py` | Hostname used by Traefik's host-rule and, from 0.31.1, in links the portal sends when no other address is set. Stripped of scheme and path. |
| `API_KEY_HMAC_SECRET` | wizard | `config.py` | Key that protects stored API keys. At least 32 chars. Required whenever `APP_ENV` is not `dev`: the backend refuses to start without it. Changing it makes API keys issued under the old value stop authenticating, so set it once and keep it. |
| `POSTGRES_PASSWORD` | wizard | `docker-compose.yml` | Password of the PostgreSQL superuser (owner role) in the bundled `postgres` service. The value `trustedoss` is only a placeholder: set a real value when you write `.env` without the wizard, and avoid `$` and whitespace. |

## Application

| Key | Default | Read by | Description |
|---|---|---|---|
| `APP_ENV` | `dev` in the code; `prod` in the bundled Compose file and the Helm chart | `config.py` | `dev`, `staging`, `prod`. Besides CORS and log defaults it decides the startup checks on secrets (a missing `API_KEY_HMAC_SECRET` stops the backend outside `dev`), whether the refresh cookie carries the `Secure` attribute (only in `prod`), and whether a WebSocket handshake without an `Origin` header is accepted (only in `dev`). |
| `LOG_LEVEL` | `INFO` | `config.py` | `DEBUG`, `INFO`, `WARNING`, `ERROR`. |
| `LOG_MAX_SIZE` | `20m` | `docker-compose.yml` | Size at which a container's log file rotates. |
| `LOG_MAX_FILE` | `5` | `docker-compose.yml` | Rotated files kept per container. With the default size, 100 MB per service. |
| `DEMO_READ_ONLY` | `false` | `config.py` | When truthy (`1`/`true`/`yes`/`on`), the backend runs as a **read-only demo**: every non-auth mutation (POST/PUT/PATCH/DELETE) is rejected with an RFC 7807 `403`. Surfaces on `GET /health` so the SPA shows a banner. See [Read-only demo](../installation/live-demo.md#run-your-own-read-only-demo). |
| `IMAGE_TAG` | the release's version (the installer writes it into `.env`) | `docker-compose.yml` | Pinned tag for `ghcr.io/bomlens/bomlens-portal-backend`, `…/bomlens-portal-backend-worker`, `…/bomlens-portal-frontend`. |
| `DOCKER_SOCKET_PROXY_IMAGE` | *(unset)* | `docker-compose.yml` | Another reference for the engine worker's Docker API proxy. Unset, the digest pinned in `docker-compose.yml` is used. `scripts/install.sh --offline` sets it to the tag the bundle holds; remove the line to return to the pinned digest. |
| `UVICORN_WORKERS` | `4` | `Dockerfile.prod` (uvicorn CLI), `config.py` | Uvicorn worker process count for the backend container. Raising it uses more CPU cores per container instead of running more containers; multiply it into the connection-budget formula below before raising it. |

## Database

`DATABASE_URL` (above) is the canonical setting. The composed alternative below is provided for deployments that keep the database password in a secret store and assemble the connection string at start. Set **either** `DATABASE_URL` **or** the four `DB_*` keys, never both. The compose files pass only `DATABASE_URL` and `DATABASE_URL_APP`, so the `DB_*` keys have no effect on a compose deployment.

| Key | Default | Read by | Description |
|---|---|---|---|
| `DATABASE_URL` | — | `config.py`, `docker-compose.yml` | See above. |
| `DB_USER` | — | `config.py` | Composed-DSN: username. URL-encoded in the resulting DSN. |
| `DB_PASSWORD` | — | `config.py` | Composed-DSN: password. URL-encoded so `@`, `:`, `/`, `#`, `%` survive parsing. |
| `DB_HOST` | — | `config.py` | Composed-DSN: host. May be a Cloud SQL Auth Proxy unix socket path (`/cloudsql/...`). |
| `DB_PORT` | `5432` | `config.py` | Composed-DSN: port. |
| `DB_NAME` | — | `config.py` | Composed-DSN: database name. |
| `POSTGRES_USER` | `trustedoss` | `docker-compose.yml` | Used by the postgres container's init. Must match `DATABASE_URL`. |
| `POSTGRES_PASSWORD` | — | `docker-compose.yml` | Generated by the wizard. |
| `POSTGRES_DB` | `trustedoss` | `docker-compose.yml` | Database name. |
| `DATABASE_URL_OWNER` | falls back to `DATABASE_URL` | `config.py` | L1 role separation: the DDL-capable superuser DSN, used only for `alembic upgrade head` and the startup role check. |
| `DATABASE_URL_APP` | falls back to `DATABASE_URL` | `config.py` | L1 role separation: the DML-only runtime DSN the backend and Celery worker connect with day to day. |
| `POSTGRES_APP_PASSWORD` | (unset) | `docker-compose.yml` | Password for the `trustedoss_app` role Compose provisions on first boot when this is set. Required to actually run L1 under Compose, not just to declare the two DSNs above. |
| `REQUIRE_DB_ROLE_SEPARATION` | `false` | `core/db_role.py` | When `true`, refuses to start (rather than warning) if the connected role still holds DDL privileges. See [Hardening](../admin-guide/hardening.md) for the full L1 role-separation setup. |

If any of the four `DB_*` keys is set, **all** of them must be set (or the composed branch raises at boot). The portal uses async SQLAlchemy + `asyncpg`. Connection pool sizing (`DB_POOL_SIZE`, `DB_MAX_OVERFLOW`, `DB_SYNC_POOL_SIZE`, `DB_SYNC_MAX_OVERFLOW`) is documented in `.env.example`'s "Postgres connection budget" section: multiply the FastAPI pool by uvicorn workers × backend replicas, add the Celery worker and beat pools, and stay under Postgres `max_connections`. The backend logs a warning at boot if your deployment's shape does not fit.

## Redis & Celery

| Key | Default | Read by | Description |
|---|---|---|---|
| `REDIS_URL` | `redis://redis:6379/0` | `config.py` | Broker + result backend. |
| `CELERY_CONCURRENCY` | `2` | `docker-compose.yml` | Worker process count. Each slot needs ~2 GB RAM at peak. |

## Authentication

| Key | Default | Read by | Description |
|---|---|---|---|
| `SECRET_KEY` | — | `config.py` | See [Required keys](#required-keys). HS256 signing. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `30` | `config.py` | JWT access token lifetime. |
| `REFRESH_TOKEN_EXPIRE_DAYS` | `7` | `config.py` | Refresh token lifetime. Rotation + reuse detection enabled. |
| `AUTH_REGISTER_CREATES_TEAM` | `true` | `auth_service.py` | Whether self-registration also creates the person's own organization and team. Set `false` on an installation where an administrator assigns teams. |
| `REGISTRATION_RATE_LIMIT` | `5/minute` | `config.py` | Per-IP slowapi limit for `POST /auth/register`, which performs a bcrypt password hash. |
| `REFRESH_TOKEN_RETENTION_GRACE_DAYS` | `1` | `tasks/auth_token_retention.py` | Days past a refresh token's own `expires_at` before the daily sweep deletes the row. A rotated / logged-out / reuse-revoked row keeps its original `expires_at`, so it is caught by this same predicate within one `REFRESH_TOKEN_EXPIRE_DAYS` window of being revoked; there is no separate revoked-at pass. |
| `PASSWORD_RESET_TOKEN_RETENTION_GRACE_DAYS` | `1` | `tasks/auth_token_retention.py` | Days past a password-reset token's own `expires_at` before the daily sweep deletes the row. Same reasoning as the refresh-token grace above. |
| `AUTH_SELF_REGISTRATION` | `true` | `config.py` | Whether anybody may create their own account at the sign-up form. On by default, because that form is how the hosted signup works. Turning `AUTH_AUTO_REGISTER` off alone closes nothing: somebody signs up under their work address, then signs in through the company provider, and the callback links the identity to the account they just made. An enterprise deployment turns both off. Closed answers 404, the same answer as any route that is not there. |
| `AUTH_AUTO_REGISTER` | `false` | `config.py` | Whether an unknown person who authenticates through the deployment's own identity provider becomes a user. Off means they are refused and an administrator adds them, one at a time or in bulk. On a deployment pointed at a company directory everybody in the company can authenticate and only some of them are meant to have an account, which is why this is off rather than on. The hosted providers (GitHub, Google) are unaffected and keep creating an account on first sign-in. |
| `DEFAULT_MEMBER_ROLE` | (empty) | `config.py` | The grade a deployment has chosen for people nobody graded: a bulk-registration row naming no role, or a first sign-in through your own identity provider on a deployment that has not set `OIDC_GROUP_ROLE_MAP`. Once a group map exists it decides the grade on its own, and somebody matching none of its groups gets `viewer` regardless of this setting. Empty means no choice was made and each path keeps what it granted before this setting existed, which is `developer` for an account an administrator adds and the personal-team Team Admin for a first sign-in. A value this does not recognise resolves to `viewer` with a warning, rather than silently landing on something more permissive. `super_admin` is refused even if written. |
| `PERMISSION_CACHE_TTL_SECONDS` | `0` (off) | `config.py` | How long a resolved principal may be reused before it is read again, in seconds. Off by default, so every authenticated request reads the user and their memberships. Whatever you set is the longest a revocation can go unfelt: a demoted person keeps their old grade, and a deactivated one their session, for up to this long. A portal write drops the entry in the worker that handled it, but the image runs four workers, so that is an optimisation rather than a second guarantee. Clamped to 300 seconds; anything that is not a positive whole number of seconds means off. |

## Vulnerability data

The portal correlates SBOMs against CVEs using a local **Trivy DB**, which bundles NVD, OSV and GHSA advisories. EPSS scores and the CISA KEV catalog are not in it; the portal syncs them separately (see [KEV catalog](#kev-catalog) and [EPSS](#epss-scores)). See [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md) for the lifecycle.

| Key | Default | Read by | Description |
|---|---|---|---|
| `TRIVY_DB_REPOSITORY` | `ghcr.io/aquasecurity/trivy-db` | `integrations/trivy.py` | OCI repository the Trivy DB is pulled from. Override for an air-gapped internal mirror; see [Air-gapped operation](../admin-guide/vulnerability-data.md#air-gapped). |
| `TRIVY_DB_REFRESH_HOURS` | `168` (weekly) | `integrations/trivy.py` | Not the schedule: the Celery beat task `trivy_db_refresh` runs on Sundays at 03:00 whatever this says. The value sets the "next refresh" time on the health screen and how old the database may be for a BomLens engine scan (twice the interval in whole days, plus two days, at most 30; 16 days by default). The re-match queue uses it too when `TRIVY_DB_BOOTSTRAP_ON_START=false`. Do not lower it without also changing the schedule: scans fail once the database is older than the limit. See [Vulnerability data](../admin-guide/vulnerability-data.md). |
| `TRIVY_CACHE_DIR` | `/var/lib/trivy` | `integrations/trivy.py` | Directory the DB is unpacked into. Backed by the shared `trivy-cache` volume — worker (rw) and backend (ro) mount it so the admin health / disk panels can read the DB state. |
| `TRIVY_TIMEOUT_SECONDS` | `1800` | `config.py` | From 0.31.1, the longest one `trivy sbom` run may take, 60 .. 21600; on 0.31.0 the limit is fixed at 1800 seconds. It covers matching for in-process source scans and SBOM uploads, and re-matching. The scan's own time limit (`SCAN_SOFT_TIME_LIMIT_SECONDS`) still applies. Above `3000`, also raise the stop time of the default worker (`stop_grace_period` of `worker-default` in `docker-compose.yml`, `worker.default.terminationGracePeriodSeconds` on Helm, both 3900 seconds) to this value plus 900 or more; otherwise a restart can cut a re-match short, and it starts over. The BomLens engine has `SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS`. |

### KEV catalog {#kev-catalog}

Independently of the Trivy DB bundle, the portal syncs the [CISA KEV (Known Exploited Vulnerabilities) catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog) into its vulnerability catalog once a day (Celery beat task `trustedoss.kev_catalog_refresh`, ~1,600 entries, delistings included). KEV-listed findings carry a badge and a remediation due date and drive the default **Priority** sort - see [Vulnerabilities - KEV](../user-guide/vulnerability-signals.md#kev).

| Key | Default | Read by | Description |
|---|---|---|---|
| `KEV_FEED_URL` | `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | `config.py` | URL the daily refresh downloads the KEV feed from. Override to point at an internal mirror of the CISA JSON. |
| `KEV_REFRESH_ENABLED` | `true` | `config.py` | Toggles the daily refresh. Set `false` on air-gapped deployments that cannot reach the feed — with the refresh off, no KEV data is loaded, so **KEV badges and due dates are not shown** and the Priority sort effectively degrades to severity → EPSS. |
| `KEV_REFRESH_TIMEOUT_SECONDS` | `30` | `config.py` | Outbound HTTP timeout for the CISA feed download. |

### EPSS scores {#epss-scores}

EPSS scores come from the FIRST feed, synced by a separate daily beat task, not from the Trivy DB. The sync is **off by default**, so a fresh install has no EPSS scores until an operator turns it on. Without scores, the EPSS sort and the optional [EPSS build gate](#build--policy-gate) have nothing to read.

| Key | Default | Read by | Description |
|---|---|---|---|
| `EPSS_REFRESH_ENABLED` | `false` | `config.py` | Toggles the daily EPSS download. Only `1`, `true`, `yes` or `on` turn it on. Off keeps the network closed and leaves every `epss_score` empty. |
| `EPSS_FEED_URL` | `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz` | `config.py` | Where the EPSS CSV is downloaded from. Override to point at an internal mirror. |

### Vulnerability SLA {#vuln-sla}

Per-severity remediation-SLA windows, counted from a finding's project-level **first detection** (carried forward across re-scans and re-matches). The vulnerabilities list computes the due date and the `overdue` / `imminent` / `ok` state from these windows; a daily sweep raises an in-app alert when open findings cross their deadline. See [Vulnerabilities - Remediation SLA and aging](../user-guide/vulnerability-deadlines.md#sla).

| Key | Default | Read by | Description |
|---|---|---|---|
| `VULN_SLA_DAYS_CRITICAL` | `7` | `config.py` | Remediation window (days) for Critical findings. A value that is not a whole number from 1 to 3650 falls back to the default rather than disabling or overflowing the clock. |
| `VULN_SLA_DAYS_HIGH` | `30` | `config.py` | Remediation window (days) for High findings. Same fallback rule. |
| `VULN_SLA_DAYS_MEDIUM` | `90` | `config.py` | Remediation window (days) for Medium findings. Same fallback rule. |
| `VULN_SLA_DAYS_LOW` | `180` | `config.py` | Remediation window (days) for Low findings. Same fallback rule. `Info` / `Unknown` severities have no window and no key — they carry no SLA. |
| `VULN_SLA_ALERTS_ENABLED` | `true` | `config.py` | Toggles the daily SLA-breach sweep (Celery beat `trustedoss.vuln_sla_sweep`, 02:45 UTC). The sweep is a pure internal computation with no egress; only the exact tokens `false` / `0` / `no` disable it. |

:::note Narrowing a window makes findings overdue silently
These are read at call time, so changing one takes an edit and a restart. Every finding the new window puts past its deadline went past it in the past, and the SLA sweep only alerts on deadlines crossed within its trailing window, so none of them produce a notification. Nobody is told, and the change surfaces later as a longer `?sla=overdue` list.

Each backend start logs `vuln_sla.overdue_at_boot` with the window values in force and the overdue count per severity. Comparing the line from before the restart with the one after shows what the change did: `high` from 30 to 7, overdue from 40 to 380. The count is exact at any size, because it is one aggregate rather than a scan; a scan would have to stop somewhere, and a deployment past that point would report the same number on both sides of the change.

The log is the whole of it. There is no alert, so somebody has to look, and the reason to keep it is the person who asks months later when the backlog grew.
:::

## Build gate {#build--policy-gate}

The CI build gate fails a build on three conditions out of the box: an open Critical vulnerability, a forbidden license and a known-malicious package. The first two are not env-driven; `GATE_MALICIOUS_ENABLED` can turn the third off. The keys below add optional conditions (EPSS, CISA KEV, end of life, an incomplete scan) and narrow the Critical condition. [What the build gate counts](../user-guide/merge-gates.md#gate-conditions) describes every condition and what happens when its data is missing.

| Key | Default | Read by | Description |
|---|---|---|---|
| `CHANGE_REQUESTS_ENABLED` | `true` | `config.py` | Policy change requests: a change that weakens a policy waits for a second person's approval. On by default since 0.32.0; any value but `true`, `1`, `yes` or `on`, an empty one included, turns it off. While it is off, a change that an organization holds for approval is refused (409 `change_requests_disabled`), the [change requests API](change-requests-api.md) answers 404 like a path that does not exist, the approvals queue has no `change_requests` field, and the hourly expiry sweep does nothing. |
| `CHECK_POLICIES_WRITE_ENABLED` | `true` | `config.py` | The per-gate [check policies API](check-policies-api.md): read and write each gate's policy for groups and the organization, and the organization's change settings. On by default since 0.32.0; any value but `true`, `1`, `yes` or `on`, an empty one included, turns it off. While it is off every `/v1/check-policies` route answers 404 like a path that does not exist and leaves the OpenAPI document. The [per-gate checks](gate-result-checks.md) and [gate verdicts](gate-verdicts-api.md) read these policies; the `gate` field of `gate-result` does not. |
| `COMMIT_PINNED_SCANS_ENABLED` | `false` | `config.py` | [Commit-pinned scans](commit-pinned-scans.md): a source scan request may name `commit_sha`, the worker checks out exactly that commit and fails the scan when it cannot (no fallback to the default branch), and webhooks pin the commit their delivery names. Off by default; only `true`, `1`, `yes` or `on` turn it on. While it is off a request with `commit_sha` (even `null`) is refused with 422 as an unknown field is, and the field leaves the OpenAPI document. Every git source scan records the commit it checked out either way. |
| `COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS` | `10000` | `config.py` | [Commit-pinned scans](commit-pinned-scans.md#request): how far back on its ref a pinned commit is looked for, in commits. The worker fetches the ref's history (commit objects only) up to this depth; a commit further back fails the scan with "not within N commits of the ref". It bounds commits, not bytes: a Git server that refuses the commits-only filter sends those commits with their files. At least 1, at most 1000000. |
| `GATE_FIELD_REFLECTS_EXCEPTIONS` | `false` | `config.py` | [`gate` reflects exceptions](gate-result-checks.md#exceptions-in-gate): the critical clause of `gate` on `GET /v1/projects/{id}/gate-result` (and so the exit code of the CI templates that read it) leaves out critical findings an approved exception releases, as `checks` does; `critical_cve_count` and `reason` follow, and [every other place that shows the gate](gate-result-checks.md#same-verdict), the PR comment and the SARIF document included, states the same verdict. Other blockers still fail the gate. With it on, startup also logs a deprecation warning for `GITHUB_TOKEN` or `GITLAB_TOKEN` when a code host connection for that host is stored. Off by default; only `true`, `1`, `yes` or `on` turn it on. The 0.32.0 release turns it on. No schema change. |
| `GATE_CHECKS_ENABLED` | `true` | `config.py` | [Per-gate checks](gate-result-checks.md): `GET /v1/projects/{id}/gate-result` adds `checks`, `overall` and `excepted_count` and accepts `commit_sha`, and a pinned `scan_id` or `release` must be the current result or a scan of that commit (otherwise 422). `gate` and the other existing fields keep their meaning. On by default since 0.32.0; any value but `true`, `1`, `yes` or `on`, an empty one included, turns it off. While it is off these fields and the parameter are absent, also from the OpenAPI document, and a pin may name any succeeded scan. |
| `DEPENDENCY_SCOPE_EXCLUDED_ENABLED` | `false` | `config.py` | [Excluded components](../user-guide/components-and-licenses.md#excluded-scope): CycloneDX `scope: excluded` is shown as `Excluded`, and the build gate leaves out the vulnerability and license-policy results of Go modules that a BomLens engine scan marks so. The mark is relative to the platform the engine built for (its `GOOS`/`GOARCH`); leave this off for a project that ships binaries for other platforms. Off by default; only `true`, `1`, `yes` or `on` turn it on. |
| `VCS_CONNECTIONS_ENABLED` | `false` | `config.py` | [Code host connections](../admin-guide/vcs-connections.md): access tokens a super_admin registers for a GitHub or GitLab host and binds to groups, and the switch that lets a GitHub App credential post commit statuses. Off by default; only `true`, `1`, `yes` or `on` turn it on. While it is off every `/v1/admin/vcs-connections` route and the app credential commit-status switch answer 404 and are absent from the OpenAPI document, and no project uses a connection. The pull request comment uses `GITHUB_TOKEN` and `GITLAB_TOKEN` either way, unchanged. Connection calls go through the environment proxy when it applies to the host (`HTTPS_PROXY` or `ALL_PROXY` set, host not in `NO_PROXY`); otherwise they dial the address the host name was checked to. |
| `DEPLOYMENT_RECORDS_ENABLED` | `false` | `config.py` | [Deployment records](deployment-records-api.md): a person or CI reports which scan or release of a project a service runs in an environment. Off by default; only `true`, `1`, `yes` or `on` turn it on. While it is off both deployment routes answer 404 and are absent from the OpenAPI document, nothing writes a record, the findings filter refuses `priority_reason=deployed_production` like an unknown value, and stored priorities are computed with model p1 as before. Model p2 is in force only while both this and `SERVICES_ENABLED` are on; with services off the model stays p1 whatever this says. Then, with `PRIORITY_STORAGE_ENABLED` on for stored values, a finding in the scan that a current record of a still-linked service reports as running in production gets the reason code `deployed_production` and one tier up. The routes also need `SERVICES_ENABLED`. Turning it on or off changes the model; stored values move to the other model at their next trigger or the daily backfill. |
| `GATE_VERDICTS_ENABLED` | `false` | `config.py` | [Gate verdicts](gate-verdicts-api.md): `POST /v1/projects/{id}/gate-verdicts` judges every gate for a commit, stores the verdict and posts it as a commit status through the project's code host connection. Posting also needs `VCS_CONNECTIONS_ENABLED`; without a connection the verdict is stored and answered with `posted: false`. Off by default; only `true`, `1`, `yes` or `on` turn it on. While it is off the route answers 404 and leaves the OpenAPI document. It also needs the beat process running `trustedoss.gate_verdict_repost` (every 5 minutes, in the default schedule), which posts unsettled and failed statuses again and re-evaluates stored verdicts; a beat schedule without it keeps the setting off, with the configuration error `config.gate_verdicts_without_repost` in the log. See [Re-evaluation and repost](gate-verdicts-api.md#reevaluation). |
| `PORTAL_PUBLIC_URL` | _(empty)_ | `policy_gate.py`, `portal_urls.py` | The address of this portal, used in links sent to a code host: the project link in the merge request or pull request comment, and the link from a gate verdict commit status to the verdict page. The commit status link is sent only when this is an https address without user information, query or fragment. Empty: no links. From 0.31.1, password reset mails and the return from sign-in use it too, and outside `APP_ENV=dev`, an `http://` address or a value that is not an address gets a warning from `python -m scripts.check_config` and in the backend log at startup. |
| `GITLAB_API_BASE` | `https://gitlab.com/api/v4` | `sca_comment.py` | The API address of the GitLab that merge request comments are posted to. Set it for a self-hosted GitLab. A comment is posted only when the project's Git URL is on this host. See [GitLab CI](../ci-integration/gitlab-ci.md). |
| `GITLAB_HOST_ALIASES` | _(empty)_ | `sca_comment.py` | Other host names of that same GitLab, separated by commas, for projects that clone from another name. Host names only: an entry with a scheme, port or path is left out, with the warning `gitlab_host_aliases_ignored` in the log. Do not list another GitLab server. Ports are not compared, so two GitLab servers on one host are not told apart. |
| `PR_COMMENT_REPOSITORIES` | _(empty)_ | `comment_repositories.py` | Which repositories `GITHUB_TOKEN` and `GITLAB_TOKEN` may comment on, and for which group: `github:owner/repo=<group id>` or `gitlab:group/project=<group id>`, separated by commas. An owner or group covers the repositories under it, and `*` in place of the id allows every group. Empty: no pull request or merge request comment is posted. See [Repositories the tokens may comment on](../admin-guide/vcs-connections.md#comment-repositories). |
| `HOST_TEXT_LANGUAGE` | `en` | `config.py` | Language of the text the portal writes on a code host: the gate verdict commit status description, the merge request or pull request comment and the CI job log summary. `en` or `ko`; any other value is treated as `en` and logged once. One value for the deployment. The gate reason line of the comment and the finding values stay in English. |
| `GATE_VERDICT_RATE_LIMIT` | `60/minute` | `config.py` | [Gate verdict](gate-verdicts-api.md#limits) writes per API key, or per person for a user token, checked after access (429 with `Retry-After`). Each write holds a database connection while it waits for the commit's lock and while it posts. |
| `COMMIT_STATUS_PENDING_ENABLED` | `false` | `config.py` | [Pending statuses](../admin-guide/commit-status-guard.md): a GitLab Pipeline Hook to `POST /v1/webhooks/gitlab/projects/{id}/pipeline` or a GitHub App `pull_request` event to `POST /v1/webhooks/github-app` puts a `pending` status under the gate's name on the pipeline's commit until the verdict replaces it. Only for projects that already post verdicts and have a blocking gate. Off by default; only `true`, `1`, `yes` or `on` turn it on. While it is off both routes answer 404 and leave the OpenAPI document. It counts as on only while `GATE_VERDICTS_ENABLED` is in force and the beat process runs `trustedoss.commit_status_guard` (every 5 minutes, in the default schedule), which also posts pendings whose first try failed; otherwise it stays off and the log has the configuration error `config.commit_status_guard_missing`. |
| `COMMIT_STATUS_FORGERY_CHECK_ENABLED` | `false` | `config.py` | [Forgery check](../admin-guide/commit-status-guard.md#forgery): every 5 minutes the guard reads the statuses on recent head commits and, where another account wrote a status under the gate's name, posts ours again, writes the audit action `commit_status.forged` and notifies the Team Admins. Off by default; the same requirements as `COMMIT_STATUS_PENDING_ENABLED`. |
| `POSTURE_SNAPSHOTS_ENABLED` | `true` | `config.py` | [Daily posture snapshots](../admin-guide/posture-snapshots.md): the beat `trustedoss.posture_snapshot` (hourly at :48 UTC, in the default schedule) records each live project's maturity level, gate states and open, overdue, held and excepted findings once per UTC day. On by default since 0.31.1; set `false` to switch it off (only `true`, `1`, `yes` or `on` count as on). While it is off the beat returns before reading anything and nothing is written. Nothing shows the rows yet. |
| `GATE_VERDICT_MAX_CONCURRENT_PER_PROJECT` | `4` | `config.py` | [Gate verdict](gate-verdicts-api.md#limits) writes of one project in progress at once, over all backend processes; one past it is refused at once with 429. Between 1 and 64. |
| `GATE_VERDICT_REPOST_WINDOW_DAYS` | `30` | `config.py` | Days a stored gate verdict stays live. Inside the window a head verdict may be reposted, and retention keeps the scan and security check runs it stands on; past it only the verdict's per-gate results are kept. 1 to 3650. See [Data retention → Gate verdicts](../admin-guide/data-retention.md#gate-verdicts). |
| `BLOCK_PRIORITY_ENABLED` | `false` | `config.py` | A [priority threshold](check-policies-api.md#block-priority) on the per-gate check policies: a finding also counts against a gate when its stored priority is at or above the policy's `block_priority`, and blocks when either threshold says so. It needs `PRIORITY_STORAGE_ENABLED`: a gate whose findings have no stored priority [waits, or counts as missing evidence](check-policies-api.md#block-priority), rather than pass. Off by default; only `true`, `1`, `yes` or `on` turn it on. While it is off the [per-gate checks](gate-result-checks.md) count by severity only whatever the column holds, the check policy API refuses `block_priority` with 422 (even as `null`) and leaves it out of its answers and the OpenAPI document, and a write keeps the value a row already has. |
| `GATE_MALICIOUS_ENABLED` | `true` | `policy_gate.py` | Whether the build gate blocks on known-malicious packages. On by default, unlike the other `GATE_*` knobs: those tune how strictly an existing signal is read, this one decides whether an active attack reaches production. Blocks regardless of severity — a malicious package has no honest version to upgrade to. When off the gate's `malicious_component_count` is 0 because nothing was checked, and `malicious_gate_enforced` says so. Only `false` / `0` / `no` disable. |
| `GATE_EPSS_THRESHOLD` | (unset) | `policy_gate.py` | Optional EPSS gate. A value from `0` to `1`. When set, the build gate also fails if any open finding has `epss_score >= GATE_EPSS_THRESHOLD`, and the gate result carries `epss_gate_count` + `epss_threshold`. **Unset (the default) disables the EPSS gate**; only the existing Critical-CVE, forbidden-license and malicious-package conditions apply. Findings without an EPSS value never trip the gate. EPSS values come from the separate EPSS sync, which is off by default (`EPSS_REFRESH_ENABLED`); without it no finding has a score and the threshold never trips unless `GATE_EPSS_ON_MISSING_DATA=block`. |
| `GATE_REACHABLE_CRITICAL_ONLY` | (unset, off) | `policy_gate.py` | When on (`1`, `true`, `yes`, `on`), the Critical-vulnerability condition leaves out findings that reachability analysis proved unreachable, on scans that were analysed. A finding that was not analysed still blocks. It never makes the gate stricter. |
| `GATE_KEV_ENABLED` | (unset, off) | `policy_gate.py` | Adds a condition: an open finding whose CVE is in the CISA KEV catalog fails the gate. Needs the KEV sync (`KEV_REFRESH_ENABLED`, on by default). Truthy values: `1`, `true`, `yes`, `on`. |
| `GATE_KEV_ON_MISSING_DATA` | `allow` | `policy_gate.py` | What the KEV condition does when the catalog was never synced: `allow` or `block`. An unrecognised value counts as `allow` and is logged. |
| `GATE_EOL_ENABLED` | (unset, off) | `policy_gate.py` | Adds a condition: a component past its end-of-life date fails the gate. Same truthy values. |
| `GATE_EOL_ON_MISSING_DATA` | `allow` | `policy_gate.py` | What the end-of-life condition does when no end-of-life data is available: `allow` or `block`. |
| `GATE_INCOMPLETE_SCAN_ENABLED` | (unset, off) | `policy_gate.py` | Adds a condition: a scan that could not analyse part of the project fails the gate. Same truthy values. |
| `GATE_INCOMPLETE_SCAN_ON_UNKNOWN` | `allow` | `policy_gate.py` | What that condition does when completeness cannot be told: `allow` or `block`. |
| `GATE_EPSS_ON_MISSING_DATA` | `allow` | `policy_gate.py` | What the gate does when a configured `GATE_EPSS_THRESHOLD` could not be evaluated because no open finding on the scan carries an EPSS score. `allow` (the default) lets the build through, which is the behaviour every deployment had before this option existed, so upgrading changes no result. `block` fails the build, so a configured threshold cannot be ignored in silence. Applies to the "nothing scored at all" case only: partial coverage is normal, because EPSS does not score every CVE, and never blocks. The gate result reports which case it was in `epss_outcome`. |

See [build gate](./glossary.md#build-gates) for the gate model and [Gate the build on EPSS](../ci-integration/github-actions.md#gate-the-build-on-epss-optional) for the CI walkthrough.

## Groups

| Key | Default | Read by | Description |
|---|---|---|---|
| `GROUP_CASCADE_ENABLED` | `true` | `config.py` | Whether a membership or API key scoped to a group also reaches that group's subgroups. On by default: a group only reaches its descendants once an administrator has moved it into the hierarchy on purpose, so turning this on changes nothing for a deployment that has not yet nested any groups. Only the exact value `false` (any letter case) restores the pre-hierarchy behavior of a flat, single-group scope. Changing it also changes which service links count, so effective service tiers can rise or fall with no change request; change it deliberately and review the services afterwards ([services](services-api.md#link-approval)). |
| `GROUP_SEARCH_RATE_LIMIT` | `20/minute` | `config.py` | slowapi limit for `GET /v1/groups` in search mode (`?q=`), keyed per authenticated user. This is the endpoint behind the project-creation group picker's live-typing search, so it is sized for keystroke-rate calls rather than the occasional read the drill-down mode gets. |

See [Nested groups](../admin-guide/users-and-teams.md) for the cascade's user-facing behavior.

## Scan pipeline

| Key | Default | Read by | Description |
|---|---|---|---|
| `SCAN_CONCURRENCY_CAP_PER_TEAM` | `10` | `config.py` | Queued plus running scans one team may have. A scan that would pass it is refused with `429` (type `urn:trustedoss:problem:concurrent_scan_limit`). `0` or a negative value removes the cap. |
| `SCAN_TRIGGER_RATE_LIMIT` | `20/minute` | `config.py` | slowapi limit for starting a scan, per key or user. |
| `SCAN_HARD_TIME_LIMIT_SECONDS` | `3900` | `config.py` | Hard time limit (the worker process is killed) of a scan task. It is raised to the soft limit plus the grace period when set lower. |
| `SBOM_INGEST_MAX_BYTES` | `33554432` (32 MiB) | `config.py` | Largest SBOM an upload may carry; a larger body is refused with `413`. |
| `VULN_REMATCH_INTERVAL_HOURS` | `6` | `config.py` | Minimum hours between two automatic re-matches of the same scan against the current vulnerability data. Bounded to 1 to 168. |
| `TRUSTEDOSS_SCAN_BACKEND` | `real` | `config.py` | `real` (subprocess `cdxgen` / scancode / Trivy) or `mock` (fixture JSON). `mock` is the dev / CI default for the test harness; production must leave this as `real`. |
| `SCAN_ENGINE` | `inprocess` | `config.py` | **`inprocess` in the code and the demo; `docker-compose.yml` and the Helm chart set `bomlens`.** Which engine produces a source scan's SBOM and vulnerability report: `inprocess` (build preparation and cdxgen in `worker-build`, scancode and Trivy in `worker-scan`) or `bomlens` (the BomLens image: the worker runs its execution plan through the Docker API and reads its result through the engine contract). Read when a scan is queued: a `bomlens` source scan goes to the engine worker's own queue. `bomlens` needs `worker-engine` and its Docker API proxy (started with the compose stack), `SCAN_WORKSPACE_VOLUME` and `SCAN_TRIVY_CACHE_VOLUME` (`install.sh` and `upgrade.sh` write them). Any other value reads as `inprocess`. See [Scan engine](../admin-guide/scan-engine.md). |
| `SCAN_BOMLENS_IMAGE` | pinned in the release | `config.py` | BomLens image for the execution plan and stage 2, as `repo:tag@sha256:...`. Empty uses the image this release pins. An override without a digest, without a tag or tagged `latest` is refused. |
| `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` | pinned in the release | `config.py` | BomLens variant with scancode, used for stage 2 when `SCANCODE_ENABLED` is on. Same format and pinning rule as `SCAN_BOMLENS_IMAGE`. |
| `SCAN_BOMLENS_NETWORK` | *(empty)* | `config.py` | Docker network for stage 1, the step that resolves dependencies from the package registries. Empty refuses that step. `host`, `none`, `bridge`, `default`, `trustedoss`, `trustedoss-docker-api`, an ID in place of a name and any network the worker itself is on (by name or ID) are refused, and so is every value when the worker cannot read its own networks. `docker-compose.yml` sets `trustedoss-scan-egress`, which you create once (see the administrator guide). |
| `DOCKER_HOST` | *(unset)* | `docker_guard.py` | The Docker API endpoint. Set only on the BomLens engine worker (`docker-compose.yml` sets it on `worker-engine`). A worker where it is set (any scheme), where a Docker socket sits at `/var/run/docker.sock` or `/run/docker.sock`, or where the name `docker-socket-proxy` resolves runs the engine's tasks only and refuses build preparation, cdxgen and govulncheck, because code from the scanned repository could use the API to start a privileged container. |
| `SCAN_ENGINE_BACKEND` | `docker` | `config.py` | Where the BomLens engine's containers run: `docker` (through the Docker API, the compose path) or `kubernetes` (one Job per container in the engine worker's namespace, the Helm path). Anything else reads as `docker`. The Helm chart sets `kubernetes` on its engine worker. |
| `SCAN_ENGINE_K8S_NAMESPACE` | *(the pod's own)* | `config.py` | Namespace of the engine Jobs. Empty reads the pod's own namespace. Used with `SCAN_ENGINE_BACKEND=kubernetes`. |
| `SCAN_ENGINE_K8S_WORKSPACE_CLAIM` | *(empty)* | `config.py` | The PersistentVolumeClaim that holds the scan workspaces, which the worker mounts and the Jobs mount by sub-path. Required with `kubernetes`; it must be a claim several pods can mount at once. |
| `SCAN_ENGINE_K8S_TRIVY_CLAIM` | *(empty)* | `config.py` | The PersistentVolumeClaim that holds the worker's Trivy database, which the stage 2 and image scan Jobs mount read-only. Required with `kubernetes`. |
| `SCAN_ENGINE_K8S_SERVICE_ACCOUNT` | *(namespace default)* | `config.py` | ServiceAccount the engine Jobs run as. It needs no permission: the Jobs are given no token. |
| `SCAN_ENGINE_K8S_IMAGE_PULL_SECRETS` | *(empty)* | `config.py` | Comma-separated names of the Secrets the engine Pods pull images with. |
| `SCAN_ENGINE_K8S_NODE_SELECTOR` | *(empty)* | `config.py` | Comma-separated `key=value` pairs a node must have for the engine Pods. |
| `SCAN_ENGINE_K8S_PRIORITY_CLASS` | *(empty)* | `config.py` | `priorityClassName` of the engine Pods. |
| `SCAN_ENGINE_K8S_FS_GROUP` | *(the worker's group)* | `config.py` | `fsGroup` of the engine Pods, so they can write the workspace the worker owns. |
| `SCAN_ENGINE_K8S_SECRET_NAME` | *(empty)* | `config.py` | The Secret whose keys hold credentials for the engine Pods, named after the variable they fill (`HTTPS_PROXY`). A proxy address with a login is handed to the Jobs only as a reference into this Secret; with none set it is refused. |
| `BOMLENS_PORTAL_INSTANCE_ID` | `default` | `config.py` | Names this installation on its engine containers (`bomlens_portal.instance` label). Called `TRUSCA_INSTANCE_ID` before 0.27.0; the old name is still read, with a deprecation warning, while this one is unset. The engine-container reaper only lists and removes containers with its own value, so set a unique one when several installations share a Docker daemon. Letters, digits, `.`, `_` and `-` only. |
| `CELERY_WORKER_REMOTE_CONTROL` | `true` | `config.py` | Whether a Celery worker answers broadcast control commands (revoke, inspect). `docker-compose.yml` sets `false` on `worker-engine`, the worker that reaches the Docker API; a cancelled engine scan then stops at its next stage instead of on a revoke. Only `false`, `0` and `no` turn it off. |
| `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` | *(empty)* | `config.py` | Where stage 1's cdxgen language images are pulled from: everything before the image name, for example `registry.example/mirror/cdxgen/` (a final `/` is added when missing). Empty leaves BomLens's default, `ghcr.io/cdxgen/`. Passed to `MODE=PLAN` as BomLens's `CDXGEN_IMAGE_PREFIX`; the plan keeps the published digests, so the mirror must hold every platform under the same digest. A value that is not a registry host (with a dot, a port or `localhost`) and a path of at least one part fails the scan before any container starts, with the rule in the error and not the value. Every image under the prefix is allowed, so name a path that holds only the cdxgen images (for a pull-through cache, down to `/<proxy-project>/cdxgen/`). See [Offline install → Stage 1 images](../admin-guide/offline-install.md#bomlens-stage1-images). |
| `SCAN_BOMLENS_STAGE1_REPOSITORIES` | *(empty)* | `config.py` | Comma-separated repository prefixes a plan's stage 1 image must start with. A prefix that does not end in `/` is ignored. Empty allows `ghcr.io/cdxgen/`, or only `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` when that is set; the image prefix is always allowed next to the listed ones. |
| `SCAN_BOMLENS_STAGE1_READ_ONLY_ROOT` | `true` | `config.py` | Run stage 1 with a read-only root filesystem. `false` lets build preparation install into the language image (Python's `pip install`), which otherwise fails and leaves those transitive dependencies out. |
| `SCAN_BOMLENS_STAGE1_TIMEOUT_SECONDS` | `1800` | `config.py` | Seconds stage 1 may run. A stage 1 past its limit is killed, the source tree is restored, and stage 2 falls back to reading the manifests. Clamped to 60..21600. |
| `SCAN_BOMLENS_STAGE2_TIMEOUT_SECONDS` | `1800` | `config.py` | Seconds stage 2 may run before it is killed; a killed stage 2 fails the scan. Clamped to 60..21600. |
| `SCAN_CONTAINER_ENGINE` | `inprocess` | `config.py` | **`inprocess` in the code and the demo; `docker-compose.yml` and the Helm chart set `bomlens`.** Which engine runs a container image scan, separately from `SCAN_ENGINE`: `inprocess` (the worker runs `trivy image`) or `bomlens` (the BomLens image in `MODE=IMAGE` reads the image from its registry without a Docker socket, on the engine worker). Read when a scan is queued. `bomlens` needs what `SCAN_ENGINE=bomlens` needs, and refuses an image whose registry has a stored registry credential. Any other value reads as `inprocess`. See [Dynamic scan executor → Container image scans on the engine](../admin-guide/scan-engine.md#engine-container-scans). |
| `SCAN_BOMLENS_IMAGE_TIMEOUT_SECONDS` | `1800` | `config.py` | Seconds one BomLens image scan may run before it is stopped; a stopped run fails the scan. Clamped to 60..21600. |
| `SCAN_TRIVY_CACHE_VOLUME` | *(empty)* | `config.py` | Named volume holding the worker's Trivy database, mounted read-only into stage 2, which has no network. Required with `SCAN_DOCKER_VOLUME_STRATEGY=named` (compose: `<project>_trivy-cache`). |
| `SCANCODE_ENABLED` | `true` under Docker Compose, otherwise off | `config.py`, `docker-compose.yml` | Whether scancode detects licenses in the project's own source files. `docker-compose.yml` passes `true` unless `.env` sets it. Without compose the code default is off, and the Helm chart does not set it, so a Helm install needs `env.extraEnv` to turn it on. It does not feed vulnerability matching, so turn it off if you do not use detected first-party licenses. Only `true` / `1` / `yes` enable it. |
| `SCANCODE_TIMEOUT_SECONDS` | `600` | `config.py` | Hard wall-clock limit for the scancode first-party license stage. On timeout the scan continues with declared licenses only (best-effort). |
| `SCANCODE_MAX_FILES` | `20000` | `config.py` | Ceiling on eligible first-party files (after the exclude filter). Over this, scancode is skipped and the scan keeps declared licenses only. |
| `SCANCODE_MAX_DETECTIONS` | `5000` | `config.py` | Cap on the number of detected-license findings persisted per scan. |
| `SCANCODE_MAX_RESULT_BYTES` | `268435456` (256 MB) | `config.py` | Ceiling on the scancode JSON artefact before parsing — guards against an OOM from a hostile tree. |
| `SCANOSS_ENABLED` | `false` | `config.py` | Master opt-in for the SCANOSS vendored-OSS stage. **Off by default.** When `true`, the stage fingerprints the source tree and sends those fingerprints (never source) to `SCANOSS_API_URL` to identify copied-in OSS — enable only with operator consent to that external egress. When `false` the stage is skipped entirely (no scanner, no egress). See [Components & licenses → Vendored-OSS identification](../user-guide/components-and-licenses.md#vendored-oss). |
| `SCANOSS_API_URL` | `https://api.osskb.org` | `config.py` | SCANOSS knowledge-base endpoint the fingerprints are matched against (used only when `SCANOSS_ENABLED=true`). Point this at a self-hosted SCANOSS instance to keep fingerprints inside your network. |
| `SCANOSS_API_KEY` | *(empty)* | `config.py` | Optional API key for `SCANOSS_API_URL` (a paid / self-hosted endpoint). Empty uses the free `api.osskb.org` tier. |
| `SCANOSS_TIMEOUT_SECONDS` | `300` | `config.py` | Hard wall-clock limit for the SCANOSS stage. On timeout the scan continues without vendored-OSS results (best-effort). |
| `TRUSTEDOSS_VERSION` | `unknown` | `config.py` | The version this deployment states as its own: in SLSA provenance, on the About screen, and as the SBOM tool version in every document BomLens Portal produces. Release images inject the tag at build time (`ARG TRUSTEDOSS_VERSION`), and `docker-compose.yml` does not pass the key, so a value in `.env` has no effect. The default is deliberately not a plausible version number: a placeholder would make all three assert a release that does not exist, and `unknown` is what the 2026 SBOM minimum elements ask for when no identifier is available. |
| `TRUSTEDOSS_COMMIT` | `unknown` | `config.py` | The commit this image was built from, injected at build time the same way as `TRUSTEDOSS_VERSION`. Surfaced on the About screen and the `bomlens_portal_build_info` metric so an operator can tell which build is actually running. |
| `TRUSTEDOSS_BUILT_AT` | `unknown` | `config.py` | UTC build timestamp (ISO 8601), same injection mechanism as `TRUSTEDOSS_COMMIT`. Also published as `bomlens_portal_build_time_seconds` so a collector can compute image age without parsing a metric label. |
| `SBOM_AUTHOR` | *(unset)* | `config.py` | The entity that creates the SBOM data, recorded as the SBOM author on every export. The 2026 SBOM minimum elements ask an SBOM to name it, and nothing in a scan can discover it — it is the organisation operating the portal. Left unset the field is omitted rather than filled with a placeholder, which would satisfy the element while telling a recipient nothing. |
| `SCAN_SCOPE_FILTER_ENABLED` | `true` | `config.py` | Master switch for the runtime-scope post-filter: source scans drop non-deployable dependencies (Maven `test`/`provided`, npm `devDependencies`) from the SBOM before persist, signing and Trivy matching. Pure local transformation, no egress. Only the exact tokens `false` / `0` / `no` disable it. See [Components & licenses → Runtime-scope filtering](../user-guide/components-and-licenses.md#runtime-scope-filtering). |
| `SCAN_SCOPE_FILTER_MAVEN_ENABLED` | `true` | `config.py` | Maven half of the scope filter (drops cdxgen scope `optional`/`excluded` nodes). Disable if a project relies on Maven `<optional>true</optional>` **runtime** dependencies — cdxgen tags those `optional` exactly like test scope, so they are dropped too. |
| `SCAN_SCOPE_FILTER_NODE_ENABLED` | `true` | `config.py` | npm half of the scope filter (drops packages the committed/generated `package-lock.json` classifies as `dev`). A package absent from the lockfile is always kept. |
| `SCAN_SCOPE_FILTER_NON_DEPLOYABLE_ENABLED` | `true` | `config.py` | Path half of the scope filter: drops a component whose every manifest sits under a `test`/`tests`/`examples`/`demo`/`benchmark`-style directory (full list in the user guide). Disable when a repository ships code from such a directory. Part of the scan-reuse fingerprint, so flipping it never reuses an earlier scan. |
| `LICENSE_FETCH_ENABLED` | `true` | `config.py` | Post-cdxgen license enrichment. When cdxgen emits a component with no SPDX license (common for a bare `requirements.txt` / `go.mod`), the pipeline asks the component's public registry (PyPI / Maven Central / crates.io / pkg.go.dev / RubyGems / NuGet) for the declared license by purl and caches it - this pulls the "unknown" license ratio down. Only a package name+version leaves the network (the registry the package manager already contacts), so it defaults **on**, unlike the SCANOSS fingerprint egress. Set `false` / `0` / `no` on an **air-gapped** deployment so an unlicensed component stays unknown instead of paying a per-component network timeout. The fetcher also re-checks a component whose SBOM recorded exactly one license that would block the build: package metadata often lists several licenses the recipient may choose between, and an SBOM that carries only the first of them fails a gate the package does not deserve to fail. |
| `LICENSE_FETCH_SCAN_BUDGET_SECONDS` | `300` | `config.py` | Seconds of registry lookups one scan may spend on license enrichment (cache hits are free and do not count). When it is spent the remaining components stay license-unknown, the scan still succeeds, and `scan_metadata.license_enrichment` records how many lookups were not made. Those components are not cached as a miss, so the next scan of them continues the lookups. The check runs between lookups, so a scan can overrun by one lookup. A non-numeric or non-positive value falls back to the default. |
| `LICENSE_FETCH_CONSECUTIVE_FAILURE_LIMIT` | `30` | `config.py` | After this many consecutive lookups that got no answer from the registry (connection error, timeout, 429 or 5xx after every retry), a scan stops looking up licenses. A registry replying "not found" (404) is answering and resets the count. The skipped lookups are recorded in `scan_metadata.license_enrichment` and are not cached. A non-integer or non-positive value falls back to the default. |
| `LICENSE_FETCH_MAVEN_PARENT_MAX_DEPTH` | `3` | `config.py` | A Maven component whose own POM declares no `<licenses>` takes them from its `<parent>` POM, and that one from its own parent. This is how many parent links a lookup follows. Reaching the limit leaves the component license-unknown; it is not an error. `0` turns inheritance off and reads only the component's own POM. A parent shared by several components is looked up once and cached. The license row records the ancestor it came from in `raw_data.inherited_from`. A non-integer or negative value falls back to the default. |
| `EXTERNAL_PACKAGE_LOOKUP_ENABLED` | `true` | `config.py` | Whether the deps.dev package/advisory lookup (pre-adoption catalog search) makes outbound calls, gating both `GET /v1/external-packages` and `GET /v1/external-advisories/{id}`. Same shape as `LICENSE_FETCH_ENABLED`: only a package name/ecosystem or an advisory id leaves the network, to a fixed public host (`api.deps.dev`), so it defaults **on**. Set `false` / `0` / `no` on an **air-gapped** deployment to hide the lookup entry points and answer 404 rather than a per-call timeout. |
| `MALICIOUS_ENABLED` | `true` | `config.py` | Known-malicious package flagging: components are matched against a snapshot of OSV `MAL-` advisories vendored with the release and stamped `flagged` / `clear` on the shared catalog. Fully offline, zero egress. Not a vulnerability axis — no finding is created and the count never enters severity totals. Turning this off leaves the columns unset, which surfaces render as *not assessed* rather than clean. Only `false` / `0` / `no` disable. See [Components & licenses → Known-malicious packages](../user-guide/components-and-licenses.md#known-malicious-packages). |
| `MALICIOUS_REFRESH_ENABLED` | `false` | `config.py` | Whether the weekly beat may rebuild the malicious snapshot from the OSV archives (~274 MB). Off by default like every other new egress target. The re-stamp half of that beat always runs — it is local — so leaving this alone still lets a release upgrade reach existing rows. Air-gapped installs never turn it on. |
| `MALICIOUS_WAIVE_MAX_DAYS` | `30` | `license_policy_service.py` | Longest lifetime a malicious-package waiver may have. Shorter than `LICENSE_WAIVE_MAX_DAYS` on purpose: a license waiver can be a settled decision, a malicious waiver only buys time to challenge the advisory upstream. Lowering it does not shorten waivers already written. |
| `MALICIOUS_SNAPSHOT_STALE_DAYS` | `60` | `config.py` | Age at which the admin panel calls the malicious snapshot stale. Shorter than the EOL panel's 180 because advisories are published daily. |
| `EOL_ENABLED` | `true` | `config.py` | End-of-life flagging: components matching the endoflife.date product whitelist are stamped `eol` / `supported` / `unknown` on the shared catalog. Fully offline — verdicts come from a snapshot vendored with the release, zero egress. Only `false` / `0` / `no` disable. See [Components & licenses → End-of-life flagging](../user-guide/components-and-licenses.md#end-of-life-flagging). |
| `EOL_SNAPSHOT_PATH` | *(empty: the shipped file)* | `config.py` | Operator override for the endoflife.date snapshot. Air-gapped installs can build a fresher snapshot on a connected host (`python3 scripts/refresh_eol_snapshot.py`), mount it into the backend, the workers and beat, and point this at the path inside the container. |
| `EOL_REFRESH_ENABLED` | `false` | `config.py` | Opt-in live fetch: the weekly beat downloads fresh lifecycle data from `EOL_FEED_URL_TEMPLATE`. **Off by default** — this is new egress to a third-party host; the beat's local re-stamp pass runs either way. Only the exact tokens `true` / `1` / `yes` enable (fail-closed, the SCANOSS posture). |
| `EOL_FEED_URL_TEMPLATE` | `https://endoflife.date/api/{product}.json` | `config.py` | Per-product API template for the live fetch (`{product}` is substituted). Point at an internal mirror to keep the egress inside your network. |
| `EOL_REFRESH_TIMEOUT_SECONDS` | `15` | `config.py` | HTTP timeout per product request during the live fetch. Bounded `[1, 120]`; the whole sweep is additionally capped at 60 s wall-clock. |
| `WORKSPACE_HOST_PATH` | `/tmp/trustedoss` | `config.py`, `docker-compose.yml` | Path of the scan workspace as the process sees it. Holds repo clones + scan artefacts (cdxgen SBOM, scancode output). The compose stack fixes it to `/workspace`, so a value in `.env` has no effect there; to use another disk, see [Keep the workspace in a host directory](../admin-guide/disk-and-health.md#workspace-host-directory). |
| `SECURITY_CHECK_STORAGE_PATH` | `/var/lib/trustedoss/security-checks` | `config.py` | Root directory for uploaded security check (SARIF) files, kept apart from `WORKSPACE_HOST_PATH`. Compose and Helm set it to the volume mounted into the backend and `worker-security-check`. See [Security check uploads](../admin-guide/security-check-uploads.md). |
| `SECURITY_CHECK_UPLOAD_MAX_BYTES` | `10485760` | `config.py` | Largest upload request body, held to 1 MiB .. 32 MiB. |
| `VEX_IMPORT_MAX_BYTES` | `8388608` | `vex_import.py` | Largest VEX document `POST /v1/projects/{project_id}/vex/import` accepts (413 above it). |
| `VEX_IMPORT_MAX_STATEMENTS` | `10000` | `vex_import.py` | Most statements (OpenVEX) or vulnerabilities (CycloneDX) one VEX document may carry (413 above it). Each matched statement is written under the project's judgment lock, which also holds back that project's scan saves, and leaves an audit row that cannot be removed, so the default is lower than the byte limit would allow. An import also stops and answers 503 if it holds the lock for more than 30 seconds. |
| `DEVSECOPS_APPLIED_WINDOW_DAYS` | `30` | `config.py` | Days a successful security check run keeps the check at `covered` in the project summary. After that it reads `stale`. Held to 1 .. 3650. |
| `DEVSECOPS_MATURITY_MAX_AGE_DAYS` | `365` | `config.py` | Days after which the last success of a security check no longer counts toward the project's maturity level. Held to 1 .. 3650. |
| `SECURITY_CHECK_RUN_RETENTION_DAYS` | `400` | `config.py` | Days a security check run record and its results are kept. 30 .. 3650; 0 or a lower value does not mean for ever, the default is used. |
| `SECURITY_CHECK_RESULT_RETENTION_DAYS` | `90` | `config.py` | Days an upload keeps its results and cleaned copy, unless it is among the newest of its kind. Also how long a finding no baseline run has seen is kept. 7 .. 3650; a lower value uses the default. |
| `SECURITY_CHECK_RESULT_KEEP_RUNS` | `5` | `config.py` | Newest completed runs per tool, scan target and ref that keep their results past the result retention, until the run retention. 1 .. 1000; a lower value uses the default. |
| `SECURITY_CHECK_TARGET_RETIRE_DAYS` | `90` | `config.py` | A scan target with no baseline run for this long is no longer protected from cleanup. The vulnerability verdict move also leaves a project and check whose default branch scans are older than this, when newer scans are of other branches (`stale_baseline_scan`, see [Moving the vulnerability verdicts](../installation/upgrade.md#sca-verdict-cutover-removal)). 7 .. 3650; a lower value uses the default. |
| `SECURITY_CHECK_TARGETS_WARN` | `20` | `config.py` | Active scan targets of one project and check above which Team Admins are warned. See [retention and warnings](../admin-guide/security-check-uploads.md#retention). |
| `SECURITY_CHECK_DROP_HOLD_MIN` | `20` | `config.py` | When one baseline run would resolve at least this many security check findings of a scan target at once, and also at least `SECURITY_CHECK_DROP_HOLD_RATIO` of the findings that scan target showed before the run, the resolutions are held for a Team Admin instead. Findings held earlier for a tool version change, which the run would now resolve, count too. A value below 1 is raised to 1, and one above 100000 is capped. Used only with `SECURITY_FINDING_STATES_ENABLED`. The default is an estimate; adjust it to your projects. |
| `SECURITY_CHECK_DROP_HOLD_RATIO` | `0.5` | `config.py` | The share of the findings a scan target showed (not of the raw result count) that has to disappear at once, together with `SECURITY_CHECK_DROP_HOLD_MIN`, for the resolutions to be held. 0 .. 1; a value outside is clamped and one that is not a number uses the default. |
| `SECURITY_FINDING_RESOLVED_RETENTION_DAYS` | `730` | `config.py` | Days a security check finding with a status is kept after it was resolved. One that is not resolved is not removed, and neither is one that an exception or a two-person approval names or that waits in a hold. 365 .. 3650; a lower value uses the default, and a higher one is capped at 3650. |
| `POSTURE_SNAPSHOT_RETENTION_DAYS` | `1095` | `config.py` | Days a [posture snapshot](../admin-guide/posture-snapshots.md#retention) is kept; the daily beat `trustedoss.posture_snapshot_retention` (04:30 UTC) removes older days. 400 .. 3650; a lower value uses the default, and a higher one is capped at 3650. |
| `SECURITY_FINDING_EXCEPTION_MAX_DAYS` | `180` | `config.py` | The longest a security finding exception may last: its expiry date has to be after the day it is asked for and at most this many days later. It applies to every scope, one finding up to a group rule. A request that no longer fits after the value is lowered cannot be approved. 1 .. 1095; a lower value is raised to 1 and a higher one capped. Used only with `SECURITY_FINDING_STATES_ENABLED`. See [Security findings API](./security-findings-api.md#exceptions). |
| `SECURITY_FINDING_SLA_DAYS_<CHECK>_<SEVERITY>` | unset | `config.py` | Remediation window in days of security check findings, one key per check (`SECRET_DETECTION`, `SAST`, `SCA`, `CONTAINER`, `IAC`, `DAST`) and severity (`CRITICAL`, `HIGH`, `MEDIUM`, `LOW`), for example `SECURITY_FINDING_SLA_DAYS_SAST_HIGH`. Unset or empty: secret detection uses 7, 7, 14 and 30 days, the other checks use `VULN_SLA_DAYS_<SEVERITY>`. A value outside 1 .. 3650 or not a whole number counts as unset. `info` and `unknown` findings have no window. Used only with `SECURITY_FINDING_STATES_ENABLED`. See [Security findings API](./security-findings-api.md#sla). |
| `SECURITY_FINDING_STATES_ENABLED` | `true` | `config.py` | The findings workflow of the security checks: finding states, held resolutions, exceptions and the Findings view. Set `false` to keep uploads and coverage only; any value other than `true`, `1`, `yes` or `on` turns it off. While it is off, the [security findings API](security-findings-api.md) answers 404. |
| `FINDING_HISTORY_ENABLED` | `true` | `config.py` | The [finding history](../admin-guide/finding-history.md): one row in `security_finding_episodes` each time a security check finding opens and each time it closes, written in the transaction of the finding change, and one row in `security_finding_deadline_outcomes` per episode for its remediation deadline (`met`, `missed`, `closed_by_person` or `paused`), written once and never changed. On by default since 0.31.1; set `false` to switch it off (only `true`, `1`, `yes` or `on` count as on). While it is off no finding change is recorded; a group delete still marks rows already written and the retention still removes old ones. Turning it on later starts the record from the findings open at that time. A portal upgraded from 0.31.0 or earlier starts recording at the first upgrade, from the findings open then. |
| `FINDING_HISTORY_RETENTION_DAYS` | `1095` | `config.py` | How long a [closed episode](../admin-guide/finding-history.md#retention) is kept, counted from when it was recorded closed; a deadline outcome goes with its episode, and a reversal chain is kept until all of it is past the retention. At least 400 and at most 3650; a value below 400 or not a whole number uses the default. An open episode of a live project is never removed. The daily `trustedoss.finding_episode_retention` task removes the rest, whether or not `FINDING_HISTORY_ENABLED` is on. |
| `SERVICES_ENABLED` | `false` | `config.py` | The [services API](services-api.md): services that bundle the projects of one group's tree, with their exposure, environment and data classification. Off by default; only `true`, `1`, `yes` or `on` turns it on. While it is off, every `/v1/services` route answers 404, the same answer as a route that does not exist. Not supported before 0.31.0. See [Turning on prioritisation](../admin-guide/prioritisation.md). |
| `BOMLENS_FORMAT_COMPAT_ENABLED` | `true` | `config.py` | Reads the SBOM shape of BomLens 1.15.13+ outside the engine's own scans: an [uploaded BomLens SBOM](../ci-integration/sbom-upload.md#bomlens-format) leaves the scanned image out of the components and stores the Go standard library as `pkg:golang/stdlib`, and a [VEX import](../user-guide/vex.md#how-matching-works) naming `pkg:github/golang/go` matches that purl. On by default; only `false`, `0`, `no` or `off` turn it off. Read by the backend and the workers. |
| `PRIORITY_STORAGE_ENABLED` | `false` | `config.py` | Stored [finding priorities](../user-guide/devsecops-findings.md#priority-storage): each finding keeps its tier and reason codes, recomputed when an input changes and by a daily pass at 03:35 UTC. Off by default; only `true`, `1`, `yes` or `on` turns it on. While it is off no upload, scan, verdict, refresh or daily pass writes them. Set it on the backend, the workers and beat alike. The findings list's `sort=priority`, its tier and reason filters, and the priority fields of findings and Vulnerabilities rows exist only while it is on ([Ordering by priority](./security-findings-api.md#priority)). Not supported before 0.31.0. See [Turning on prioritisation](../admin-guide/prioritisation.md). |
| `RISK_V2_ENABLED` | `false` | `config.py` | The per-axis [risk model v2](../user-guide/projects.md#risk-model-v2): `risk_v2` on the project overview and governance responses, shown on the Overview tab and, with `SERVICES_ENABLED`, on the Dashboard. Off by default; only `true`, `1`, `yes` or `on` turns it on. While it is off the field is absent and the v1 scores are unchanged either way. Set it on the backend. Not supported before 0.32.0. See [Turning on prioritisation](../admin-guide/prioritisation.md). |
| `SECURITY_CHECK_REPORTED_SERVICE_ENABLED` | `false` | `config.py` | The optional [`service` and `environment` upload fields](sarif-upload-api.md#reported-service). Off by default; only `true`, `1`, `yes` or `on` turns it on. While it is off the upload lists both names in `ignored_fields` and stores nothing, and `GET /v1/services/{service_id}/link-suggestions` answers 404. The values are reported by whoever holds the upload key: they are shown only as service link suggestions and never change a priority, an exposure, an environment or a link. Set it on the backend. Not supported before 0.31.0. |
| `SECURITY_CHECK_PROXY_MAX_BODY_BYTES` | `11534336` | `docker-compose.yml` | Body limit of the upload path at Traefik. Keep it above the previous value. |
| `WORKER_SECURITY_CHECK_MEMORY_LIMIT` | `3g` | `docker-compose.yml` | Memory limit of `worker-security-check`. |
| `WORKER_BUILD_MEMORY_LIMIT` | `6g` | `docker-compose.yml` | Memory limit of [`worker-build`](../admin-guide/scan-engine.md#build-worker). It is a limit, not a reservation. A build that needs more ends, and its scan fails. Its CPU limit is `WORKER_CPU_LIMIT`. |
| `WORKER_BUILD_JOB_SECONDS` | `5400` | `worker-build` | The longest one build may run in `worker-build` before it is ended. Raise it together with `SCAN_SOFT_TIME_LIMIT_SECONDS`. On Helm: `worker.build.jobSeconds`. |
| `WORKER_BUILD_PUBLIC_KEY` | (empty) | `worker-build` | The public key `worker-build` checks requests with. Needed to run [more than one `worker-build`](../installation/docker-compose.md#build-worker-capacity). Empty: `worker-scan` gives it to the one container when it starts. |
| `WORKER_BUILD_URL` | `http://worker-build:8090` | `docker-compose.yml` | Where `worker-scan` reaches `worker-build`. Change it only when the service has another name. The code has no default: without a value, in-process source scans fail. |
| `JSONB_ROW_SIZE_LIMIT_BYTES` | `262144` (256 KB) | `config.py` | Per-row JSON byte ceiling before the writer truncates and emits a warning. Keeps one oversized payload from filling a row. 1024 .. 209715200. |

## Scan retention

These keys tune the automatic retention sweep that reclaims superseded and stale scan snapshots. The sweep runs as a Celery beat task every 6 hours. See [Scan retention](../admin-guide/scan-retention.md) for the full model.

| Key | Default | Read by | Description |
|---|---|---|---|
| `SCAN_RETENTION_SUPERSEDED_GRACE_DAYS` | `7` | `tasks/scan_retention.py` | Days a superseded snapshot is kept before the sweep reclaims it. A snapshot is superseded when a newer successful scan lands on the same `(project, normalized ref)` target. Set higher to keep more rollback history per target. |
| `SCAN_RETENTION_KEEP_LAST` | `30` | `tasks/scan_retention.py` | Minimum number of ref-less and failed scans kept **per project**, regardless of age. The sweep never trims below this floor; it protects ad-hoc and diagnostic scans that carry no ref target. |
| `SCAN_RETENTION_MAX_AGE_DAYS` | `180` | `tasks/scan_retention.py` | Among ref-less successful scans and failed or cancelled scans, those older than this and beyond the `SCAN_RETENTION_KEEP_LAST` floor are reclaimed by the sweep. The live snapshot of a ref, scans labelled `metadata.release` and, from 0.32.0, the project's current scan are exempt. |

## Webhook receivers

Both receivers are public: the signature covers the body, so the body is read and the repository resolved before any credential is checked. These two keys bound what an unauthenticated caller can make that cost. See [Webhooks](../ci-integration/webhooks.md#request-limits).

| Key | Default | Read by | Description |
|---|---|---|---|
| `WEBHOOK_MAX_BODY_BYTES` | `2097152` (2 MiB) | `config.py` | Bodies over this are refused with `413` before being buffered. Clamped to `65536`–`26214400`; the ceiling is what GitHub itself refuses to deliver above. |
| `WEBHOOK_RATE_LIMIT` | `120/minute` | `config.py` | slowapi limit string, keyed on source IP (the only identity available before the signature is checked). A `429` costs a delivery (no Git host retries a 4xx on its own), so raise this rather than lose events. |
| `PIPELINE_WEBHOOK_RATE_LIMIT` | `1200/minute` | `config.py` | Rate limit of the GitLab Pipeline Hook receiver of the [commit status guard](../admin-guide/commit-status-guard.md#webhooks-gitlab), keyed on source IP, in place of `WEBHOOK_RATE_LIMIT`. A Pipeline Hook fires on every status change of every pipeline, all from the GitLab instance's one address, and GitLab disables a webhook after four failed deliveries in a row, a `429` included. |

## WebSocket gateway

| Key | Default | Read by | Description |
|---|---|---|---|
| `WEBSOCKET_MAX_CONNECTIONS_PER_USER` | `8` | `config.py` | Per-user concurrent connection ceiling, enforced against a Redis-backed registry shared by every backend process (exact regardless of worker or pod count). The scan detail page opens two sockets per open tab, so 8 covers four tabs at once. The connection that pushes a user over the cap is admitted; the user's oldest connection is evicted with close code 1001 (`reason="newer_connection"`). |
| `WEBSOCKET_MAX_CONNECTIONS_GLOBAL` | `500` | `config.py` | System-wide concurrent connection ceiling across every user, same Redis-backed registry as above. A connection that would push the total over this cap is refused outright (close code 4429, `reason="capacity_at_limit"`) rather than evicting anyone else's connection. |
| `WEBSOCKET_AUTH_TIMEOUT_SECONDS` | `1.0` | `config.py` | How long the gateway waits for the first `{"type":"auth"}` frame. Connections that miss the window are closed with 1008 / `reason="auth_timeout"`. 0.1 .. 60. |

## Notifications

| Key | Default | Read by | Description |
|---|---|---|---|
| `SMTP_HOST` | (empty) | `config.py` | SMTP server. Without it, email notifications raise `NotificationDisabled` and the channel is skipped. |
| `SMTP_PORT` | `587` | `config.py` | SMTP port, normally `587` with STARTTLS. Port 465 (implicit TLS) is not supported. |
| `SMTP_USER` | (empty) | `config.py` | SMTP username. |
| `SMTP_PASSWORD` | (empty) | `config.py` | SMTP password. |
| `SMTP_USE_STARTTLS` | `true` | `config.py` | Upgrades the connection to TLS with STARTTLS before signing in. `false` sends mail and the SMTP password unencrypted; use it only for a relay on the same host or a test server. Implicit TLS (port 465) is not supported with either value. |
| `SMTP_FROM` | `no-reply@trustedoss.local` | `config.py` | `From:` header for outgoing notifications. Override per environment. |
| `SMTP_TIMEOUT_SECONDS` | `10` | `config.py` | Per-call SMTP socket timeout, 1 .. 300. |
| `SLACK_WEBHOOK_URL` | (empty) | `config.py` | Slack webhook of the whole deployment; there is no webhook per team. It receives approval decisions (when the requester turned Slack on), new Critical and High CVEs found by the re-match, operator alerts, and messages that a routing rule sends to Slack, such as `scan_completed`. See [Notifications](../user-guide/notifications.md#channels-today). |
| `TEAMS_WEBHOOK_URL` | (empty) | `config.py` | MS Teams webhook of the whole deployment, for the same messages as `SLACK_WEBHOOK_URL`. |
| `NOTIFICATION_HTTP_TIMEOUT_SECONDS` | `10` | `config.py` | Outbound HTTP timeout for Slack / Teams webhooks, 1 .. 120. |

## Password reset

| Key | Default | Read by | Description |
|---|---|---|---|
| `PASSWORD_RESET_BASE_URL` | (empty) | `config.py` | Address the link in a password reset email starts with. On 0.31.0 the default is `http://localhost:5173`, so set your portal's address. The link is `{base}/reset-password#token={token}`. From 0.31.1, empty means `PORTAL_PUBLIC_URL`, else `https://` and `DOMAIN` (Helm: `ingress.host`), else `http://localhost:5173`. Outside `APP_ENV=dev`, a deployment that reaches the last one gets a warning from `python -m scripts.check_config` and in the backend log at startup, and so does a value that is not an address or has a user name, query or fragment. The address of the request is never used. |
| `PASSWORD_RESET_RATE_LIMIT` | `5/minute` | `config.py` | Per-IP slowapi limit for `POST /auth/forgot-password`. |
| `REFRESH_RATE_LIMIT` | `30/minute` | `config.py` | Per-IP slowapi limit for `POST /auth/refresh`. Higher than the login limit because every open tab refreshes on a schedule; low enough that a stolen refresh cookie cannot be polled to keep a freshly minted access token in hand. |
| `LOGIN_THROTTLE_ENABLED` | `true` | `config.py` | Whether failed sign-ins are counted per address as well as per IP. Off leaves only the per-IP limit, which does not see guessing spread across many addresses. |
| `LOGIN_THROTTLE_FAILURES` | `10` | `config.py` | Consecutive failures for one address before it is refused. Deliberately above the per-IP budget of 5/minute: a threshold of 5 would fire first for anyone signing in from one machine, making that limiter's documented sixth-attempt 429 unreachable and meeting a mistyped password with the harsher control. This one is for failures accumulating against one address from many sources. |
| `LOGIN_THROTTLE_WINDOWS` | `60,300,900,1800` | `config.py` | How long each successive refusal lasts, in seconds. The last value is the ceiling and repeats. A window always expires on its own, and opening the next one costs a fresh threshold of failures rather than a single attempt, so holding somebody out means sustaining the guessing. It cannot be made impossible: any control that refuses after N failures can be held open by supplying N failures. The two ways back that do not depend on the attacker stopping are completing a password reset, which needs the inbox, and `POST /v1/admin/users/{id}/unlock-sign-in`. Values below 1 are rejected with a warning. |
| `PASSWORD_RESET_CONFIRM_RATE_LIMIT` | `5/minute` | `config.py` | Per-IP slowapi limit for `POST /auth/reset-password`. Every call costs one bcrypt comparison, whatever the token, so it gets the same default as login. |
| `PASSWORD_RESET_EMAIL_COOLDOWN_SECONDS` | `300` | `config.py` | Minimum seconds between two reset emails to the same address. From 0.31.1 it also covers a reset an administrator sends. The sign-in page's request always returns it as `Retry-After`. At most 86400; `0` turns the interval and the header off. |

## OAuth (demo SaaS only)

These apply to the demo SaaS deployment. Self-hosted installs leave them empty (the `/auth/oauth/{provider}/authorize` endpoint then returns 503 with `oauth_provider_disabled = true`).

| Key | Default | Read by | Description |
|---|---|---|---|
| `GITHUB_CLIENT_ID` | (empty) | `config.py` | GitHub OAuth App client ID. |
| `GITHUB_CLIENT_SECRET` | (empty) | `config.py` | GitHub OAuth App client secret. |
| `GOOGLE_CLIENT_ID` | (empty) | `config.py` | Google OAuth client ID. |
| `GOOGLE_CLIENT_SECRET` | (empty) | `config.py` | Google OAuth client secret. |
| `OAUTH_STATE_TTL_SECONDS` | `300` | `config.py` | How long a sign-in through a provider may take, from opening the provider's page to coming back. It has to finish in the browser it was started in, which holds a cookie for this long. 60 .. 3600. |
| `OAUTH_HTTP_TIMEOUT_SECONDS` | `10` | `config.py` | Outbound HTTP timeout to OAuth provider APIs, 1 .. 120. |
| `OAUTH_LOGIN_REDIRECT_DEFAULT` | (empty) | `config.py` | Where the browser lands after signing in through any provider, single sign-on included. On 0.31.0 the default is `http://localhost:5173/`, so set your portal's address. From 0.31.1, empty means the same address as `PASSWORD_RESET_BASE_URL` falls back to. |
| `OAUTH_LOGIN_REDIRECT_FAILURE` | (empty) | `config.py` | Where the browser lands when that sign-in fails, with `?error=oauth_failed`. On 0.31.0 the default is `http://localhost:5173/login`. From 0.31.1, empty means `/login` under the same address. |

## Single sign-on (generic OpenID Connect)

The deployment's own identity provider. One provider, not a list: an organisation has one, and every endpoint is read from its discovery document, so naming the issuer is most of the wiring. Leave `OIDC_ISSUER` empty and no SSO button appears. From 0.31.1, when the issuer's discovery document cannot be read, the same endpoint returns 503 with `oauth_provider_unreachable = true`.

| Key | Default | Read by | Description |
|---|---|---|---|
| `OIDC_ISSUER` | (empty) | `config.py` | Issuer URL, for example `https://login.example.com`. Must be `https`: this one request decides every other endpoint, so it is the one that must not be tamperable. Endpoints in the document must sit on the same host as the issuer, which is checked at sign-in. |
| `OIDC_CLIENT_ID` | (empty) | `config.py` | Client id registered with the provider. Register the callback `<portal address>/auth/oauth/oidc/callback` with it (`github` or `google` in place of `oidc` for those providers). The portal address is `PORTAL_PUBLIC_URL`, else `https://` and `DOMAIN`; when neither is set, sign-in answers 503 (with `APP_ENV=dev`, the address of the request is used). |
| `OIDC_CLIENT_SECRET` | (empty) | `config.py` | Client secret. The exchange is a confidential-client authorization code flow. |
| `OIDC_SCOPES` | `openid email profile` | `config.py` | Scopes requested at sign-in. `openid` is added back if omitted. |
| `OIDC_GROUPS_CLAIM` | `groups` | `config.py` | Userinfo claim listing group membership. Unlike the address there is no standard claim to insist on, since nothing vouches for a group list either way. |
| `OIDC_GROUP_ROLE_MAP` | (empty) | `config.py` | `group:grade` pairs, comma separated (for example `platform-team:group_admin,engineering:developer`). They decide the grade a person gets on the team created at first sign-in. A grade is `viewer`, `developer` or `group_admin` (Team Admin); anything else counts as the lowest grade, and a warning in the log gives the place of that pair in the list. Empty means everyone keeps the historical grade. Once set, someone matching no group gets the lowest grade, because a deployment that has mapped its groups has said what matching none of them means. `super_admin` is refused here even if written: whoever can create a group in the provider would otherwise be able to mint a portal administrator. |

The address comes from the standard `email` claim and the provider must report it verified. There is no setting to read it from another claim: `email_verified` vouches for `email` alone, so an address taken from elsewhere carries a flag that describes something different, and on several providers that other claim is editable by its holder. Providers let an administrator map their claim onto `email`, which is where that belongs.

Issuer, client id and secret must all be set, and the issuer must be https, before the provider reports itself configured. A deployment missing any of them shows no button rather than one that fails on click.

The portal does not validate ID token signatures, by design. The authorization code is exchanged directly with the issuer's token endpoint over TLS and the subject is read from userinfo over the same channel, which is what OpenID Connect Core §3.1.3.7 permits for a token obtained straight from the token endpoint. What the portal does check is that the discovery document belongs to the configured issuer and that every endpoint it names is on the issuer's own host.

## Audit export {#audit-export}

| Key | Default | Read by | Description |
|---|---|---|---|
| `AUDIT_EXPORT_URL` | (empty) | `config.py` | Where to hand the audit trail as it accumulates. Empty means off; the audit API is unchanged either way. A background task runs every five minutes, posts batches until it is caught up or has run for four minutes, and moves its position only after the collector accepts each one. Only one run works a destination at a time. A fresh destination starts at the beginning of the trail rather than at the moment it was configured. |
| `AUDIT_EXPORT_TOKEN` | (empty) | `config.py` | Bearer token sent with each batch. |
| `AUDIT_EXPORT_BATCH_SIZE` | `500` | `config.py` | Rows per post, clamped to 1..5000. A deployment that has fallen behind catches up over many posts within each run rather than in one request the collector may refuse. |
| `AUDIT_EXPORT_LAG_SECONDS` | `30` | `config.py` | The least distance behind the present the export reads, clamped to 1..3600. Not a throttle. A row is dated when its transaction began, so the export also never reads past the oldest transaction still open on the database, and reads nothing while a transaction is open whose start its database role cannot see; long transactions delay the export rather than lose rows. The one-second floor covers the instant between a transaction starting and the database listing it. See [Audit log → Continuous export](../admin-guide/audit-log.md#continuous-export). |

## Metrics {#metrics}

| Key | Default | Read by | Description |
|---|---|---|---|
| `METRICS_ENABLED` | `false` | `config.py` | Whether this deployment publishes an operational metrics endpoint at `/metrics`. Off answers 404 rather than 403, so a deployment without a scrape target looks like one without the feature. What it publishes is a fixed list of aggregate counts held to `tests/contracts/metrics-series.json`; no project, package or person's name appears in the output. |
| `METRICS_TOKEN` | (empty) | `config.py` | A bearer token a scraper must present. Empty means open to anyone who can reach the endpoint, which is the usual arrangement when `/metrics` is off the public ingress. Set it when the endpoint is reachable from somewhere you do not control. A wrong token answers 404, the same as switched off, and the comparison is constant-time. |
| `QUEUE_BACKLOG_METRICS_ENABLED` | `false` | `config.py` | Whether `/metrics` also publishes the broker-backlog series (`bomlens_portal_broker_queue_backlog`, `bomlens_portal_scan_queue_wait_seconds`). Off by default and independent of `METRICS_ENABLED`: this one asks the Celery broker for every queue's length on each scrape, so turning the endpoint on does not by itself turn this series on too. |

## Queue backlog alert {#queue-backlog-alert}

| Key | Default | Read by | Description |
|---|---|---|---|
| `QUEUE_BACKLOG_ALERT_ENABLED` | `false` | `config.py` | Whether the scheduled check that turns a sustained Celery-queue backlog into a Slack/Teams alert runs. A Compose deployment has no autoscaler layer, so this is the signal the product gives instead - see [Docker Compose - Scan capacity](../installation/docker-compose.md#scan-capacity-sizing-and-scaling) for the formula it pairs with. Hard dependency on `QUEUE_BACKLOG_METRICS_ENABLED`: turning this on while that is off does not error, it degrades to a per-tick skip logged at WARNING. |
| `QUEUE_BACKLOG_ALERT_SCAN_QUEUE_THRESHOLD` | `10` | `config.py` | Messages waiting on `trustedoss.scan` before the sweep counts it as backlogged. Scan slots stay busy for tens of minutes (`scan_hard_time_limit_seconds()`), so a handful of queued scans is ordinary. |
| `QUEUE_BACKLOG_ALERT_DEFAULT_QUEUE_THRESHOLD` | `100` | `config.py` | Same idea for `trustedoss.default`, an order of magnitude higher because that queue carries short, frequent work (notifications, backups, audit export, catalog-refresh beats) that a healthy deployment clears in seconds. |
| `QUEUE_BACKLOG_ALERT_SECURITY_CHECK_QUEUE_THRESHOLD` | `50` | `config.py` | Same idea for `trustedoss.security_check`, which one worker process drains one document at a time. |
| `QUEUE_BACKLOG_ALERT_SUSTAIN_SECONDS` | `600` | `config.py` | How long a queue must stay over its threshold, in seconds, before it alerts. A momentary spike is not an incident; still breached this long after it first crossed is. |
| `QUEUE_BACKLOG_ALERT_COOLDOWN_SECONDS` | `3600` | `config.py` | Minimum gap between two alerts for the same queue while it stays breached, so a multi-hour incident pages on this interval rather than on every 5-minute beat tick. A queue that outlives the cooldown alerts again. |

## Capacity responses {#capacity-responses}

The first two keys only feed the `estimated_wait_seconds` field of a 429 from the team concurrency cap. The third decides whether a webhook scan turned away for capacity is retried.

| Key | Default | Read by | Description |
|---|---|---|---|
| `SCAN_QUEUE_SLOT_COUNT` | `2` | `config.py` | This deployment's scan-queue Celery slot count (`WORKER_REPLICAS x CELERY_CONCURRENCY` on Compose, `worker.scan.replicaCount x worker.scan.concurrency` on Helm), used only to compute the `estimated_wait_seconds` field on a 429 from the team concurrency cap. The backend cannot observe the live worker count itself, so set this to match your own deployment shape; a wrong value only makes the estimate wrong, never the 429 decision itself. The estimate reads only the `trustedoss.scan` queue (`SCAN_ENGINE=inprocess`). Scans on the default engine wait in `trustedoss.engine`, which it does not read, so worker-engine containers x `ENGINE_CONCURRENCY` does not belong here. |
| `SCAN_AVERAGE_DURATION_SECONDS` | `1200` | `config.py` | Typical scan-slot occupancy (20 minutes), the `M` in the installation guide's capacity formula. Used with `SCAN_QUEUE_SLOT_COUNT` for the `estimated_wait_seconds` estimate above. Deliberately not the 3900s hard time limit, which is a worst case, not a typical duration. |
| `WEBHOOK_CAPACITY_RETRY_ENABLED` | `true` | `config.py` | Whether a webhook-triggered scan turned away by the team concurrency cap or the disk guard is retried automatically on a bounded exponential backoff, instead of staying dropped until an operator resends the delivery from the Git host. Manual redelivery still works either way. |

## Operational data retention {#operational-data-retention}

Three tables age out on their own occurrence-time clock; there is no export cursor or usage flag to wait on the way `audit_logs` has. A daily beat reclaims each past the age below. See [Data retention](../admin-guide/data-retention.md) for the full model, including why `audit_logs` itself is a read-only report rather than a delete.

| Key | Default | Read by | Description |
|---|---|---|---|
| `AUDIT_LOG_RETENTION_DAYS` | `90` | `config.py` | Age past which an **already-exported** audit row is purge-ready. Does not delete anything: `audit_logs` is append-only at the database layer, and the sanctioned purge is a manual, two-operator SQL session. The daily readiness report only counts + logs rows that are both this old and past the export cursor above. See [Operational data retention](#operational-data-retention) and [Audit log → Retention](../admin-guide/audit-log.md#retention). |
| `NOTIFICATION_RETENTION_DAYS` | `180` | `tasks/operational_retention.py` | Age past which an in-app notification (read or unread) is reclaimed. |
| `WEBHOOK_DELIVERY_RETENTION_DAYS` | `90` | `tasks/operational_retention.py` | Age past which an inbound GitHub/GitLab webhook-delivery record is reclaimed. Matches `AUDIT_LOG_RETENTION_DAYS` by default. |
| `REPORT_DOWNLOAD_RETENTION_DAYS` | `365` | `tasks/operational_retention.py` | Age past which a report-download history row (SBOM / NOTICE / vulnerability-report emit record) is reclaimed. |
| `TASK_RUN_RETENTION_DAYS` | `90` | `services/task_run_recorder.py` | Age past which a background task-run history row is reclaimed. One row per task execution, so this table grows with scheduler traffic rather than user activity. It also bounds how far the SLA breach sweep can catch up after missed runs: the sweep starts from its last succeeded run in this history, so a value below `7` shortens the 7-day catch-up, and once that row is reclaimed the next run covers only the last 24 hours. `0` keeps nothing and turns off the [alerts](../admin-guide/alerting.md#operator-alerts) about scheduled tasks. |

## Backups

| Key | Default | Read by | Description |
|---|---|---|---|
| `BACKUP_RETENTION_DAYS` | `7` | `scripts/backup.sh` | `scripts/backup.sh --no-prune` overrides on a per-run basis. |
| `BACKUP_DIR` | `backups/<timestamp>` | `scripts/backup.sh` | The folder the backup script writes into; by default a new folder named after the start time. |
| `BACKUPS_ROOT` | `backups` (relative to the working directory, `/app` in the images) | `services/backup_service.py` | Where the Celery backup and restore tasks and the `/admin/backup` API read and write backups. Must name the same volume on the backend and on every worker that consumes the default queue. `docker-compose.yml` and the Helm chart both set it to `/opt/trustedoss/backups`; see [Backups on a Helm install](../admin-guide/backup-and-restore.md#helm). |

## Disk guards

| Key | Default | Read by | Description |
|---|---|---|---|
| `DISK_THRESHOLD_WARNING_PCT` | `80.0` | `services/admin_disk_service.py` | Volume use from which the disk page warns and super admins get an [alert](../admin-guide/alerting.md#operator-alerts). The backend reads it for the page and the workers for the alert, so create all of them again after a change. |
| `DISK_THRESHOLD_CRITICAL_PCT` | `90.0` | `services/admin_disk_service.py` | The same, for the critical level. |
| `DISK_HARD_LIMIT_PCT` | `95.0` | `apps/backend/core/config.py` | New scans blocked. No notification is sent. Accepted range `50`–`100`; a value outside it is clamped and a value that is not a number falls back to `95.0`, both logged at WARNING. |
| `DISK_GUARD_EXTRA_PATHS` | `/` | `apps/backend/core/config.py` | Filesystems the disk guard checks besides the workspace one, comma-separated. The default is the container root, which is where the toolchain caches land. Needed because `WORKSPACE_HOST_PATH` is often a network mount, and then reading only it reports the network volume's free space while the container's own filesystem fills. Set to an empty string to check only the workspace. A path that does not resolve is skipped with a warning, not treated as full. |

## Traefik / TLS

| Key | Default | Read by | Description |
|---|---|---|---|
| `DOMAIN` | — | `docker-compose.yml` | See [Required keys](#required-keys). |
| `TLS_EMAIL` | — | `docker-compose.yml` | Email used by Let's Encrypt's HTTP-01 challenge. Required for cert issuance. |
| `TRAEFIK_LOG_LEVEL` | `INFO` | `docker-compose.yml` | `DEBUG` is useful when chasing routing issues. |

## Optional integrations

| Key | Default | Read by | Description |
|---|---|---|---|
| `COSIGN_KEY_REKOR_UPLOAD_ENABLED` | `false` | `config.py` | With `COSIGN_KEY_PATH` set, also writes every SBOM signature and attestation to the public Rekor log, where an entry can never be deleted. Off, nothing is sent and signing works without internet access, but nothing proves when a signature was made. A value that is neither true nor false leaves the scans unsigned. Keyless signing always uses the log. See [The public Rekor log](../ci-integration/sbom-signature-verification.md#rekor). |
| `TICKET_WEBHOOK_URL` | (empty) | `config.py` | Where to post an event worth raising a ticket for. Empty means off, and off means nothing is called at all. The portal posts a structured JSON event and your own adapter turns it into a ticket, because the mapping from event to ticket is where organisations differ most. The post is made by a background task, never by the flow that produced the event. |
| `TICKET_WEBHOOK_TOKEN` | (empty) | `config.py` | Bearer token sent with the post. Empty means none, which is right when the URL already carries a secret in its path. |
| `TICKET_WEBHOOK_EVENTS` | (empty) | `config.py` | Which event kinds are worth a ticket, comma separated. Empty means all of them, except the kinds meant for one person (`account_security`, `password_reset`, `user_deactivated`), which are never sent. This is the same reading an empty condition has on a notification routing rule. |
| `TICKET_STATUS_REFRESH_RATE_LIMIT` | `10/minute` | `config.py` | slowapi limit for `POST /vulnerability_findings/{id}/ticket-status/refresh` and the security finding ticket check, one budget per authenticated user across both. Jira credentials themselves are not an env var: a super-admin stores one login per Jira Cloud host per organization via `PUT /v1/admin/organizations/{id}/ticket-credentials`. See [Ticket status](../user-guide/vulnerability-deadlines.md#ticket-status). |
| `SECURITY_FINDING_MUTATION_RATE_LIMIT` | `30/minute` | `config.py` | slowapi limit for the security finding status, bulk and assignment changes, for the SCA finding status, bulk and assignment changes (`PATCH /v1/vulnerability_findings/{id}/status`, `PATCH /v1/vulnerability_findings/{id}/assignment`, `POST /v1/projects/{id}/vulnerabilities:bulk-transition`), for `POST /v1/transition-approvals` and its decisions, and for `PUT /v1/projects/{project_id}/security-checks/{check_type}/baseline-source`, and for `POST /v1/projects/{project_id}/vex/import`, for the change request decisions and withdrawals (`POST /v1/change-requests/{id}/decision`, `.../cancel`) and for the check policy writes (`PUT` and `DELETE` under `/v1/check-policies`), one budget per authenticated user across all of them. A change can wait up to 10 seconds for an upload of the same check while holding a database connection, and a baseline source change can re-judge every finding of the check, so this bounds how many connections one user can tie up. See [Security findings API](./security-findings-api.md#rate-limits) and [Baseline source of SCA and container](../admin-guide/security-check-uploads.md#baseline-source). |
| `CLIENT_ERROR_REPORT_RATE_LIMIT` | `30/minute` | `config.py` | slowapi limit for `POST /v1/client-errors`, the frontend `ErrorBoundary`'s crash-report intake, keyed per IP since the endpoint is unauthenticated (a render crash can happen before there is a token to attach). Looser than the auth endpoints above: a broken render path can legitimately re-throw on every re-render for one visitor, and the cost per call is a single log line, not a bcrypt hash. |
| `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY` | (unset) | subprocess env, portal HTTPS | Outbound proxy for the portal's own calls, `git clone`, `cdxgen`, scancode, scanoss and Trivy. The lower-case `http_proxy` / `https_proxy` / `no_proxy` are needed too: `git clone` reads only lower-case `http_proxy`. With Compose, set them in the `proxies` block of `~/.docker/config.json` (Compose injects both cases) or in `docker-compose.override.yml`, not in `.env`, which `docker-compose.yml` does not pass them from. See [Private certificate authorities → Going out through a proxy](../admin-guide/private-ca.md#outbound-proxy). |
| `SSL_CERT_FILE` | (unset) | subprocess env, portal HTTPS | Private certificate authority for Trivy, cosign, govulncheck and the portal's own outbound calls. **Replaces** the trust set for the portal, so the file must also carry the public roots. With Compose, set this and the other certificate variables below with explicit values in `docker-compose.override.yml`, not in `.env`: the docker-compose 1.29.2 binary sets `SSL_CERT_FILE` in its own environment to a temporary path, so `docker-compose.yml` does not read these names from there. See [Private certificate authorities](../admin-guide/private-ca.md). |
| `SSL_CERT_DIR` | (unset) | subprocess env, portal HTTPS | A directory of hashed certificates, as an alternative to `SSL_CERT_FILE`, read by the same tools. `SSL_CERT_FILE` wins when both are set. Set it the same way, in `docker-compose.override.yml`. |
| `NODE_EXTRA_CA_CERTS` | (unset) | subprocess env | Private certificate authority for `cdxgen`. Additive. |
| `REQUESTS_CA_BUNDLE` | (unset) | subprocess env | Private certificate authority for `scancode` and `scanoss`. The portal's own HTTPS calls ignore it. |
| `GIT_SSL_CAINFO` / `GIT_SSL_CAPATH` | (unset) | subprocess env | Private certificate authority for `git clone`. git reads neither `SSL_CERT_FILE` nor `CURL_CA_BUNDLE`, so cloning from an internal host needs one of these. |
| `REGISTRY_CONFIG_HOST_PATH` | `./secrets/registry` | docker-compose only | Host directory mounted read-only at the fixed container path `/etc/bomlens-portal/registry` on the scan-pipeline worker. Holds whichever of `settings.xml` / `.npmrc` / `pip.conf` / `.netrc` your private registries need. See [Private registries for dependency resolution](../admin-guide/private-registries.md). |
| `ENGINE_REGISTRY_CONFIG_HOST_PATH` | `./secrets/engine-registry` | docker-compose only | Host directory mounted read-only on `worker-engine` at `/etc/bomlens-portal/engine-registry`. A `settings.xml`, `settings-security.xml` or `gradle.properties` in it is used by source scans on the BomLens engine whose code is known to come from the registered repository, and the build of those projects can read it. See [Maven and Gradle repositories that need a login](../admin-guide/scan-engine.md#engine-registry-files). |
| `MVN_ARGS` | (empty) | `cdxgen`'s own Maven invocation | Extra arguments cdxgen appends to every `mvn` command it runs. Set to `--settings /etc/bomlens-portal/registry/settings.xml` for a private Maven registry. There is no `MAVEN_SETTINGS` variable: Maven itself only reads `~/.m2/settings.xml` or a `-s`/`--settings` flag. |
| `NPM_CONFIG_USERCONFIG` | (empty) | subprocess env | npm's own environment variable for an alternate `.npmrc` path, not a cdxgen feature. |
| `PIP_CONFIG_FILE` | (empty) | subprocess env | pip's own environment variable for an alternate `pip.conf` path, not a cdxgen feature. |

## Bootstrap / scripts

These keys are read only by the bootstrap and demo-seed scripts. They are not consumed by the running backend, but you set them at install / demo time.

| Key | Default | Read by | Description |
|---|---|---|---|
| `ADMIN_EMAIL` | — | `apps/backend/scripts/create_super_admin.py` | Email of the first super-admin to provision when the script is invoked. Lower-cased and stripped on read. |
| `ADMIN_PASSWORD` | — | `apps/backend/scripts/create_super_admin.py` | Password for the bootstrap super-admin. Must be ≥ 12 characters; the script aborts otherwise. |
| `DEMO_SUPER_ADMIN_PASSWORD` | a fixed value published in this repository | `apps/backend/scripts/seed_demo.py` | Password given to every seeded demo account. Unset means the published default, not a generated one, so pin your own on any instance others can reach. Seeding refuses to run at all unless `APP_ENV` is `dev` or `demo`. Must be ≥ 12 characters when set. |
| `SUBJECT_USER_ID` | - | `apps/backend/scripts/anonymise_user.py` | The user whose personal data the anonymisation command erases. A UUID; the command aborts on anything else. See [User anonymisation](../admin-guide/user-anonymisation.md). |
| `CONFIRM` | - | `apps/backend/scripts/anonymise_user.py` | Must be `yes` for the anonymisation to run. Two super admins approving is a decision about the subject; this is the operator confirming they mean to run it now, against this id, on this deployment. The erasure cannot be undone. |
| `CLEAN_ALREADY_ANONYMISED` | - | `apps/backend/scripts/anonymise_user.py` | From 0.31.1. Set to `yes`, with `CONFIRM=yes` and without `SUBJECT_USER_ID`, to clear the second factor, in-app notifications and download client details of every account that is already anonymised. Needs the database owner credential. See [Accounts that are already anonymised](../admin-guide/user-anonymisation.md#already-anonymised). |
| `MODE` | `count` | `python -m scripts.reencrypt_secrets` | `count` reports how many stored secrets are still encrypted under an older key and changes nothing; `rewrite` moves them onto the newest key. `count` must report zero before an old key is removed from `GITHUB_APP_ENCRYPTION_KEY`, because rows still holding ciphertext from a removed key cannot be recovered. See [Rotating the encryption key](../admin-guide/encryption-key-rotation.md). |

## Validation

The backend validates the configuration on startup (`apps/backend/main.py` lifespan):

- Refuses to start if `SECRET_KEY` is shorter than 32 chars (any non-dev `APP_ENV`).
- Refuses to start if `API_KEY_HMAC_SECRET` is missing when `APP_ENV` is not `dev`, or is set and shorter than 32 characters in any environment.
- Refuses to start if `CORS_ALLOWED_ORIGINS` contains `*` while credentials are allowed.
- Refuses to start in `APP_ENV=prod` if any origin uses plain `http://`.
- Refuses to start if `DB_*` keys are partially set (all-or-nothing on the composed DSN path).

Failures emit a structured log line and crash the process — there is no permissive fallback.

## Verify it worked

After editing `.env`:

```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
docker-compose logs --tail=50 backend | grep backend_starting
```

Run these without `-f docker-compose.yml`. An explicit `-f` leaves `docker-compose.override.yml` out, and with it the settings you passed there. For why all three commands are needed, see [Apply a change to `.env`](../installation/docker-compose.md#apply-env-changes).

The startup log emits a single `backend_starting` event with the `app_env` field. Secrets are never logged.

## See also

- [`/.env.example`](https://github.com/bomlens/bomlens-portal/blob/main/.env.example): canonical reference, always up to date.
- [Architecture](./architecture.md)
- [Install with Docker Compose](../installation/docker-compose.md)
- [Hardening](../admin-guide/hardening.md) - a curated, task-oriented tour of the security-relevant keys above.
- [Postgres sizing and connection tuning](../admin-guide/postgres-tuning.md) - the connection-budget formula behind `DB_POOL_SIZE` / `DB_MAX_OVERFLOW` / `DB_SYNC_*`.
