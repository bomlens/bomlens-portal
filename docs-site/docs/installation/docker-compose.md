---
id: docker-compose
title: Install with Docker Compose
description: Step-by-step install of BomLens Portal on a Linux host using docker-compose V1 and the bundled install wizard.
sidebar_label: Docker Compose
---

# Install with Docker Compose

This is the supported install path for self-hosted deployments. The `scripts/install.sh` wizard pulls images, generates secrets, and creates the first `super_admin` user — typically in under 10 minutes on a warm Docker cache. Alembic migrations are applied automatically by the backend container on start (`AUTO_MIGRATE`, default `true`), so neither path below needs a manual `alembic upgrade head`.

:::note Audience
Operators with `sudo` on a Linux host. Familiarity with `docker-compose` and basic shell. Not for end users — point them at the URL once the install completes.
:::

## Prerequisites

- **Linux host** (tested on Ubuntu 22.04 LTS, Debian 12, RHEL 9). macOS works for development but is not a supported production target.
- **Docker Compose.** `docker-compose` (V1, hyphenated) is the project standard. The `install.sh` wizard falls back to the `docker compose` (V2) plugin when V1 is absent, but `scripts/backup.sh`, `scripts/restore.sh` and `scripts/upgrade.sh` stop with "docker-compose (V1) is required." on a host with V2 only, so a cron backup would fail every night. On a production host install V1 1.29.2 (below). See [the V1/V2 note](#why-docker-compose-v1-not-v2).
- **`python3`**: `install.sh` and `upgrade.sh` use it on the host to edit `.env`.
- **`openssl`** — used to generate the SECRET_KEY and database password.
- **`curl`**: used by the post-install health probe.
- **Outbound HTTPS** to GitHub Container Registry (`ghcr.io`, where the portal images **and** the Trivy DB are published). For air-gapped operation, mirror the Trivy DB to an internal OCI registry — see [Vulnerability data — Air-gapped operation](../admin-guide/vulnerability-data.md#air-gapped).
- **Disk:** ≥ 50 GB free. These are rough figures: the portal and scan engine images take about 13 GB, and each cdxgen image, one per language you scan, another 3 to 6 GB. An upgrade leaves the images of both releases on the host until you remove the old ones. The database, the workspace and at least seven days of backups come on top. A backup includes the whole workspace, so give a busy installation more.
- **CPU/RAM:** 4 vCPU / 8 GB RAM minimum. Real source scans (cdxgen + scancode) peak at ~6 GB on the worker - give it headroom. The [Quickstart](../quickstart.md) is the one place for the sizing of the evaluation stack.

Verify your environment:

```bash
docker-compose --version           # prints Compose 1.x (preferred)
# …or, if you only have the V2 plugin, the wizard falls back to:
docker compose version             # prints Compose v2.2.3 or later
openssl version
curl --version
python3 --version
df -h /                            # at least 50 GB free
```

To install Compose V1 (version-pinned) after Docker Engine:

```bash
sudo curl -L "https://github.com/docker/compose/releases/download/1.29.2/docker-compose-$(uname -s)-$(uname -m)" \
  -o /usr/local/bin/docker-compose
sudo chmod +x /usr/local/bin/docker-compose
docker-compose --version    # docker-compose version 1.29.2
```

## Evaluation install (dev stack)

Want to *try* BomLens Portal before committing a production host? The
**dev stack** (`docker-compose.dev.yml`) stands the portal up from a clone and
seeds a realistic demo dataset. The steps — clone, migrate, `up`, seed, and the
sign-in accounts - are the [Quickstart](../quickstart.md); it ends with
[your first real scan](../quickstart.md#first-real-scan). This page keeps only
what the Quickstart does not cover: production sizing, TLS, and the install
wizard below.

:::note When to use this
A laptop or a throwaway cloud VM; the Quickstart lists the size it needs and
how long the first start takes (it builds the images). For a real
deployment use the [install wizard](#step-2--run-the-install-wizard) instead —
the dev stack trades production hardening (TLS, role separation, the full
6 GB scan worker) for a low-friction first look. Do not expose it to the public
internet.
:::

### How vulnerabilities show up

The seeded demo dataset ships findings directly; the worker also downloads the
Trivy DB on first boot if it has internet egress. The host does not need any
external vulnerability engine — Trivy and its DB live entirely inside the worker
container.

For air-gapped evaluation (no `ghcr.io` egress), see [Vulnerability data — Air-gapped operation](../admin-guide/vulnerability-data.md#air-gapped).

:::warning Dev stack ≠ production
Real source scans (cdxgen + scancode) peak at ~6 GB on the worker. The dev
stack is sized for **browsing the seeded dataset**, not for production scanning.
It can run a small scan but will struggle on a large repository. The dev stack
also skips TLS and the L1 DB role separation — do not expose it to the public
internet. Use the [install wizard](#step-2--run-the-install-wizard) for anything
beyond a first look.
:::

Tear down when you are done — see
[Quickstart — Stop the stack](../quickstart.md#stop-the-stack).

## Prerequisites for HTTPS deployments

Before running the wizard, make sure your host meets these three
conditions. The wizard does not validate them and Traefik will fail
silently if any is missing.

- **DNS**: an `A` record (or `CNAME`) on the domain you plan to use
  (e.g. `oss.acme.com`) must point at your host's public IP. Verify
  with `dig +short oss.acme.com`.
- **Firewall**: ports `80` and `443` must be reachable from the
  public internet. Traefik uses HTTP-01 challenge on `:80` to issue
  the Let's Encrypt certificate; once that succeeds it redirects all
  traffic to `:443`. UFW / cloud-provider firewall / security group
  all need both open.
- **TLS_EMAIL**: the wizard collects this when the public URL is
  `https://...`. Let's Encrypt sends expiry warnings and rate-limit
  escalation here; use a real mailbox you check.

For a trial on `https://localhost`, none of the above applies: the wizard
skips TLS_EMAIL, and Traefik serves its own certificate, which the browser
warns about.

The public URL must start with `https://`. The backend does not start with an
`http://` address in production (`APP_ENV=prod`, the default), so the wizard
refuses one before it starts anything.

## Installing without a clone is not supported {#quick-install-no-clone}

Installing from fetched files alone (the compose file and `.env.example`, with no clone) is not a supported path. A production `.env` needs more than `SECRET_KEY` and the Postgres passwords: `API_KEY_HMAC_SECRET`, a `DATABASE_URL` that carries the new database password, the runtime DSN, and the scan volumes and network the default scan engine uses. [`scripts/install.sh`](https://github.com/bomlens/bomlens-portal/blob/main/scripts/install.sh) sets all of them (and creates the engine's egress network `trustedoss-scan-egress`), so use it.

The clone supplies the wizard and the compose file only. No image is built on the host: the wizard pulls the published production images (`ghcr.io/bomlens/bomlens-portal-backend`, `…/bomlens-portal-backend-worker`, `…/bomlens-portal-frontend`) anonymously from GitHub Container Registry. Continue with [Step 1](#step-1--clone-the-repository) and [Step 2](#step-2--run-the-install-wizard).

The wizard also applies the database migrations and creates the first super admin, and on a role-separated (L1) stack it sets `AUTO_MIGRATE=false` and migrates as the owner role itself. The next section explains how the stack waits for the schema.

### Liveness vs. readiness: how the stack waits for the schema

The backend exposes **two** unauthenticated health endpoints. They answer different questions, and the Compose / Kubernetes startup gates depend on the distinction.

| Endpoint | Question it answers | Touches the DB? | Used by |
| --- | --- | --- | --- |
| `GET /health` | Is the uvicorn **process** up and accepting requests? (pure liveness) | No | Kubernetes `livenessProbe`; liveness-only consumers |
| `GET /health/ready` | Is the Postgres **schema at the Alembic HEAD** revision, i.e. is it safe to serve traffic and start workers? (readiness) | Yes (a read-only `SELECT` on `alembic_version`) | Compose backend `healthcheck`; Kubernetes `readinessProbe` |

`/health/ready` returns `200 {"status":"ready","redis":"ok"|"degraded"}` only when the schema matches HEAD. Otherwise it returns `503` with an RFC 7807 `application/problem+json` body summarising the revision mismatch (it never leaks the DSN or credentials), also carrying the same `redis` field. That field is observational only: a Redis outage never turns a 200 into a 503, since the request-path controls that touch Redis (the login throttle, the rate limiter) are already designed to fail open through one. See the [on-call runbook](../admin-guide/oncall-runbook.md#redis-degraded) for what to do when it reads `degraded`.

The `backend` service's Compose `healthcheck` probes **`/health/ready`**, so the `worker-scan`, `worker-default` and `beat` services, which declare `depends_on: backend (condition: service_healthy)`, start only **after the schema is migrated**, under both toggles:

- **`AUTO_MIGRATE=true`** (single-role default): the backend container runs `alembic upgrade head` on start and `/health/ready` flips to `200` once it finishes. Workers then start against a migrated schema. This is the normal path and needs no operator action.
- **`AUTO_MIGRATE=false`** (L1 role-separated stack): uvicorn answers `/health` immediately, but `/health/ready` stays `503` (the container stays `health: starting`) until your external `alembic upgrade head` (run as the owner role, `install.sh` / `upgrade.sh` do this) brings the schema to HEAD. This is intended: the worker and beat wait for the schema instead of starting against a not-yet-migrated database. If you forget to run the migration on an L1 stack, the backend will simply never become healthy, check `docker-compose logs backend` and run the owner-role migration.

:::note A migration longer than about 2.5 minutes leaves the container `unhealthy`
The backend healthcheck has a `start_period` of 60 seconds, then fails after six failed probes 15 seconds apart. A migration that runs longer than about 2 minutes 30 seconds therefore leaves the container `unhealthy`, the services that wait for it do not start, and `docker-compose up -d` fails. Docker does not restart such a container by itself. Read `docker-compose logs backend` until the migration has finished, then run `docker-compose up -d` again.
:::

:::tip Prefer the wizard for a guided install
The `install.sh` wizard (Steps 1–3 below) does all of this for you (secret generation, the health-wait loop, the migration, and the admin bootstrap), and it also works with the Compose **V2** plugin (`docker compose`) if your host doesn't have V1. For unattended installs, `bash scripts/install.sh --no-prompt` reads its answers from `INSTALL_*` environment variables (listed at the top of the script). On a host that already has a `.env`, set `INSTALL_REUSE_ENV=1`; otherwise the script moves the existing `.env` aside and generates new secrets (see [Need to start over](#need-to-start-over-with-a-fresh-env)).
:::

## Step 1 — Clone the repository

```bash
git clone https://github.com/bomlens/bomlens-portal.git
cd bomlens-portal
```

If you maintain a fork, clone the fork instead. Pin to a release tag for reproducible installs. `v0.33.0` is the latest release at the time of writing; the [release notes](../release-notes/index.md) list the newest one:

```bash
git checkout v0.33.0
```

## Step 2 — Run the install wizard

```bash
bash scripts/install.sh
```

The wizard does the following in order:

1. Verifies `docker-compose` (or the V2 plugin), `openssl`, and `curl` are on PATH.
2. Copies `.env.example` to `.env` if `.env` is absent (or backs up the existing one on request).
3. Prepares the volumes and the network the default scan engine uses.
4. Generates a 64-hex-char `SECRET_KEY`, `API_KEY_HMAC_SECRET` and a strong PostgreSQL password.
5. Prompts for the **public URL** the portal should be reachable at (`https://`), then writes `CORS_ALLOWED_ORIGINS` and `DOMAIN` to `.env`.
6. Decides the **migration policy**: if it detects an L1 role-separated stack (`DATABASE_URL_OWNER` is set and differs from the runtime DSN), it writes `AUTO_MIGRATE=false` to `.env` so the runtime container does not attempt an app-role DDL run; single-role stacks keep the default `true`.
7. `docker-compose pull` - pulls the pinned images.
8. Checks the configuration once (`python -m scripts.check_config` in the backend image), before any container starts. A bad value stops the wizard here. From 0.31.1 it then checks that the containers can read the files mounted from the clone; see [A container cannot read a file of the clone](#unreadable-files).
9. Starts `postgres`, `redis` and `backend` only, and waits for the backend `/health` endpoint to return 200 (60-second timeout).
10. Runs `alembic upgrade head` once as the **owner** role (`DATABASE_URL_OWNER`). On L1 this is the authoritative DDL pass (the runtime container only holds the DML-only app DSN); on a single-role stack where the entrypoint already migrated it is an idempotent re-check - already-applied revisions are skipped.
11. `docker-compose up -d` starts the rest of the stack (workers, beat, frontend).
12. Prompts for the first super-admin email and password (12+ characters, confirmed). Automatic migration does not create users, so this step always runs. With `--no-prompt` and no `INSTALL_ADMIN_PASSWORD`, it generates a password and prints it once.
13. Prints the final URL and next-steps reminder.

### Two settings to make right after the wizard {#after-the-wizard}

- **`GITHUB_APP_ENCRYPTION_KEY`.** The wizard does not generate it, and a production install refuses to store private-repository tokens, [code host connection](../admin-guide/vcs-connections.md) tokens, webhook secrets, registry credentials and multi-factor secrets until it is set (despite the name it covers all of them; see [Hardening](../admin-guide/hardening.md)). Generate it once, put it in `.env`, and create the containers again as described in [Apply a change to `.env`](#apply-env-changes). Save a copy of the key with your `.env` backup.

  ```bash
  docker-compose exec -T backend python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
  ```
- **Self-registration.** `AUTH_SELF_REGISTRATION` is `true` by default, so anyone who can open `/register` can create an account. For an internal installation set it to `false` in `.env`; `/auth/register` then answers 404 (see [Hardening](../admin-guide/hardening.md)).

### What you should see at the end

Replace `<your-host>` with the address of your portal.

```
Installation complete
✓ BomLens Portal is running at: https://<your-host>
  Login:           you@example.com
  Admin panel:     https://<your-host>/admin
```

## Step 3 — Sign in and verify

1. Open the URL printed by the wizard.
2. Sign in with the super-admin credentials.
3. Visit **/admin/health** - every component should be **green**: PostgreSQL, Redis, Celery worker, Disk, Active scans, Errors (last 24h) and CVE re-matching. The page has no row for `worker-engine`, which runs the scans, or for `beat`; check them with `docker-compose ps`. The worker downloads the Trivy DB on first boot (1–3 minutes); the **Trivy DB** row of the **Data feeds** box turns green once the download completes.

To operate the Trivy DB (refresh cadence, air-gapped mirror, troubleshooting), see [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md).

## Step 4 — Schedule backups

Off-host backups are not optional in production. Add a cron entry:

```bash
sudo crontab -e
# m h dom mon dow command
PATH=/usr/local/bin:/usr/bin:/bin
0 3 * * *  cd <the directory you cloned> && bash scripts/backup.sh >> /var/log/trustedoss-backup.log 2>&1
```

`scripts/backup.sh` writes a timestamped directory under `backups/` containing `postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz` and a `manifest.json`. Old backups are pruned after 7 days (override with `BACKUP_RETENTION_DAYS` in `.env`).

The backup does not contain `.env`. Keep a copy of `.env` yourself, outside this host, because the keys in it are needed to read the restored data. To copy the backups off the host, use `scripts/backup-offsite.sh` (it needs `rclone` and `BACKUP_OFFSITE_REMOTE` in `.env`). For full restore procedures see [backup & restore](../admin-guide/backup-and-restore.md).

## Scan capacity - sizing and scaling the scan workers {#scan-capacity-sizing-and-scaling}

Compose has no autoscaler. There is no layer watching the queue and
adding worker containers on its own - that is a deliberate choice (a
Compose deployment does not get an orchestrator bolted onto it), and it
means the operator sizes capacity ahead of time and scales by hand when
it stops being enough.

**The worker services.** Which service runs a scan depends on the scan
engine. A stack from `docker-compose.yml` uses the BomLens engine by
default (`SCAN_ENGINE=bomlens`), and then:

- **`worker-engine`** - runs the source and container scans (queue
  `trustedoss.engine`). Its capacity is the one that matters for scan
  throughput: the number of scans at once is
  `ENGINE_CONCURRENCY` (default 2) times the number of `worker-engine`
  containers. `ENGINE_CONCURRENCY` is read by the compose file only; add it
  to `.env` to change it. Each running scan holds one engine container
  for up to `SCAN_HARD_TIME_LIMIT_SECONDS` (default 3900 s, 65 minutes).
- **`worker-scan`** - runs the rest of the scan pipeline (SBOM ingest,
  reachability) and, with `SCAN_ENGINE=inprocess`, the scans themselves.
- **`worker-build`** - runs the build tools for `worker-scan`: build
  preparation and cdxgen of in-process scans, and govulncheck. One build at a
  time. It takes no work from a queue.
- **`worker-default`** - runs the other background work (notifications,
  audit export, ticket webhooks, catalog-refresh beats, the scan-schedule
  poll). Short, frequent work that must never queue behind an hour-long
  scan. Scaling this service does NOT increase scan throughput. Backups
  run in `worker-security-check`, not here.

**The capacity formula.** A scan slot is one worker process's ability to
run one scan at a time. With the default engine the number of slots is:

```
slots = (worker-engine containers) x ENGINE_CONCURRENCY
```

With `SCAN_ENGINE=inprocess` the slots are those of `worker-scan`:

```
slots = WORKER_REPLICAS x CELERY_CONCURRENCY
```

`WORKER_REPLICAS` is how many `worker-scan` containers run, and
`CELERY_CONCURRENCY` is how many scans one container runs in parallel (`.env`,
default 2; keep it modest, a scan slot can fork a full cdxgen/scancode/Trivy
pipeline at ~1.5-2 GB transient memory). `worker-scan` takes its container count from `WORKER_REPLICAS` in `.env`
(`deploy.replicas: ${WORKER_REPLICAS:-1}` in `docker-compose.yml`), which
docker-compose 1.29 applies on `up`. With `M` the average scan
duration in minutes, the slots' hourly throughput is:

```
scans per hour = slots x 60 / M
```

At the shipped defaults (one container, concurrency 2, `M` about 20 minutes)
that is 2 slots and **6 scans/hour**. If your
deployment's arrival rate (pushes, PR updates, scheduled scans, webhook
triggers, all of it) is above that, the scan queue backs up: the
`j`-th scan to arrive waits roughly `floor((j-1) / slots) x M` before it
starts. Ten scans landing together against the default 2 slots means the
last one waits about 80 minutes.

**Scaling up.** Add containers of the service that runs your scans, and
raise its concurrency in `.env` if memory allows. With the default engine,
`worker-engine` has no variable of its own. Set its replica count in the
override file (`docker-compose.override.yml`, created next to `docker-compose.yml`
if you have none) and recreate the containers:

```yaml
services:
  worker-engine:
    deploy:
      replicas: 4
```

```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

With `SCAN_ENGINE=inprocess`, set `WORKER_REPLICAS=4` for `worker-scan` in `.env` and create the containers again: `docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d` (see [Apply a change to `.env`](#apply-env-changes)).

Scaling `worker-default` does nothing for scan
throughput. Do not put `-f docker-compose.yml` on `up`: it would skip the
override file. A `--scale` on the command line works only until the next
`docker-compose up -d`, including the one in `scripts/upgrade.sh`, which
returns the service to the configured number. Raising the concurrency instead of adding containers works too, but
prefer more containers: they spread the cdxgen/scancode/Trivy memory
load across more cgroups rather than piling it into one. `worker-default`
scales the same way (`WORKER_DEFAULT_REPLICAS` in `.env`) when its own queue
backs up. That is rare, since its work is short, but a stalled downstream
integration (a slow ticket webhook) can hold it up.

:::danger Never scale `beat`
Scale the workers, never the scheduler. `beat` must run as exactly one
process. Celery beat takes no lock, so every beat process fires the whole
schedule on its own clock: a second one double-enqueues every periodic task,
doubling the catalog refreshes, the retention sweeps and the scan-schedule
poll. Nothing errors and nothing warns, so the only visible symptom is work
happening twice.

This applies to two mistakes that look different. `--scale beat=2` is the
obvious one. The other is running this compose file on a second host against
the same database and broker, which is two schedulers even though each host
sees one. If you need a standby scheduler for availability, you need a
locking scheduler such as RedBeat; this deployment does not ship one.
:::

**Knowing when you need to.** Turn on `QUEUE_BACKLOG_METRICS_ENABLED`
(exposes `bomlens_portal_broker_queue_backlog` and `bomlens_portal_scan_queue_wait_seconds`
on `/metrics`) and `QUEUE_BACKLOG_ALERT_ENABLED` (fires a Slack/Teams
alert, the existing notification channels, not a new one, once a queue
has stayed over its threshold for a sustained window). Both default off;
see [Environment variables - Queue backlog alert](../reference/env-variables.md)
for the threshold and cooldown knobs, and the
[on-call runbook](../admin-guide/oncall-runbook.md) for what to do when
one fires.

### Run more than one `worker-build` {#build-worker-capacity}

In-process source scans share `worker-build`, which builds one project at a time, and one container is the default. A scan waits for it for up to half of `SCAN_SOFT_TIME_LIMIT_SECONDS` and then fails.

To run more than one `worker-build`, give them the public key first. Of several, only those started with the key are used, so without it in-process scans fail and name the setting. Print the key:

```bash
docker-compose exec -T worker-scan python -m integrations.build_worker.public_key
```

Put it in `.env` as `WORKER_BUILD_PUBLIC_KEY`. It is not a secret. It belongs to the current `SECRET_KEY`: when you change that, print it again and change both together. Never set `SECRET_KEY` on `worker-build`. Then set the number in the override file and create the containers again (`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`). Each container can use up to `WORKER_BUILD_MEMORY_LIMIT` (6 GB by default), so two can use 12 GB:

```yaml
services:
  worker-build:
    deploy:
      replicas: 2
```

## End-to-end first-success checklist (30 minutes)

After `bash scripts/install.sh` completes:

- [ ] Open `https://<your-host>` — login screen renders, browser
  shows a valid TLS lock (if HTTPS).
- [ ] Log in with the super-admin email and the password you chose
  during the install.
- [ ] Wait for the worker to finish the **first Trivy DB download** —
  `docker-compose logs --tail=100 worker-scan worker-default | grep trivy_db`
  shows `trivy_db_download_complete` within 1–3 minutes of first boot.
  Until it lands, a scan fails or waits for the download; see [When the database is missing or too old](../admin-guide/vulnerability-data.md#db-missing).
- [ ] Go to `/admin/teams` → **New team** → name it `engineering`.
- [ ] Ask a teammate to register at `/register`, then open the team at
  `/admin/teams` and choose **Add member**. The form asks for the User UUID;
  see [Onboarding teammates](../admin-guide/users-and-teams.md#onboarding-teammates).
  `/register` works only while `AUTH_SELF_REGISTRATION` is `true`.
  (`/admin/users` shows memberships read-only.)
- [ ] Switch to the teammate's session → create a project at
  `/projects` → **Register project** with a small public repo (test).
- [ ] Trigger a scan; the right-slide progress drawer should walk
  through its steps in about 2-5 minutes.
- [ ] Open the project's **Vulnerabilities** tab — any CVEs from
  the test repo should be listed.

If any step fails, see [Troubleshooting](#troubleshooting) below and the
Admin → Health dashboard.

## Apply a change to `.env` {#apply-env-changes}

Compose reads `.env` when it creates a container. `docker-compose restart` starts the same container with the environment it already has, so a changed value is not picked up. Create the containers again, in this order:

```bash
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

Never add `-v` to `rm`: it would delete the named volumes with your data. Do not put `-f docker-compose.yml` on `up`: the override file `docker-compose.override.yml`, if you have one, would be skipped. A plain `docker-compose up -d` is not enough on docker-compose 1.29 with Docker Engine 26 or later, because it can stop halfway with `KeyError: 'ContainerConfig'`. `stop` waits for running scans, up to 70 minutes, and the portal is unavailable from `stop` until `up -d` finishes, so start when no scan is running. On Kubernetes, change the Helm values and run `helm upgrade` instead.

## Troubleshooting

### Port 80 or 443 already in use

```text
Bind for 0.0.0.0:443 failed: port is already allocated
```

Another process holds the port. List bound ports and free them:

```bash
sudo ss -tlnp | grep -E ':80|:443'
```

If you intend to keep an existing reverse proxy, edit `docker-compose.yml` to drop the Traefik service and route `/v1`, `/auth`, `/ws`, `/health`, `/health/ready` to the backend container, and `/` to the frontend.

### Backend never becomes healthy

```text
backend did not answer /health. Run: docker-compose -f docker-compose.yml logs backend
```

The wizard prints `backend /health/ready never turned 200` instead when the backend runs but the schema does not reach the current revision.

The most common causes:

- `DATABASE_URL` references a host that is not on the compose network. Ensure the host part is `postgres` (the service name), not `localhost` or `127.0.0.1`.
- The Postgres container is not yet healthy. `docker-compose ps` should show `postgres` as `Up (healthy)`. If it is restarting, check `docker-compose logs postgres` for credential mismatches with `.env`.
- Automatic migration failed. With `AUTO_MIGRATE=true` (default) the backend runs `alembic upgrade head` on start and exits non-zero if it fails after its retry loop, so the container never becomes healthy. Read the alembic traceback in `docker-compose logs backend`. On an L1 role-separated stack the runtime DSN cannot run DDL — set `AUTO_MIGRATE=false` and run the migration as the owner role (the wizard does this in Step 2).

### A container cannot read a file of the clone {#unreadable-files}

```text
the postgres container cannot read scripts/postgres-init.sh
```

The clone was made with a restrictive `umask` (077, for example), and the containers read these files as another account. The wizard stops before it starts anything and prints the command that corrects each file. It changes no permission itself. `scripts/postgres-init.sh` holds no secret, so everyone may read it. The signing key and the package registry files do: give each one the message names to the worker's group. That is group 1000 of the host with a usual Docker (`getent group 1000` shows who else is in it), and another number with rootless Docker or `userns-remap`. Keep `.env` readable by its owner only. Then run the wizard again.

The wizard of 0.31.0 and older did not check this. With separate database roles, it stopped at `backend did not answer /health`, and the backend log has `password authentication failed for user "trustedoss_app"`: PostgreSQL makes that role on its first start only, and could not read the script that does it. Correct the file and run the script once in the container.

The passwords have to be those of the first install. If you ran the wizard again and it moved `.env` aside (`moved existing .env → .env.backup-<time>`), the new `.env` has passwords the database does not know. Copy the `.env.backup-<time>` of the first install back to `.env`, then create the PostgreSQL container again so that it has them too. The database stays in its volume:

```bash
docker-compose stop postgres
docker-compose rm -f postgres
docker-compose up -d postgres
```

Then make the role. The database keeps its data:

```bash
chmod o+rx scripts/postgres-init.sh
docker-compose exec -T postgres bash /docker-entrypoint-initdb.d/10-trustedoss-app-role.sh
```

Then run the wizard again and keep the `.env` you have (answer **Y** at the prompt, or set `INSTALL_REUSE_ENV=1` with `--no-prompt`). With one database role nothing is missing.

### Out of disk space mid-install

The portal and scan engine images take about 13 GB, and the cdxgen images come on top (see [Prerequisites](#prerequisites)). If `/var/lib/docker` runs out, the pull aborts. Free space and re-run `docker-compose pull` followed by `docker-compose up -d`.

### Need to start over with a fresh `.env`

To change a setting, edit `.env` and create the containers again so they read it; see [Apply a change to `.env`](#apply-env-changes) for the three commands and why.

To fill in values that are missing from `.env`, stop and remove the containers the same way, then run the wizard and answer **Y** (the default) at the `Existing .env detected` prompt. The wizard keeps every secret already in the file and only fills in missing ones. It also asks for the first super admin again: enter the email of the super admin that already exists.

```bash
bash scripts/install.sh
```

With `--no-prompt`, set `INSTALL_REUSE_ENV=1`. Without it the script moves `.env` aside to `.env.backup-<time>` and writes a new one.

:::warning Do not move `.env` aside to regenerate it
A new `.env` gets a new `POSTGRES_PASSWORD`, but the existing PostgreSQL volume keeps the password it was first started with, so the backend can no longer connect. A new `API_KEY_HMAC_SECRET` makes every existing API key return `401`, and without the old `GITHUB_APP_ENCRYPTION_KEY` the stored credentials cannot be read. A new `SECRET_KEY` also signs everyone out.
:::

If you lost `.env`, put back the values you saved before running the wizard: `POSTGRES_PASSWORD`, `POSTGRES_APP_PASSWORD` (if you separated the database roles), `API_KEY_HMAC_SECRET`, `GITHUB_APP_ENCRYPTION_KEY` (if it was set) and `SECRET_KEY`. The table in the [disaster-recovery runbook](../admin-guide/backup-and-restore.md#disaster-recovery-runbook) lists what each value protects.

## Uninstall

To stop the stack but keep data:

```bash
docker-compose -f docker-compose.yml down
```

To remove **everything, including the database, the workspace and the backups the portal made**, first save what you want to keep. The next two commands run while the stack is still up. The first writes a backup to the host's `backups/` directory; the second copies the backups the portal made itself (the nightly job and the admin UI) out of the `backups-data` volume. Then copy both somewhere outside this host, together with `.env`: without its keys (`GITHUB_APP_ENCRYPTION_KEY` and the others in the [disaster-recovery runbook](../admin-guide/backup-and-restore.md#disaster-recovery-runbook) table) the credentials stored in a backup cannot be read.

```bash
bash scripts/backup.sh
mkdir -p backups-from-portal
docker cp "$(docker-compose -f docker-compose.yml ps -q backend)":/opt/trustedoss/backups/. ./backups-from-portal/
```

Then remove the stack and its volumes:

```bash
docker-compose -f docker-compose.yml down -v
docker network rm trustedoss-scan-egress
```

:::warning Data loss
`docker-compose down -v` deletes the named volumes `postgres-data`, `redis-data`, `traefik-acme`, `workspace`, **`backups-data`** (the nightly and admin UI backups), `security-checks-data`, `trivy-cache` and the `worker-*-cache` volumes. Backups in `backups-data` are lost with the rest, so a copy outside this host is the only recovery.
:::

## Maintainer note — publishing the images (one-time org setup)

The portal images are published to GitHub Container Registry by the [`release.yml`](https://github.com/bomlens/bomlens-portal/blob/main/.github/workflows/release.yml) workflow, triggered by pushing a `vX.Y.Z` git tag (or via **Run workflow** with a tag input). For that workflow to push, the **organisation must let GitHub Actions write packages**: Org → Settings → Actions → Workflow permissions → *Read and write permissions* (or grant the repo the *Write* role under the package's *Manage Actions access*). The workflow uses the built-in `GITHUB_TOKEN`; no personal access token is required.

After the first push, set each package's visibility to **Public** (ghcr package → Package settings → Change visibility → Public) so operators can `docker pull` anonymously; the install wizard relies on this. Each release publishes an immutable `X.Y.Z` tag and a movable `X.Y` tag; there is no `latest` tag.

## Why docker-compose V1, not V2?

The project is developed and tested with Compose V1 (`docker-compose`), and the commands in this guide use it. The `install.sh` wizard also works with the V2 plugin (`docker compose`), so a host that has only V2 can be installed. The backup, restore and upgrade scripts need V1, so install V1 1.29.2 on a production host (see [Prerequisites](#prerequisites)). The compose files use the V1 file format, which V2 also reads.

## See also

- [Upgrade an existing install](./upgrade.md)
- [Environment variables reference](../reference/env-variables.md)
- [Architecture overview](../reference/architecture.md)
- [Hardening](../admin-guide/hardening.md)
- [GitHub Actions](../ci-integration/github-actions.md)
- [GitLab CI](../ci-integration/gitlab-ci.md)
- [Postgres sizing and connection tuning](../admin-guide/postgres-tuning.md) - sizing `max_connections` against the `worker-scan` replica count from this page's capacity formula.
