---
id: helm
title: Install on Kubernetes with Helm
description: "Deploy BomLens Portal on Kubernetes with the production-grade Helm chart: bundled or external PostgreSQL & Redis, Ingress TLS, and a migration Job."
sidebar_label: Helm / Kubernetes
---

# Install on Kubernetes with Helm

:::note Audience
Operators running Kubernetes who want to deploy BomLens Portal with the
production-grade Helm chart. Assume `kubectl`, Helm 3, and basic cluster
administration (Ingress, StorageClasses, cert-manager) proficiency. If you run a
single host, the [Docker Compose install](./docker-compose.md) is simpler.
:::

The Helm chart (`charts/trustedoss`, chart version **0.32.0**) deploys the full
portal: the FastAPI backend, the Celery worker and beat scheduler, the React
frontend, an Ingress with TLS, and a database migration Job. PostgreSQL and
Redis can either be bundled in-cluster (for evaluation) or pointed at external
managed datastores (recommended for production).

:::caution Installed from a checkout, not a registry
The chart is not published to a registry yet, so there is no `oci://` install.
Clone the repository and install the chart from the working tree, as the
commands below do.

The chart's `appVersion` tracks the portal release, so a default install
gets the current images without overriding `image.tag`. Publishing to the
registry needs a `chart-vX.Y.Z` tag and a one-time package-visibility change,
which is the remaining half of
[issue #81](https://github.com/bomlens/bomlens-portal/issues/81).
:::

:::info Vulnerability matching ships in-chart
The worker pods download the Trivy DB and refresh it from `ghcr.io/aquasecurity/trivy-db` (or a mirror via `env.trivy.dbRepository`). No external vulnerability engine is required. See [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md).
:::

## What the chart deploys

| Workload | Kind | Notes |
|---|---|---|
| backend | Deployment | FastAPI API. `AUTO_MIGRATE=false` — migrations run in the Job. |
| worker-scan | Deployment (+ optional HPA) | Celery worker for the scan pipeline (scancode / Trivy). |
| worker-build | Deployment (one pod), Service, NetworkPolicy | Runs the build tools of in-process source scans and Go reachability analysis for worker-scan. See [Build worker](#build-worker). |
| worker-default | Deployment (+ optional HPA) | Celery worker for the other background work: notifications, audit export, catalog refresh. |
| worker-engine | Deployment, plus a Role, a ServiceAccount and NetworkPolicies | The BomLens engine worker, on by default (`worker.engine.enabled`). It creates one Job per engine container. See [The engine on Helm](../admin-guide/scan-engine.md#engine-helm). |
| beat | Deployment (replicas: 1) | Celery scheduler — singleton. |
| frontend | Deployment | React SPA on nginx (`:8080`). |
| postgres | StatefulSet | Optional bundle (`postgres.bundled`). |
| redis | Deployment | Optional bundle (`redis.bundled`). |
| check-config | Job (pre-install / pre-upgrade hook) | Checks the configuration (`scripts.check_config`) before `migrate`. |
| migrate | Job (pre-install / pre-upgrade hook) | `alembic upgrade head` as the owner role. |
| sca-verdict-check | Job (pre-upgrade hook) | `python -m scripts.sca_verdict_cutover --check` before `migrate`: stops an upgrade to 0.31.0 or later over a database 0.30.1 did not finish. See [Upgrading to 0.31.0](./upgrade.md#sca-verdict-contract). |
| ingress | Ingress | cert-manager TLS; API + SPA routing. |
| worker-security-check | Deployment | Processes SARIF uploads and runs backup and restore. See [Security check uploads](../admin-guide/security-check-uploads.md). |
| security-checks | PersistentVolumeClaim | Uploaded security check files, shared by the backend and `worker-security-check`. |
| backups | PersistentVolumeClaim | Backup store (`BACKUPS_ROOT`) shared by the backend and the security check worker. See [Backups on a Helm install](../admin-guide/backup-and-restore.md#helm). |
| worker-scan | NetworkPolicy (on with `networkPolicy.enabled`, which the default engine requires) | Egress limits for the scan worker. See [Network policy](#network-policy). |
| backend | ServiceMonitor (optional, off) | Prometheus Operator scrape target. See [Metrics](#metrics). |

## Prerequisites

- A Kubernetes cluster and a `kubectl` context with permission to create the
  namespace and workloads.
- Helm 3.
- An **ingress controller** (the chart defaults to class `nginx`).
- **cert-manager** with a `ClusterIssuer` named `letsencrypt-prod` for the
  default TLS configuration (override via `ingress.annotations`).
- A **`ReadWriteMany` StorageClass** for the shared scan workspace and the
  Trivy database cache (`workspace.persistence.storageClassName`,
  `trivyCache.persistence.storageClassName`). The default BomLens engine runs
  its containers as Jobs on any node, so both volumes must be persistent and
  shareable; the chart refuses an `emptyDir` for them.
- A **CNI that enforces NetworkPolicy** (Calico, Cilium and others). The
  default engine needs `networkPolicy.enabled: true`, and the chart cannot
  check that your CNI enforces it. Without enforcement (a default flannel
  install, for example) the policies are accepted and do nothing, and the
  engine's Jobs that must have no network are not isolated. Confirm that your CNI
  enforces NetworkPolicy and test that a no-network Job cannot open a connection
  outside the cluster; see
  [Limits of the engine worker's permissions](../admin-guide/scan-engine.md#engine-helm).
- A namespace at **Pod Security `baseline` or looser**. The engine's stage 1
  runs as root with a few capabilities, which `restricted` refuses.
- The address and port of the Kubernetes API server, from
  `kubectl get endpoints kubernetes`, for `networkPolicy.workerEngine.apiServerEgress`.

To run the in-process engine instead, which needs no access to the Kubernetes API, see
[Keep the in-process engine](../admin-guide/scan-engine.md#engine-helm).

## Validate the chart before installing

Before deploying, render the in-repo chart locally to catch values / template
errors without touching a cluster (Helm 3+, from the repository root):

<!-- docs-uat: id=helm-chart-validate kind=shell ctx=host expect=exit:0 tier=nightly -->
```bash
SECRET=$(openssl rand -hex 32)
HMAC_SECRET=$(openssl rand -hex 32)
GITHUB_APP_KEY=$(openssl rand -base64 32 | tr '+/' '-_')
helm lint charts/trustedoss \
  --set env.secret.secretKey="$SECRET" \
  --set env.secret.apiKeyHmacSecret="$HMAC_SECRET" \
  --set env.secret.githubAppEncryptionKey="$GITHUB_APP_KEY" \
  --set postgres.auth.password=throwaway \
  --set "ingress.host=<your-host>" \
  --set networkPolicy.enabled=true \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].to[0].ipBlock.cidr=10.0.0.1/32' \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].ports[0].port=6443'
helm template trustedoss charts/trustedoss --namespace trustedoss \
  --set env.secret.secretKey="$SECRET" \
  --set env.secret.apiKeyHmacSecret="$HMAC_SECRET" \
  --set env.secret.githubAppEncryptionKey="$GITHUB_APP_KEY" \
  --set postgres.auth.password=throwaway \
  --set "ingress.host=<your-host>" \
  --set networkPolicy.enabled=true \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].to[0].ipBlock.cidr=10.0.0.1/32' \
  --set 'networkPolicy.workerEngine.apiServerEgress[0].ports[0].port=6443' \
  >/dev/null
```

`helm lint` reports chart-structure problems; `helm template` fully renders
every manifest with the minimum required values, so a non-zero exit means the
chart would not install. The `--set` values here are throwaway — the real
install below uses your own secrets. The chart runs the BomLens engine by
default and refuses to render without `networkPolicy.enabled` and
`networkPolicy.workerEngine.apiServerEgress`, so the commands set both; the
`10.0.0.1/32` address is a placeholder that is enough to render.

<span id="quick-start-bundled-datastores-evaluation"></span>

## Quick start (bundled datastores, evaluation) {#quick-start}

This runs PostgreSQL and Redis in-cluster — fast to stand up, but **not**
recommended for production data.

The chart runs the BomLens engine by default, so give it the address of the
Kubernetes API server first. `kubectl get endpoints kubernetes` shows it:

<!-- docs-uat: id=helm-api-server-address kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
kubectl get endpoints kubernetes
```

Put the address and port in a values file, here `values.engine.yaml`:

```yaml
networkPolicy:
  enabled: true
  workerEngine:
    apiServerEgress:
      - to:
          - ipBlock:
              cidr: 10.0.0.1/32      # the address from the command above
        ports:
          - port: 6443               # and its port
            protocol: TCP
```

Write the four secrets to a file first, and keep it. Helm stores the values only in the release record, and a later `helm upgrade` that gets any `-f` or `--set` drops the earlier values, so without this file you cannot upgrade without inventing new secrets, which would cut the database connection and make the stored credentials unreadable. Keep the file out of version control and readable by you alone:

<!-- docs-uat: id=helm-secret-values kind=shell ctx=host tier=manual waiver=creates-the-operator-secret-file -->
```bash
( umask 077; set -o noclobber; cat > values.secret.yaml <<EOF
env:
  secret:
    secretKey: "$(openssl rand -hex 32)"
    apiKeyHmacSecret: "$(openssl rand -hex 32)"
    githubAppEncryptionKey: "$(openssl rand -base64 32 | tr '+/' '-_')"
postgres:
  auth:
    password: "$(openssl rand -hex 24)"
EOF
)
```

If `values.secret.yaml` already exists, the command stops with an error and keeps the file. Use the existing file; writing new secrets over it would cut the database connection and make stored credentials unreadable.

<!-- docs-uat: id=helm-install-bundled kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
git clone https://github.com/bomlens/bomlens-portal.git && cd bomlens-portal
helm install trustedoss ./charts/trustedoss \
  --namespace trustedoss --create-namespace \
  -f ../values.engine.yaml \
  -f ../values.secret.yaml \
  --set fullnameOverride=bomlens-portal \
  --set trivyCache.persistence.size=5Gi \
  --set "ingress.host=<your-host>" \
  --set "env.corsAllowedOrigins=https://<your-host>"
```

Replace `<your-host>` with your own hostname, and make sure DNS for
that host points at your ingress controller. The `-f` paths assume
`values.engine.yaml` and `values.secret.yaml` sit next to the checkout, in the directory where you run
every `helm` command; adjust them to where you saved the files. Every later `helm upgrade` takes the
same `-f` files and `--set` values. If you installed already with `--set` secrets, read them back with
`( umask 077; helm get values trustedoss -n trustedoss -o yaml > values.secret.yaml )` and keep that file.

Self-registration is open by default (`AUTH_SELF_REGISTRATION` is `true`), so
anyone who can reach `/register` can create an account. For an internal
installation turn it off with `env.extraEnv.AUTH_SELF_REGISTRATION: "false"` (see
[Settings the chart does not name](#extra-env) and [Hardening](../admin-guide/hardening.md)).

If the install is refused, the message lists every missing value at once. To
start without the engine, use the four fallback values under
[Keep the in-process engine](../admin-guide/scan-engine.md#engine-helm)
and skip `values.engine.yaml`.

:::note The engine needs a namespace that allows it
`--create-namespace` creates a namespace with no Pod Security labels. If your
cluster enforces `restricted` by default, label the namespace `baseline`
(`pod-security.kubernetes.io/enforce=baseline`) before the engine runs a scan.
:::

Enabling `networkPolicy` also turns on the policy for worker-scan; see
[Network policy for the scan worker](#network-policy) for what it blocks.

:::caution Bundled datastores are for evaluation
The in-cluster PostgreSQL and Redis have modest defaults and a single replica.
For anything beyond a trial, use external managed datastores (below).
:::

:::note Resource names
The chart is still named `trustedoss`, so without `fullnameOverride` every object is named `<release>-trustedoss-<component>` (for example `portal-trustedoss-backend` for a release named `portal`). Setting `fullnameOverride=bomlens-portal` gives `bomlens-portal-backend`, `bomlens-portal-worker-scan` and so on. Choose it at first install and keep it on every upgrade: changing it later renames the objects, and Deployment selectors are immutable, so an upgrade would fail. Guides before 0.27.0 suggested `fullnameOverride=trusca`; an installation made that way keeps `trusca`, and the commands on this page then use `trusca-backend` and `trusca-migrate`.
:::

## Create the first administrator {#first-admin}

A new install has no user to sign in with. Once the backend pods are `Ready`,
create the first super admin. The password goes through standard input, so it
does not appear in the pod's process arguments or in your shell history. The
command assumes `fullnameOverride=bomlens-portal` and bash.

<!-- docs-uat: id=helm-create-super-admin kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
read -r -p 'Admin email: ' ADMIN_EMAIL
read -r -s -p 'Admin password (12 characters or more): ' ADMIN_PASSWORD; echo
printf '%s' "$ADMIN_PASSWORD" | kubectl -n trustedoss exec -i deploy/bomlens-portal-backend -- \
  sh -c 'ADMIN_PASSWORD="$(cat)" ADMIN_EMAIL="$1" python -m scripts.create_super_admin' sh "$ADMIN_EMAIL"
unset ADMIN_PASSWORD
```

Running it again for the same address keeps the account and reactivates it; it
does not change the password.

<span id="production-external-managed-datastores--recommended"></span>

## Production (external managed datastores - recommended) {#production}

Prefer Cloud SQL / RDS for PostgreSQL and Memorystore / ElastiCache for Redis
over the in-cluster bundles. Provide a values file:

```yaml
# values.prod.yaml
fullnameOverride: bomlens-portal
postgres:
  bundled: false
redis:
  bundled: false
env:
  database:
    url: postgresql+asyncpg://app:***@cloudsql-proxy:5432/trustedoss
    # if you separate the DDL/owner role from the runtime role:
    ownerUrl: postgresql+asyncpg://owner:***@cloudsql-proxy:5432/trustedoss
  redis:
    url: redis://memorystore:6379/0
  secret:
    # pre-created Secret carrying all six keys (see below)
    existingSecret: trustedoss-prod-secrets
  corsAllowedOrigins: https://<your-host>
ingress:
  host: <your-host>
networkPolicy:
  enabled: true
  workerEngine:
    apiServerEgress:                  # from `kubectl get endpoints kubernetes`
      - to:
          - ipBlock:
              cidr: 10.0.0.1/32
        ports:
          - port: 6443
            protocol: TCP
    externalDatastoreEgress: &datastores   # where your PostgreSQL and Redis live
      - to:
          - ipBlock:
              cidr: 10.20.0.5/32
        ports:
          - port: 5432
            protocol: TCP
      - to:
          - ipBlock:
              cidr: 10.20.0.6/32
        ports:
          - port: 6379
            protocol: TCP
  workerScan:
    externalDatastoreEgress: *datastores
```

The BomLens engine is on by default, which is why the block ends with the
`networkPolicy` section. External datastores need both `externalDatastoreEgress`
lists, one for worker-scan and one for the engine worker. To run the in-process
engine instead, drop `workerEngine` from that section and set the fallback values:

```yaml
env:
  scan:
    engine: inprocess
    containerEngine: inprocess
worker:
  engine:
    enabled: false
networkPolicy:
  enabled: true
```

Both paths are explained in
[The engine on Helm](../admin-guide/scan-engine.md#engine-helm).

An external database that requires TLS is set up as in [TLS to an external PostgreSQL](../admin-guide/postgres-tuning.md#database-tls).

### Checking the database role at startup {#database-role-check}

At startup the backend asks PostgreSQL what the role it connected as is able to
do, and logs the answer:

- `db.role.separation.active`: the runtime can read and write rows and nothing
  more. This is what `env.database.ownerUrl` buys you: a compromise of the
  backend cannot drop the audit trigger or alter tables.
- `db.role.separation.missing`: the runtime holds DDL rights. Expected when
  `env.database.url` points at the owning role, which is a supported
  single-role deployment. The message names what to change if you want the
  split.

The check asks about privileges, not about role names, so a database whose
DML-only role is called something other than `trustedoss_app` is recognised
correctly.

To make the second case refuse to start rather than warn, set
`REQUIRE_DB_ROLE_SEPARATION=true`. It is off by default because single-role is
supported; turn it on where the split is mandatory. If the privilege cannot be
determined, it fails closed.

Then install:

<!-- docs-uat: id=helm-install-prod kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
helm install trustedoss ./charts/trustedoss \
  --namespace trustedoss --create-namespace \
  -f values.prod.yaml
```

:::warning Secret contents are mandatory
When `env.secret.existingSecret` is set, the chart renders **no** Secret of its
own. The referenced Secret **must** carry all six keys, or the pods will not
start:

- `DATABASE_URL_APP`
- `DATABASE_URL_OWNER`
- `REDIS_URL`
- `SECRET_KEY` (at least 32 characters)
- `API_KEY_HMAC_SECRET` (at least 32 characters, independent of `SECRET_KEY`;
  never reuse one value for both)
- `GITHUB_APP_ENCRYPTION_KEY` (URL-safe base64 of 32 random bytes, independent
  of `SECRET_KEY`; it encrypts every stored credential, see
  [Rotating the encryption key](../admin-guide/encryption-key-rotation.md))

When `existingSecret` is unset, `env.secret.secretKey`,
`env.secret.apiKeyHmacSecret` and `env.secret.githubAppEncryptionKey` are all
required inputs to the chart itself: the release fails to render rather than
deriving either of the last two from `secretKey`. Generate `secretKey` and
`apiKeyHmacSecret` independently with `openssl rand -hex 32`, and
`githubAppEncryptionKey` with `openssl rand -base64 32 | tr '+/' '-_'`.
:::

:::note CORS in production
`env.corsAllowedOrigins` **must** enumerate the exact origins that serve the SPA
— no wildcard in production. List every scheme + host that browsers will use.
:::

### High availability without a managed cloud datastore {#self-hosted-ha}

The example above assumes a managed Postgres/Redis (Cloud SQL, RDS,
Memorystore, ElastiCache). If you self-host on your own cluster instead, this
chart's bundled Postgres (a single Pod, no replication) and bundled Redis (a
single Pod, no Sentinel/Cluster) are not an HA topology by themselves; they
are meant for evaluation and small installs, matching the "Quick start"
section above. This chart does not implement Postgres/Redis clustering
itself. Leader election, WAL streaming, failover, and backup coordination
are an entire operator's worth of scope, and re-implementing an
orchestrator inside a Helm chart is out of bounds for this project.
Instead, run each datastore under an existing, dedicated K8s operator and
point this chart at the resulting Service, the exact same way the
managed-cloud example does with `bundled: false`:

- **Postgres**: [CloudNativePG](https://cloudnative-pg.io/) or the
  [Zalando postgres-operator](https://github.com/zalando/postgres-operator)
  both give you a primary + replica set with automatic failover behind one
  Service name. Point `env.database.url` (and `env.database.ownerUrl`, for
  role separation) at that Service instead of Cloud SQL/RDS; everything
  else in the values file above is unchanged.
- **Redis**: a Sentinel or Cluster-mode deployment (e.g. the
  [Bitnami `redis` chart](https://github.com/bitnami/charts/tree/main/bitnami/redis)
  with `sentinel.enabled: true`, or Redis Cluster) gives you failover behind
  one client-visible address. Point `env.redis.url` at it the same way.

Either way, set `postgres.bundled: false` / `redis.bundled: false` so this
chart renders no datastore objects of its own and defers entirely to the
operator-managed one.

#### Is the shared Redis instance itself a single point of failure? {#redis-blast-radius}

Redis here plays four roles at once: Celery broker, Celery result backend,
the request-rate limiter, and the WebSocket connection registry
(`core/ws_registry.py`), all through the one `env.redis.url`. Whether that
is worth splitting into more than one Redis instance/index depends on what
actually happens to each role during an outage, so here is the current
answer rather than a guess:

- The rate limiter and the login throttle already **fail open** on a Redis
  error (`core/ratelimit.py`, `core/login_throttle.py`,
  `core/redis_degradation.py`): a request that cannot reach Redis is let
  through rather than rejected, and the degradation is logged (deduped) and
  surfaced on `/health/ready`. An outage here costs you rate-limiting, not
  availability.
- Celery (scan/notification/backup tasks) genuinely needs its broker; an
  outage stops task dispatch until Redis recovers. This is not something a
  second Redis instance changes, since the broker's job IS Redis (or another
  broker entirely, which this chart does not support).
- The WebSocket connection registry (`core/ws_registry.py`) also **fails
  open** ([issue #458](https://github.com/bomlens/bomlens-portal/issues/458)): a
  new connection is admitted rather than refused, so live scan-progress
  streaming keeps working through the outage the same as everything else
  reading Redis here. The trade-off is narrower than the other two: the
  per-user and global connection-count caps go unenforced for the outage's
  duration, so a client could open unbounded sockets while Redis stays
  unreachable. That is accepted deliberately (an operator-visible, self
  healing outage, over a hard-closed real-time feature for every user for
  the same duration) rather than copied mechanically from the rate-limiter
  case; see the module's own docstring for the full reasoning.

Given that, splitting Redis into a second instance for these three roles is
not something this chart takes on now: it is new infrastructure surface (a
second datastore to provision, monitor, and fail over) for an outage whose
actual impact today is a temporarily unenforced abuse guard, not data loss,
a stuck pipeline, or a broken feature.

## How migrations run

A Helm `pre-install` + `pre-upgrade` hook Job runs `alembic upgrade head` **once**
as the **owner** DB role (`DATABASE_URL_OWNER`). The application pods run with
`AUTO_MIGRATE=false`, so the Job is the sole migrator.

Backend pods stay `NotReady` (`/health/ready` returns `503`) until the schema is
at HEAD, so traffic only ever reaches a migrated schema. Migrations are
forward-only — the Job never downgrades. Hook ordering for the bundled case is:
Secrets → Postgres Service / StatefulSet → migration Job, and the Job's init
container waits for Postgres to accept connections before alembic runs.

## Upgrade

Update the checkout first:

<!-- docs-uat: id=helm-upgrade-checkout kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
git -C bomlens-portal fetch --tags && git -C bomlens-portal checkout v<new-version>
```

Then upgrade with the same values you installed with. A `helm upgrade` that gets any `-f` or `--set` drops every earlier value, so give them all again. For the [quick start](#quick-start) install, that is every `-f` file and every `--set`, including `fullnameOverride`:

<!-- docs-uat: id=helm-upgrade-quick-start kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
helm upgrade trustedoss ./bomlens-portal/charts/trustedoss \
  --namespace trustedoss \
  -f values.engine.yaml \
  -f values.secret.yaml \
  --set fullnameOverride=bomlens-portal \
  --set trivyCache.persistence.size=5Gi \
  --set "ingress.host=<your-host>" \
  --set "env.corsAllowedOrigins=https://<your-host>"
```

Leaving out `fullnameOverride` changes the name of every object (`trustedoss.fullname` in `charts/trustedoss/templates/_helpers.tpl`), including the PostgreSQL StatefulSet and the workspace claim. The upgrade would then start with an empty database, leave the earlier PostgreSQL behind, and delete the earlier workspace claim with the scan files on it. For the [production](#production) install, use the values file you installed with:

<!-- docs-uat: id=helm-upgrade kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
helm upgrade trustedoss ./bomlens-portal/charts/trustedoss \
  --namespace trustedoss \
  -f values.prod.yaml
```

The pre-upgrade migration Job applies any new schema before the new pods roll
out. Before it, the pre-upgrade Job `<release>-trustedoss-sca-verdict-check`
checks that the database may take migration 0117 of 0.31.0 and fails the
release with the reason in its log when 0.30.1 has not moved or finalized
every project's vulnerability verdicts
([Upgrading to 0.31.0](./upgrade.md#sca-verdict-contract)). The check Job
is rendered only with the migration Job and only on `helm upgrade`: with
`migrationJob.enabled=false`, or on a `helm install` pointed at a database
an earlier release already holds (`postgres.bundled=false`), it does not
run, and the migration's own pre-check is the only guard. That check still
refuses before it changes anything, but the error is in the log of whatever
runs `alembic upgrade head`, so run `--check` on 0.30.1 yourself first. Because migrations are forward-only, take a database backup before
upgrading — see [Backup & restore](../admin-guide/backup-and-restore.md).

:::warning Upgrading an existing release to the default engine
This chart version runs the BomLens engine by default, so `helm upgrade` on an
install that did not set the engine values fails until you supply them. That
includes `--reuse-values`, because the old values do not hold the new defaults.
Either add the engine values (`networkPolicy.enabled`,
`networkPolicy.workerEngine.apiServerEgress`, and the external datastore rules if
you use them; see [The engine on Helm](../admin-guide/scan-engine.md#engine-helm)),
or keep the in-process engine with `env.scan.engine=inprocess`,
`env.scan.containerEngine=inprocess`, `worker.engine.enabled=false` and
`networkPolicy.enabled=true`. Upgrade
while no scan is running.

To go back later, change the engine values first and upgrade again. Do not use
`helm rollback`: it removes the engine worker and leaves queued engine scans
with no consumer.
:::

:::note Record switches and `--reuse-values`
`helm upgrade --reuse-values` keeps the values of the release you upgrade
from, so `env.findingHistory` and `env.postureSnapshots` stay off there (the
0.30.1 chart has no such keys, the 0.31.0 chart sets them to `false`). Set them to `true` with `--set`, or upgrade with `--reset-then-reuse-values`
or your values file, to get the 0.31.1 defaults.

The values kept from a chart before 0.31.2 have no `worker.build`, and the upgrade
stops with a message that names it. Use `--reset-then-reuse-values` (Helm 3.14 or
later) or your values file.
:::

## Key values

The full table lives in the [chart README](https://github.com/bomlens/bomlens-portal/blob/main/charts/trustedoss/README.md).
The values you most often set:

| Key | Default | Purpose |
|---|---|---|
| `image.tag` | `0.32.0` | Image tag for backend / worker / frontend (never `:latest`). |
| `ingress.host` | `""` | **Required.** Public hostname. |
| `env.corsAllowedOrigins` | `""` | **Required in prod.** Allowed browser origins (no wildcard). |
| `env.changeRequests` | `true` | `CHANGE_REQUESTS_ENABLED`, policy change requests. On by default since 0.32.0. While `false` the [change requests API](../reference/change-requests-api.md) answers 404, and a change an organization holds for approval is refused. |
| `env.checkPoliciesWrite` | `true` | `CHECK_POLICIES_WRITE_ENABLED`, the per-gate policy API. On by default since 0.32.0. While `false` the [check policies API](../reference/check-policies-api.md) answers 404. |
| `env.commitPinnedScans` | `false` | `COMMIT_PINNED_SCANS_ENABLED`, [commit-pinned scans](../reference/commit-pinned-scans.md). While `false` a scan request that names `commit_sha` is refused with 422. |
| `env.commitPinnedScanMaxAncestryCommits` | `10000` | `COMMIT_PINNED_SCAN_MAX_ANCESTRY_COMMITS`: how far back on its ref a pinned commit is looked for, in commits ([commit-pinned scans](../reference/commit-pinned-scans.md#request)). |
| `env.gateChecks` | `true` | `GATE_CHECKS_ENABLED`, [per-gate checks](../reference/gate-result-checks.md) on `GET gate-result`. On by default since 0.32.0 ([before you upgrade](./upgrade.md#gate-checks-default)). While `false` the fields are absent and a pinned scan may be any succeeded one. |
| `env.gateFieldReflectsExceptions` | `""` | `GATE_FIELD_REFLECTS_EXCEPTIONS`: `gate` on `GET gate-result`, and so the CI exit code, leaves out critical findings an approved exception released ([details](../reference/gate-result-checks.md#exceptions-in-gate)). The PR comment and the SARIF document state the same verdict. Empty: each organization's own [setting](../reference/check-policies-api.md#settings) decides, on for one created since 0.32.0. `true` or `false` decides for every organization. |
| `env.dependencyScopeExcluded` | `false` | `DEPENDENCY_SCOPE_EXCLUDED_ENABLED`, [excluded components](../user-guide/components-and-licenses.md#excluded-scope): shown as `Excluded`; Go modules that a BomLens engine scan marks so are left out of the build gate. |
| `env.blockPriority` | `false` | `BLOCK_PRIORITY_ENABLED`, a [priority threshold](../reference/check-policies-api.md#block-priority) on the per-gate check policies. While `false` the checks count findings by severity only and the check policy API refuses `block_priority`. |
| `env.vcsConnections` | `true` | `VCS_CONNECTIONS_ENABLED`, [code host connections](../admin-guide/vcs-connections.md). On by default since 0.32.0; while `false` the connection admin routes answer 404. |
| `env.deploymentRecords` | `false` | `DEPLOYMENT_RECORDS_ENABLED`, [deployment records](../reference/deployment-records-api.md) and priority model p2. Model p2 needs `env.services` too. While `false` the deployment routes answer 404 and priorities stay on model p1. |
| `env.gateVerdicts` | `false` | `GATE_VERDICTS_ENABLED`, the [gate verdict endpoint](../reference/gate-verdicts-api.md) that stores a commit's verdict and posts it as a commit status (posting also needs `env.vcsConnections`). While `false` the route answers 404. |
| `env.portalPublicUrl` | `""` | `PORTAL_PUBLIC_URL`, the address of the portal used in links sent to a code host. The commit status link needs https. Empty: no links. |
| `env.hostTextLanguage` | `en` | `HOST_TEXT_LANGUAGE`, the language of the text written on a code host: `en` or `ko`. |
| `env.gateVerdictRepostWindowDays` | `30` | `GATE_VERDICT_REPOST_WINDOW_DAYS`, days a stored [gate verdict](../admin-guide/data-retention.md#gate-verdicts) may be reposted and keeps its scan and runs out of retention. |
| `env.commitStatusPending` | `false` | `COMMIT_STATUS_PENDING_ENABLED`, [pending statuses](../admin-guide/commit-status-guard.md) on pipeline start. Needs `env.gateVerdicts`. While `false` the pipeline and app webhook routes answer 404. |
| `env.commitStatusForgeryCheck` | `false` | `COMMIT_STATUS_FORGERY_CHECK_ENABLED`, the [forgery check](../admin-guide/commit-status-guard.md#forgery) on the gate's commit statuses. Needs `env.gateVerdicts`. |
| `env.postureSnapshots` | `true` | `POSTURE_SNAPSHOTS_ENABLED`, the [daily posture snapshots](../admin-guide/posture-snapshots.md). On by default since 0.31.1; while `false` nothing is written. |
| `env.postureSnapshotRetentionDays` | `1095` | `POSTURE_SNAPSHOT_RETENTION_DAYS`, days a [posture snapshot](../admin-guide/posture-snapshots.md#retention) is kept, at least 400. |
| `env.securityFindingStates` | `true` | `SECURITY_FINDING_STATES_ENABLED`, the findings workflow of the security checks. `false` keeps uploads and coverage only. See [Turning on the findings workflow](../admin-guide/security-check-uploads.md#findings-workflow-first-boot) before you change it on a running install. |
| `env.findingHistory` | `true` | `FINDING_HISTORY_ENABLED`, the finding episode record. On by default since 0.31.1; while `false` no finding change is recorded (a group delete and the retention still act on rows already written). See [Finding history](../admin-guide/finding-history.md). |
| `env.findingHistoryRetentionDays` | `1095` | `FINDING_HISTORY_RETENTION_DAYS`, how long a closed episode is kept, in days. At least 400; a lower value uses the default. |
| `env.services` | `false` | `SERVICES_ENABLED`, the [services API](../reference/services-api.md). Off means every `/v1/services` route answers 404. Not supported before 0.31.0. |
| `env.priorityStorage` | `false` | `PRIORITY_STORAGE_ENABLED`, stored [finding priorities](../user-guide/devsecops-findings.md#priority-storage). Off means nothing writes them. Not supported before 0.31.0. |
| `env.riskV2` | `false` | `RISK_V2_ENABLED`, the per-axis [risk model v2](../user-guide/projects.md#risk-model-v2) on the overview and governance responses. Not supported before 0.32.0. |
| `env.reportedService` | `false` | `SECURITY_CHECK_REPORTED_SERVICE_ENABLED`, the optional [`service` and `environment` upload fields](../reference/sarif-upload-api.md#reported-service). Off means the upload ignores them. Not supported before 0.31.0. |
| `env.secret.secretKey` | `""` | `SECRET_KEY` (≥32 chars). Required unless `existingSecret`. |
| `env.secret.apiKeyHmacSecret` | `""` | `API_KEY_HMAC_SECRET` (≥32 chars), a dedicated key for hashing stored API-key secrets. Required unless `existingSecret`; never the same value as `secretKey`. |
| `env.secret.githubAppEncryptionKey` | `""` | `GITHUB_APP_ENCRYPTION_KEY`, URL-safe base64 of 32 bytes, the key that encrypts stored credentials. Required unless `existingSecret`; never the same value as `secretKey`. |
| `env.secret.existingSecret` | `""` | Pre-created Secret with all six keys; disables the chart Secret. |
| `postgres.bundled` | `true` | `false` → use `env.database.*` (external). |
| `redis.bundled` | `true` | `false` → use `env.redis.url` (external). |
| `env.trivy.dbRepository` | `ghcr.io/aquasecurity/trivy-db` | Override for an air-gapped internal mirror — see [Air-gapped operation](../admin-guide/vulnerability-data.md#air-gapped). |
| `env.trivy.dbRefreshHours` | `168` | The refresh interval the admin screen shows. The refresh itself runs every Sunday at 03:00 UTC and this value does not change it. |
| `trivyCache.persistence.enabled` | `true` | A claim for the Trivy database, shared by the backend and the workers, so restarts do not download it again. |
| `trivyCache.persistence.size` | `2Gi` | Too small for headroom today; see [Trivy cache size](#trivy-cache-size). |
| `workspace.persistence.storageClassName` | `""` | RWX class for the shared scan volume on multi-node clusters. |
| `worker.scan.replicaCount` | `2` | Prefer scaling worker pods over per-pod `concurrency`. |
| `env.extraEnv` | `{}` | Any runtime variable the chart does not name. See below. |
| `env.extraEnvFrom` | `[]` | `envFrom` entries, for Secrets you created yourself. See below. |
| `env.extraVolumes` | `[]` | `volumes` entries for backend, worker, beat and the hook Jobs. A certificate for a private authority goes here. |
| `env.extraVolumeMounts` | `[]` | `volumeMounts` entries for the same. See [Private certificate authorities](../admin-guide/private-ca.md). |
| `backups.persistence.storageClassName` | `""` | RWX class for the backup store. See [Backups on a Helm install](../admin-guide/backup-and-restore.md#helm). |
| `backups.persistence.size` | `50Gi` | Backup store size; roughly (database dump + workspace) x 8. |
| `image.backendDigest` / `workerDigest` / `frontendDigest` | `""` | Pin an image by digest. See [Image digests](#image-digests). |
| `metrics.enabled` | `false` | Turn on `/metrics`. See [Metrics](#metrics). |
| `metrics.serviceMonitor.enabled` | `false` | Render a ServiceMonitor. |
| `networkPolicy.enabled` | `false` | Limit the scan worker's network reach. See [Network policy](#network-policy). |

### Trivy cache size {#trivy-cache-size}

The vulnerability database file (`trivy.db`) is currently about 1.8 GiB and
grows over time. The default `trivyCache.persistence.size` of `2Gi` leaves
almost no room, so set `5Gi` or more on a new install:

```yaml
trivyCache:
  persistence:
    size: 5Gi
```

On an existing install, `helm upgrade` can only enlarge the claim if its
StorageClass has `allowVolumeExpansion: true`; otherwise the upgrade fails.
Check the class first.

### Upload size limits {#upload-limits}

On ingress-nginx the chart creates one more Ingress for each large upload path,
so that only those paths accept large bodies:

| Path | `ingress.uploads` key | Default | Application limit |
|---|---|---|---|
| Every other path | (`ingress.annotations`) | `11m` | VEX import 8 MiB |
| `/v1/projects/{id}/security-checks/sarif` | `securityCheck.bodySize` | `11m` | 10 MiB |
| `/v1/projects/{id}/sbom-ingest` | `sbom.bodySize` | `33m` | 32 MiB |
| `/v1/projects/{id}/source-archive` | `sourceArchive.bodySize` | `101m` | 100 MiB |
| `/v1/admin/backup/restore` | `backupRestore.bodySize` | `10241m` | 10 GiB |

- If you raise an application limit (for example `SOURCE_ARCHIVE_MAX_BYTES`),
  raise the matching `bodySize` too. Raising `proxy-body-size` under
  `ingress.annotations` no longer affects these four paths.
- The extra Ingresses copy `ingress.annotations` (so access rules such as a
  source range apply to them too) except cert-manager's and `server-snippet`.
  A restriction you put on a separate Ingress of your own is not copied, and the
  more specific upload path takes precedence over it. Move such a rule into
  `ingress.annotations`, or set `ingress.uploads.enabled=false`.
- Their paths are regular expressions, so ingress-nginx then matches every path
  of this host as a regular expression, including other Ingresses you keep on
  the same host.
- They are created only when `ingress.className` is empty or contains `nginx`.
  With another class name, set your controller's own limits. Set
  `ingress.uploads.enabled=false` to keep a single Ingress.
- With the F5 NGINX Ingress Controller, set `ingress.uploads.enabled=false` as a
  precaution (not tested): it does not merge several Ingresses for one host.
- `helm upgrade --reuse-values` does not pick up `ingress.uploads`; use
  `--reset-then-reuse-values` or pass your values file.

### Image digests {#image-digests}

A tag can be moved to different image contents; a digest cannot. Set a digest
per image and the chart renders `repository@sha256:...` for it instead of
`repository:tag`. Images without a digest keep their tag. `workerDigest` also
covers beat and the migration Job, which run the worker image; the bundled
datastores take `postgres.image.digest` and `redis.image.digest`.

```yaml
image:
  backendDigest: sha256:<64 hex characters>
  workerDigest: sha256:<64 hex characters>
  frontendDigest: sha256:<64 hex characters>
```

Read a published image's digest with
`crane digest ghcr.io/bomlens/bomlens-portal-backend:0.32.0` (or
`docker buildx imagetools inspect`). A value that is not `sha256:` followed by
64 lowercase hex characters fails the render.

### Metrics {#metrics}

`metrics.enabled: true` turns on the backend's `/metrics` endpoint
(`METRICS_ENABLED`), without going through `env.extraEnv`. To require a token,
create a Secret and name it in `metrics.token.existingSecret`; the backend
reads it as `METRICS_TOKEN`. With the Prometheus Operator installed,
`metrics.serviceMonitor.enabled: true` adds a ServiceMonitor for the backend
Service that presents the same token:

<!-- docs-uat: id=helm-metrics-token-secret kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
kubectl -n trustedoss create secret generic trustedoss-metrics \
  --from-literal=METRICS_TOKEN="$(openssl rand -hex 32)"
```

```yaml
metrics:
  enabled: true
  token:
    existingSecret: trustedoss-metrics
  serviceMonitor:
    enabled: true
    labels:
      release: prometheus   # whatever your Prometheus selects on
```

`metrics.serviceMonitor.enabled` without `metrics.enabled` fails the render,
since the endpoint answers 404 while it is off. The Ingress routes `/metrics`
to the backend, so the endpoint is reachable wherever the Ingress is: set a
token unless that is what you want. The series and their meaning are in
[Disk & system health](../admin-guide/disk-and-health.md#metrics), and
[Alerting](../admin-guide/alerting.md) has rules for them.

### Build worker {#build-worker}

`worker-build` runs the build tools of scanned projects: build preparation and
cdxgen for in-process source scans, and govulncheck for reachability analysis
with either engine ([what it does and is given](../admin-guide/scan-engine.md#build-worker)).

- **It needs `networkPolicy.enabled: true`** and a CNI that enforces the
  policy, which is what keeps a build from the database, Redis and the other
  workloads. The render fails without it. The policy lets worker-scan in on one
  port, and lets the pod out to DNS and to the public internet on the ports
  listed below.
- **Private registries, proxy and certificate** go under `worker.build.extraEnv`,
  `extraVolumes` and `extraVolumeMounts`. The pod gets nothing from `env.*`
  (`env.extraEnv`, `env.extraEnvFrom` and `env.extraVolumes` included) or from
  `worker.scan`, and the chart does not copy them, because a scanned project's
  build can read whatever the pod has. The notes after an install or upgrade list
  the names that builds may need and do not get.
  Add an internal mirror or proxy to `networkPolicy.workerBuild.extraEgress`.
- **Memory.** `worker.build.resources.limits.memory` is 6 GiB, a limit and not a
  reservation. The node also needs disk for the copies of the source.
- **One pod.** `worker.build.replicaCount` is fixed at 1, and the pod builds one
  project at a time. In-process scans beyond that wait for their turn.
- **Turning it off.** With `env.scan.engine: bomlens` you can set
  `worker.build.enabled: false`. Go findings then stay "not analysed",
  and the `worker_build` row of **System health** stays `degraded`.

```yaml
networkPolicy:
  enabled: true
  workerBuild:
    extraEgress:
      - to:
          - ipBlock:
              cidr: 10.20.0.9/32      # package mirror
        ports:
          - port: 443
            protocol: TCP
```

### Network policy for the scan worker {#network-policy}

The default BomLens engine requires `networkPolicy.enabled: true`, so on a
default install this policy is on. The engine's own policies are described in
[The engine on Helm](../admin-guide/scan-engine.md#engine-helm).

worker-scan fetches and reads the source of every scanned project.
`networkPolicy.enabled: true`
renders a NetworkPolicy for that pod: no ingress, and egress only to

- cluster DNS (kube-dns in `kube-system` by default, `networkPolicy.workerScan.dns`),
- the bundled Postgres and Redis pods,
- the public internet on TCP 443, 80, 22 and 9418, excluding private
  (RFC 1918), carrier-grade NAT, link-local and loopback ranges,
- the rules you add in `networkPolicy.workerScan.extraEgress`.

The excluded ranges cover addresses in private space, which is where pod,
Service and node addresses and the cloud metadata endpoint (169.254.169.254)
usually are. Anything on a public address stays reachable on those ports,
including a managed cluster's public API endpoint on 443; the chart's
ServiceAccounts mount no token, so the worker has no credential to present
there.

**Check your cluster's address ranges.** If pod, Service or node addresses are
outside the excluded ranges, the internet rule lets worker-scan reach them on
those ports. Look at the addresses in use:

<!-- docs-uat: id=helm-cluster-address-ranges kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
kubectl get pods -A -o wide
kubectl get services -A
```

For any range not covered by the list above, add it to `except` under
`networkPolicy.workerScan.internet.ipBlocks`,
`networkPolicy.workerBuild.internet.ipBlocks` and
`networkPolicy.engineJobs.internet.ipBlocks`. A list in your values replaces the
chart's list, so copy the default entries along with yours.

Workloads other than worker-scan, worker-build and the engine are not covered. The policy only takes effect on a CNI that
enforces NetworkPolicy; on one that does not, it is accepted and does nothing.

On a cluster running NodeLocal DNSCache, pods resolve through 169.254.20.10
on a hostNetwork pod, which the DNS selectors do not match and the internet
rule excludes. Add an `ipBlock` rule for `169.254.20.10/32` on port 53 (UDP
and TCP) to `extraEgress`.

**Default-queue tasks run under this policy too.** By default worker-scan also
subscribes to the default queue (`worker.subscriptions.scan`), so it runs
default-queue tasks such as email notifications (SMTP on 587, 465 or 25, often
to a relay on a private address) and ticket and webhook posts (often to an
internal host). Under the policy these fail only when worker-scan happens to
take the message. Before enabling the policy, either narrow worker-scan to the
scan queue once the default queue has drained (chart README, "Queue split
transition"), or add the SMTP, ticket and webhook hosts to `extraEgress`. The
install notes warn while both the policy and the default-queue subscription
are on.

```yaml
worker:
  subscriptions:
    scan:
      - trustedoss.scan
```

With an external Postgres or Redis, the chart cannot tell where they live, so
you list them in `externalDatastoreEgress`; the render fails without it rather
than cutting the worker off from its database. An internal git host goes
in `extraEgress` (a package mirror in `workerBuild.extraEgress`), and on an air-gapped cluster `internet.enabled: false` drops
the internet rule:

```yaml
networkPolicy:
  enabled: true
  workerScan:
    externalDatastoreEgress:
      - to:
          - ipBlock:
              cidr: 10.20.0.5/32      # Postgres
        ports:
          - port: 5432
            protocol: TCP
      - to:
          - ipBlock:
              cidr: 10.20.0.6/32      # Redis
        ports:
          - port: 6379
            protocol: TCP
    extraEgress:
      - to:
          - ipBlock:
              cidr: 10.30.0.0/24      # internal package mirror
        ports:
          - port: 8081
            protocol: TCP
```

If scans start failing to resolve dependencies after enabling the policy, the
registry or source host they need is outside these rules; add it to
`extraEgress`.

### Settings the chart does not name {#extra-env}

Most keys above are spelled out one by one, which is clear about what the chart
supports and leaves it behind the portal at each release. `env.extraEnv` and
`env.extraEnvFrom` cover everything else, and they reach the backend, worker and
beat pods and the check-config, sca-verdict-check and migrate Jobs. The catalogue of what exists is
[Environment variables](../reference/env-variables.md).

Non-secret settings go in `env.extraEnv`:

```yaml
env:
  extraEnv:
    SCANOSS_ENABLED: "true"
    KEV_REFRESH_ENABLED: "false"      # air-gapped: no CISA feed to reach
    DISK_HARD_LIMIT_PCT: "98"
    WEBHOOK_RATE_LIMIT: "240/minute"
```

Credentials go in a Secret you create, referenced from `env.extraEnvFrom`. A
value in `extraEnv` lives in your values file, and an SMTP password or an OAuth
client secret does not belong in a file people commit:

<!-- docs-uat: id=helm-extra-env-secret kind=shell ctx=host tier=manual waiver=needs-live-cluster -->

```bash
kubectl -n trustedoss create secret generic trustedoss-notifications \
  --from-literal=SMTP_HOST=smtp.example.com \
  --from-literal=SMTP_USER=portal@example.com \
  --from-literal=SMTP_PASSWORD='...' \
  --from-literal=SLACK_WEBHOOK_URL='https://hooks.slack.com/services/...'
```

```yaml
env:
  extraEnvFrom:
    - secretRef:
        name: trustedoss-notifications
```

This is how a Helm install reaches OAuth sign-in, SMTP / Slack / Teams
notifications, the vendored-code identification service and the Jira link.

The hook Jobs run before the release is applied. A Secret or ConfigMap named in `env.extraEnvFrom` or `env.extraVolumes` must exist before `helm install` or `helm upgrade`, and a ReadWriteOnce volume that a running pod holds can keep a Job from starting.

## Sizing and what the chart keeps {#sizing}

The volumes the chart asks for by default are the workspace (`workspace.persistence.size`, 20Gi, shared and `ReadWriteMany`), the Trivy cache (2Gi, which is small; see [Trivy cache size](#trivy-cache-size)), the backups (`backups.persistence.size`, 50Gi; one backup is a database dump plus the workspace, so budget roughly their sum times eight), the security check files (10Gi) and the bundled PostgreSQL (10Gi). Together that is about 90Gi plus the Trivy cache, before images. The nodes need to fit the scan worker's memory (a scan peaks at about 6 GB) and the engine's Jobs. The values reference in this page and the chart README list every size and resource request.

The bundled PostgreSQL is recreated by every `helm upgrade`, because it is installed as a hook. Its volume is kept, but the database is unavailable for a short time during each upgrade. Use an external database to avoid it.

## Uninstall {#uninstall}

<!-- docs-uat: id=helm-uninstall kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
helm uninstall trustedoss -n trustedoss
```

`helm uninstall` does not remove everything. The Secrets, the configuration and the bundled PostgreSQL are installed as hooks, which Helm does not delete on uninstall, so they stay in the namespace. The backups and security check claims are kept on purpose (`backups.persistence.keepOnUninstall` and `securityChecks.persistence.keepOnUninstall`, both `true`). The bundled PostgreSQL claim also stays. The scan workspace claim and the Trivy cache claim are deleted with the release, so scan files and the downloaded vulnerability database are gone; the database is downloaded again on the next install. Before reusing the namespace for a new install, copy what you need out of the backups. `kubectl -n trustedoss get secret,configmap,statefulset,pvc` lists what is left; delete those objects by name, or delete the namespace, which also removes the claims and the backups on them.

## Verify it worked

<!-- docs-uat: id=helm-verify-migrate-job kind=manual tier=manual -->
1. The migration Job did not fail:

   ```bash
   kubectl -n trustedoss get jobs
   # the migrate Job is deleted when it succeeds, so it is absent from a healthy
   # install; a Job still listed has failed, so read its log
   ```

<!-- docs-uat: id=helm-verify-pods-ready kind=manual tier=manual -->
2. All pods are `Running` and backend pods are `Ready`:

   ```bash
   kubectl -n trustedoss get pods
   # backend pods Ready means /health/ready returned 200 (schema at HEAD)
   ```

<!-- docs-uat: id=helm-verify-readiness-probe kind=manual tier=manual -->
3. The readiness probe passes from inside the cluster:

   ```bash
   kubectl -n trustedoss exec deploy/bomlens-portal-backend -- \
     curl -fsS http://localhost:8000/health/ready
   # → {"status":"ready","redis":"ok"}
   ```

   The `redis` field is observational only: it never turns a 200 into a 503.
   See the [on-call runbook](../admin-guide/oncall-runbook.md#redis-degraded) if it reads `"degraded"`.

<!-- docs-uat: id=helm-verify-ingress-cert kind=manual tier=manual -->
4. The Ingress has an address and a valid certificate, then open
   `https://<ingress.host>/` in a browser and sign in.

## Troubleshooting

- **Backend pods stuck `NotReady`.** `/health/ready` returns `503` until the
  schema is at HEAD. Check the migration Job logs:

  ```bash
  kubectl -n trustedoss logs job/bomlens-portal-migrate
  ```

  A failed Job usually means the owner DSN (`DATABASE_URL_OWNER`) lacks DDL
  privileges or cannot reach the database.

- **Pods `CreateContainerConfigError` with an existing Secret.** The referenced
  Secret is missing one of the six required keys. Confirm:

  ```bash
  kubectl -n trustedoss get secret trustedoss-prod-secrets -o jsonpath='{.data}' | tr ',' '\n'
  # expect DATABASE_URL_APP, DATABASE_URL_OWNER, REDIS_URL, SECRET_KEY,
  # API_KEY_HMAC_SECRET, GITHUB_APP_ENCRYPTION_KEY
  ```

- **Scans fail on multi-node clusters.** The backend and worker share the scan
  workspace. Without a `ReadWriteMany` StorageClass the worker cannot read what
  the backend wrote. Set `workspace.persistence.storageClassName` to an RWX
  class (nfs / efs / filestore / longhorn).

- **TLS certificate never issues.** The default annotations expect a
  cert-manager `ClusterIssuer` named `letsencrypt-prod`. Inspect the
  Certificate:

  ```bash
  kubectl -n trustedoss describe certificate
  ```

If you hit a chart bug, open an issue using the
[bug report template](https://github.com/bomlens/bomlens-portal/issues/new/choose).

## See also

- [Install with Docker Compose](./docker-compose.md) — single-host install
- [Upgrade](./upgrade.md) — Docker Compose upgrade path
- [Backup & restore](../admin-guide/backup-and-restore.md) — back up before upgrading
- [Environment variables](../reference/env-variables.md) — every setting the chart maps
- [Architecture](../reference/architecture.md) — services, Trivy DB lifecycle, and the migration model
- [Vulnerability data (Trivy DB)](../admin-guide/vulnerability-data.md) — air-gapped operation and DB refresh
- [Hardening](../admin-guide/hardening.md) - the L1 database role-separation model this chart's `env.database.*` split implements
- [Postgres sizing and connection tuning](../admin-guide/postgres-tuning.md) - sizing `max_connections` against this chart's replica counts, bundled vs. external
- [v0.10.0 release notes](../release-notes/v0.10.0.md) — chart 0.10.0 breaking changes
