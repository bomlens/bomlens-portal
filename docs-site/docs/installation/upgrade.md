---
id: upgrade
title: Upgrade
description: "Upgrade an existing BomLens Portal install with the bundled wrapper script: backup, image pull, alembic upgrade, health probe."
sidebar_label: Upgrade
---

# Upgrade

The `scripts/upgrade.sh` wrapper performs an **in-place** upgrade of a running install. It always takes a pre-upgrade backup before touching anything, then pulls the new images, removes the containers and creates them again. Named volumes, which hold the data, are kept.

:::note Audience
Operators with `sudo` on the host that runs the portal. Familiarity with `docker-compose ps` / `logs`.
:::

## Compatibility & policy

- **Forward-only Alembic migrations.** BomLens Portal does not support `alembic downgrade`. To revert, restore the pre-upgrade backup (see [Rollback](#rollback)).
- **Minor / patch upgrades** within the same major version are always supported in place. **Major upgrades** (once a major version exists) are documented in dedicated release notes; do not run `scripts/upgrade.sh` blindly across major versions.
- **Upgrade workers with or before the API.** A newer API or beat can queue tasks with arguments an older worker does not accept, and those tasks are dropped. `scripts/upgrade.sh` moves every service together. On Kubernetes, roll the worker deployments first or in the same release.
- **Downtime expectation:** the portal is unavailable while the containers are removed and created again, including PostgreSQL and Redis. Expect about a minute, plus the time new migrations take. `docker-compose stop` waits for running scans to finish, up to 70 minutes, so start when no scan is running.

## Prerequisites

- A previous successful install (i.e. `docker-compose -f docker-compose.yml ps` shows healthy services).
- `docker-compose` (V1) on PATH.
- Free disk for the new image layers plus the pre-upgrade backup, which holds a database dump and the whole workspace. A busy installation's backup can be several GB (one case was 7.6 GB), so check `du -sh` of the workspace volume first.
- You know the release you are moving to. If you maintain a private registry, its images must be published there under that version.

## Step 1 — Inspect the upgrade window

Find a quiet moment (no scans in flight). The dashboard `/scans` view shows the global queue; wait until it drains.

<!-- docs-uat: id=upgrade-compose-ps kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose -f docker-compose.yml ps
```

Every row should be `Up (healthy)`. If any row is restarting or unhealthy, fix that first — do not stack an upgrade on a broken install.

### Find your version and the sections to read {#find-your-version}

The release you run now is the `IMAGE_TAG` in `.env`:

<!-- docs-uat: id=upgrade-current-version kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
grep '^IMAGE_TAG=' .env
```

| You run | Read, besides the steps below |
|---|---|
| 0.30.2 or older | [Upgrading to 0.31.0](#upgrade-0-31-0), [to 0.31.1](#upgrade-0-31-1), [to 0.31.2](#upgrade-0-31-2), [to 0.32.0](#upgrade-0-32-0) and [to 0.33.0](#upgrade-0-33-0). Before 0.21.0, also [the container-scan identity fix](#container-scan-identity) |
| 0.31.0 | [Upgrading to 0.31.1](#upgrade-0-31-1), [to 0.31.2](#upgrade-0-31-2), [to 0.32.0](#upgrade-0-32-0) and [to 0.33.0](#upgrade-0-33-0) |
| 0.31.1 | [Upgrading to 0.31.2](#upgrade-0-31-2), [to 0.32.0](#upgrade-0-32-0) and [to 0.33.0](#upgrade-0-33-0) |
| 0.31.2 | [Upgrading to 0.32.0](#upgrade-0-32-0) and [to 0.33.0](#upgrade-0-33-0) |
| 0.32.0 | [Upgrading to 0.33.0](#upgrade-0-33-0) |

## Step 2 — Run the upgrade wrapper

:::caution
Do not upgrade while a backup or restore is running: the containers are stopped and created again, which cuts the task off. Check on **/admin/backup** that it has finished first.
:::

Check out the release, set its version in `.env`, then run the wrapper. `upgrade.sh` does not change `IMAGE_TAG` for you; without this step it keeps running the old images.

<!-- docs-uat: id=upgrade-run-wrapper kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
git fetch --tags
git checkout v<new-version>
sed -i 's/^IMAGE_TAG=.*/IMAGE_TAG=<new-version>/' .env
bash scripts/upgrade.sh
```

Flow:

1. **Pre-upgrade backup** — `bash scripts/backup.sh` (mandatory, no flag to skip).
2. **`docker-compose pull`** — fetches the new images.
3. **Worker CPU limit**: from 0.31.0, keeps the `WORKER_CPU_LIMIT` in `.env`. It writes one (the host's CPU count, at most 4) only when the value is missing or more than the host has, which `up` would refuse.
4. **`docker-compose stop`, `rm -f`, `up -d`**: creates every container again. docker-compose 1.29 cannot recreate an existing container on Docker Engine 26 or later. `rm` is run without `-v`, so volumes stay.
5. **`alembic upgrade head`**: applies any new migrations. With [separate database roles](../admin-guide/hardening.md) it runs as the owner role (`DATABASE_URL_OWNER`), after postgres, redis and the backend have started and before the workers do. Before any container is stopped, the script checks that this role can sign in and that `AUTO_MIGRATE` is `false`.
6. **Records of earlier scans**: records the latest succeeded scan of each project as a [security check run](../admin-guide/security-check-uploads.md#self-scan-records). Safe to repeat, and a failure only prints a warning.
7. **Health probe**: polls `/health` for up to 60 seconds.

From 0.31.0, every `docker-compose` call uses the deployment's own compose files: `COMPOSE_FILE` when it is set, otherwise `docker-compose.yml` plus `docker-compose.override.yml` when that exists. The `upgrade.sh` of 0.30.2 and earlier reads the override only when `COMPOSE_FILE` names it, and overwrites `WORKER_CPU_LIMIT` ([From 0.30.0 or older](#upgrade-0-31-0-from-older)).

A successful run ends with the way back, naming the release you came from and the backup it took:

```text
✓ backend is healthy
Upgrade complete
  If something looks off:
  To go back to 0.30.1, restore the pre-upgrade backup on that release:
    1. Set IMAGE_TAG=0.30.1 in .env (it names 0.31.0 now).
       restore.sh starts the stack with that tag; left as it is, this release migrates the restored database again.
    2. Follow "Rollback" in the upgrade guide with backup=backups/2026-05-09-030000.
```

If the backend does not become healthy, the script prints the same steps before it exits. When you run it again after a failure, the steps still name the release and the backup from before the first run.

## Step 3 — Verify the upgrade

1. Sign in to the portal.
2. Visit **/admin/health** — every component should be green.
3. Trigger a small scan against a known project (or re-scan the most recently scanned one). Watch the WebSocket progress feed go to **Succeeded**.
4. If the release notes call out new admin screens or settings, walk them once.

## Rollback

Migrations are forward-only, so going back means running the previous release again with the database it had before the upgrade. `upgrade.sh` took that backup. Run the following, replacing `<previous-version>` with the release you came from, for example `0.23.1`. If a scheduled backup has run since the upgrade, set `backup` to the directory `upgrade.sh` printed instead of the newest one.

Set `IMAGE_TAG` back before `restore.sh` runs, as below. `restore.sh` starts the stack with the tag in `.env`, and the newer release would migrate the restored database straight back to the newer schema.

Run the restore with the `restore.sh` of the release you are leaving, before `git checkout v<previous-version>`. A `restore.sh` from before this change puts the workspace archive on the host's `WORKSPACE_HOST_PATH`, not in the workspace volume the containers use, and it does not check the backup before replacing the database. The checkout comes after, and the stack is created again from the previous release's compose files.

Before you empty the schema, check `alembic_head` in the `manifest.json` of the backup you chose. Do not use a backup made after the upgrade: it has the newer schema, and `restore.sh` refuses it with the previous release's images when the database is already empty.

<!-- docs-uat: id=upgrade-rollback-restore kind=shell ctx=host tier=manual waiver=destructive-restore-on-a-production-stack -->
```bash
# The newest backup. If a scheduled backup ran after the upgrade, set the path
# that upgrade.sh printed instead
backup="$(ls -td backups/* | head -1)"
docker-compose stop
docker-compose rm -f
sed -i 's/^IMAGE_TAG=.*/IMAGE_TAG=<previous-version>/' .env
docker-compose up -d postgres redis
sleep 15
docker-compose exec -T postgres \
  psql -U trustedoss -d trustedoss -v ON_ERROR_STOP=1 \
  -c 'DROP SCHEMA public CASCADE' \
  -c 'CREATE SCHEMA public' \
  -c 'GRANT USAGE ON SCHEMA public TO PUBLIC'
bash scripts/restore.sh "$backup"
git checkout v<previous-version>
docker-compose stop
docker-compose rm -f
docker-compose up -d
```

The schema has to be emptied first. A dump restored over a newer schema cannot drop the tables that newer ones depend on: `restore.sh` stops at the first such error and rolls the whole restore back, so without this step it fails and the database stays on the newer schema.

`scripts/restore.sh` will:

1. Check the backup's files against the checksums in `manifest.json`, and [refuse a schema newer than the release in `IMAGE_TAG`](../admin-guide/backup-and-restore.md#backup-from-a-newer-release), before anything is stopped.
2. Confirm the destructive action interactively (type **y**).
3. Stop and remove the application containers. PostgreSQL and Redis stay up so the dump can stream straight in.
4. Restore the PostgreSQL dump (`postgres.sql.gz`) in one transaction. If a statement fails, nothing is kept and the script exits non-zero.
5. Restore the workspace tarball (`workspace.tar.gz`) into the workspace volume, if present.
6. Start the stack.
7. Verify the Alembic head matches the backup's `manifest.json`.

:::warning Data loss
These commands **replace** the live database content, and `restore.sh` also replaces the scan workspace when the backup has a workspace archive. Anything written after the backup is lost. Never add `-v` to `rm` or `down`; it deletes volumes.
:::

## Vulnerabilities that appear after the component matching fixes {#component-types-rematch}

From 0.31.0 the portal's vulnerability matching reads CycloneDX components typed `firmware`, `device`, `device-driver`, `machine-learning-model`, `data` or `cryptographic-asset`, which it used to leave out (see [SBOM upload](../ci-integration/sbom-upload.md#component-types)). It also reads [nested components](../ci-integration/sbom-upload.md#nested-components) now, and [distribution names](../ci-integration/sbom-upload.md#distribution-names) such as `almalinux`, `amzn` or `rhel`, whose OS packages had no vulnerability before. The names are translated in SPDX uploads too, and SPDX uploads are counted for unmatched packages like CycloneDX ones. Those can add many findings at the next rematch.

- An upload that failed because its subject has one of these types has no result to match again. Upload it again.
- An uploaded SBOM that is the newest result of its branch or tag, and a source scan that has its SBOM preserved, can gain findings at their next scheduled rematch. The gate result can change and notifications can be sent. An older upload is [not rematched](#rematch-uploads).
- With the BomLens engine, the default on Docker Compose and Helm, the portal uses the engine's own report for a scan, which still leaves out components of those types. This applies to new scans too: they are matched at their first scheduled rematch, with the same effect on the gate and notifications.
- Packages that cannot be matched are now counted and shown (see [Several distributions in one SBOM](../ci-integration/sbom-upload.md#several-distributions)). With `GATE_INCOMPLETE_SCAN_ENABLED=true` the gate counts such a scan as incomplete, so it can block uploads too.
- A rematch removes the existing findings of the packages it leaves out. A pending approval on such a finding stays in the queue but no longer links to a finding on the scan.

## Skipping versions {#skipping-versions}

A single `upgrade.sh` run can hop multiple versions provided each intermediate has a forward-only migration path, so 0.30.1 → 0.31.0 in one step is supported. CI exercises the chain both on an empty database and, from the latest published release to the development head, on one populated through the API, so a data migration that only misbehaves when there are rows to migrate is caught before release.

The wrapper refuses two moves before it changes anything:

- **A downgrade.** Migrations are forward-only, so pointing `IMAGE_TAG` at an older release does not roll anything back; it starts older code against a newer schema. After 0.32.0, for example, an older backend cannot list the notifications of a super admin who received an operator alert. To go back, [restore a backup](#rollback).
- **A skipped major**, once a 2.x or later major exists, for example 1.x straight to 3.x. Each major's release notes carry the manual steps for that hop, and the wrapper's own migration preludes are keyed to single-major moves.

Both checks compare the running backend container's image tag against the `IMAGE_TAG` you are moving to. If either version cannot be read as `X.Y.Z` (a custom tag, or a stack that is currently down), the check reports what it saw and continues rather than blocking the upgrade. Set `UPGRADE_ALLOW_VERSION_SKIP=true` to override a refusal deliberately.

For major-version hops, follow the release-notes "Migration steps" section before invoking the wrapper.

Some releases are required stops, which a jump must not skip: [0.30.1](#sca-verdict-cutover-required) is one, and [0.31.0 checks for it](#sca-verdict-contract).

## Upgrading to 0.33.0 {#upgrade-0-33-0}

0.33.0 runs migrations `0156` to `0164`. They add tables for source matching, group license exceptions and deleted refs (`source_match_deleted_refs`, `0164`), and columns to existing tables. `0163` adds a nullable column to `gate_verdicts` with a check constraint and a GIN index. No existing row is rewritten. A migration that waits more than 10 seconds for a lock stops, and you can run the upgrade again. There is no new container.

:::caution Locks during the migrations
The migrations run in one transaction, and `0161` replaces a constraint on the security findings and their history inside it. Until the whole upgrade commits, reads and writes wait on `security_findings`, `security_finding_episodes`, `change_requests`, `operator_alert_notices` and `gate_verdicts`, and writes wait on `scans`, `projects`, `groups` and `users`.

With Helm the migration Job runs while the pods of the earlier release still serve. Their vulnerability screens, `gate-result`, CI verdict requests and changes to scans, projects and users wait until it ends. Upgrade when no scan is running and CI is not asking for verdicts. Docker Compose upgrades with `scripts/upgrade.sh` are not affected, because it stops the stack before migrating.
:::

Do these before the upgrade, where they apply:

| If this applies | Before the upgrade |
|---|---|
| `SCAN_BOMLENS_IMAGE`, `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` or `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` is set | [Copy the new engine images](#engine-1-19-2) |
| A project without a lock file has proxy, CA, `strict-ssl` or `prefix` values in `.npmrc` | [Commit the lock file or set a proxy](#engine-1-19-2) |
| `worker-engine` runs with less than 1 GB of memory, or you mount a volume of your own on its `/tmp` | It keeps `/tmp` in memory now, up to 256 MB, which counts towards the memory limit. Remove your volume |
| You copied the Jenkins example or the GitLab CI template | [Update it](#pull-requests-as-branch) |
| A script adds license exceptions for expressions, or reads only `license.id` of a CycloneDX export | [Change it](#license-reading-0-33-0) |

Source matching is off, and nothing is sent, until a super admin [registers a match service](../admin-guide/source-matching.md#register).

## Upgrading to 0.33.0: scan engine 1.19.2 {#engine-1-19-2}

The BomLens engine moves from 1.19.0 to 1.19.2, and its cdxgen images from 13.8.0 to 13.9.0.

- **Your own images.** If `SCAN_BOMLENS_IMAGE` or `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` is set, as on a mirror or an air-gapped install, copy the 1.19.2 images and the [stage 1 images](../admin-guide/offline-install.md#bomlens-stage1-images), now tagged `13.9.0`, and change both values with the upgrade. Otherwise the old engine keeps running. If only `SCAN_BOMLENS_STAGE1_IMAGE_PREFIX` is set, copy the `13.9.0` stage 1 images first, or source scans fail.
- **`.npmrc` settings.** Proxy and TLS settings in a project's own `.npmrc` are no longer used to resolve a project without a lock file. An npm project is resolved with the engine's settings, and one that reaches the registry only through those values lists its direct dependencies without versions, so no vulnerability is found in them. For yarn and pnpm, or a setting made for one registry or scope, the engine reads the manifests only, or the scan fails. The Overview shows an incomplete scan, and it passes the build gate unless `GATE_INCOMPLETE_SCAN_ENABLED=true`. Commit the lock file, or set `HTTPS_PROXY` and `HTTP_PROXY` on `worker-engine` and, for yarn and pnpm, remove the setting from `.npmrc`. See [proxy and TLS settings](../admin-guide/scan-engine.md#engine-project-npmrc).
- **Other results.** A Poetry project without a `poetry.lock` can be locked during the scan, and the preserved source then shows that file. Language packages that share a name with a C project no longer carry its CPE or license.

## Upgrading to 0.33.0: pull requests are scanned as their branch {#pull-requests-as-branch}

A scan of a pull request or merge request from the same repository was kept under `pr-<number>` or `mr-<number>` and is now kept under the branch name. The first scan after the upgrade therefore does not replace the old one. The last scan of each old `pr-<number>` or `mr-<number>` ref stays as that ref's live snapshot until you delete it; retention does not remove it.

- Webhook scans of these requests are listed under the branch name.
- In `exit_code` mode the GitHub action now checks the code of the pull request's branch, not the result of merging it. Problems that appear only after the merge are found by the scan of the target branch, so keep running the action on pushes to it.
- Where package registry logins are set up, builds of pull requests from the same repository now receive them too.
- While a scan of another commit of the same ref runs, the action and the templates wait for it instead of taking its result, for at most the poll timeout. A pull request job fails when its ref could not be fetched and the default branch was scanned.
- The Jenkins example scans a pull request as `refs/pull/<number>/head`. To scan it as its branch, set `TRUSTEDOSS_PR_AS_BRANCH = 'true'` after the check in [pull requests as their branch](../ci-integration/jenkins.md#pr-as-branch).
- The updated Jenkins example and GitLab CI template send the full ref name, which [approved source match decisions](../reference/gate-verdicts-api.md#refs) need.

## Upgrading to 0.33.0: licenses are read more strictly {#license-reading-0-33-0}

Stored scans keep their licenses and verdicts until the project is scanned again; no background job changes them.

- A license name that lists several, such as `GPL-2.0-only, MIT` or `LGPL/MIT`, is recorded as each of them, and the strictest decides the tier. The package registry's answer no longer replaces an expression that names several licenses, and an `AND` expression longer than 64 characters is recorded license by license. A forbidden license fails the build gate, and an approval already decided for a changed component is asked for once more.
- `GNU Library General Public License v2` and `GNU Lesser General Public License v2` are now `LGPL-2.0` and `LGPL-2.1`. A GPL name with only the Classpath exception, such as `GPLv2 with classpath exception`, changes from unknown to forbidden.
- A new license exception names one license; one for an expression answers `422`. An exception added to a group without its own license policy is kept with the group ([exceptions of a group](../reference/license-policies.md#group-exceptions)).
- A CycloneDX export writes licenses that all apply as one `AND` expression. A tool that reads only `license.id` or `license.name` needs to read `expression` too.

## Upgrading to 0.32.0 {#upgrade-0-32-0}

0.32.0 runs migrations `0146` to `0152`, `0154` and `0155`. They add tables, columns, indexes and a notification kind, widen one check constraint, replace the function the anonymisation command calls, and change two defaults for new organizations; no existing row is rewritten. Report downloads wait while `0148` builds two indexes on `report_downloads`. A migration that waits more than 10 seconds for a lock stops, and you can run the upgrade again. There is no new container.

Do these before the upgrade, where they apply:

| If this applies | Before the upgrade |
|---|---|
| You install with Helm | Upgrade with your values file or `--reset-then-reuse-values`. With `--reuse-values` the settings that are on by default from 0.32.0 keep the `false` of the 0.31.2 chart, and so does `env.gateFieldReflectsExceptions`, for new organizations too. From an older chart the upgrade stops |
| `env.extraEnvFrom` or `env.extraVolumes` name a Secret, a ConfigMap or a volume | The migration and check Jobs use them too, before the release is applied. The Secret or ConfigMap must exist first, and a ReadWriteOnce volume held by a running pod can keep a Job from starting |
| Your cluster admits the fixed user ID only for particular service accounts | Admit it for the service accounts of the hook Jobs too. They run with the security context of the other pods, and the upgrade stops at a Job that is not admitted |
| A pipeline of your own reads `gate-result` | [Check how it names a scan and a commit](#gate-checks-default) |
| Code host connections were turned on once | [Check the stored connections](#vcs-connections-default) |
| Team Admins must not write their group's per-gate policy | Set [`CHECK_POLICIES_WRITE_ENABLED=false`](#policy-change-approval) |
| A script reads or decides the approvals queue | [Read it in pages](#approval-queue-pages) |
| An anonymisation request is approved and has not run yet | [Run it or cancel it](#anonymised-audit-rows) |
| An automation reads the ticket webhook | Let it accept the event `operator_alert`, which belongs to no project |
| You set the backend's stop time yourself | [Use at least 55 seconds](#sign-in-failure-counts) |

From this release the portal sends [operator alerts](../admin-guide/alerting.md#operator-alerts) about its disks, automatic backup, audit export and scheduled tasks. Every active super admin gets them in the app and by email, as their preferences allow, and Slack and Teams get them where they are set up. No setting turns them off for the whole installation.

The new **Scheduled tasks** and **Notification delivery** screens read the task history. With `TASK_RUN_RETENTION_DAYS=0` that history is deleted every day, so set a number of days to use them.

These change what the screens and the build gate show, without a setting of yours: [the list of blocked builds](#blocked-list-parity), [the dashboard and the project list](#current-scan-counts), [scans without a ref](#fetched-branch) and [Go findings](#go-reachability).

After the upgrade, copy the [example alert rules](../admin-guide/alerting.md) again if you use them. They need 0.32.0 or later, and `bomlens_portal_task_runs_24h{outcome="failed"}` no longer counts attempts that are run again.

## Upgrading to 0.32.0: the gate result lists every gate {#gate-checks-default}

`GATE_CHECKS_ENABLED` is on by default. `GET /v1/projects/{id}/gate-result`
gains [`checks`, `overall` and `excepted_count`](../reference/gate-result-checks.md),
and the **Policies** screen shows how many commits a gate that does not block
would have stopped. `gate` and every other field keep their values, so a build
that reads `gate`, as the shipped templates do, passes and fails as before.
Three things to check first:

- **A pipeline of your own that pins a scan can be refused with 422.** With
  `scan_id` or `release`, the scan must be the project's current result, the
  current result of the `ref` in the request, or the newest scan of the
  `commit_sha` in the request ([Pinning a scan](../reference/gate-result-checks.md#pinning)).
  A branch scan that just finished is refused too when only
  its `scan_id` is sent: send the branch's `ref` with the pin, or `commit_sha`. If you
  leave the pin out, send `ref` as well: without it the request is judged on the
  result of the default branch, not of your branch.
- **`commit_sha` is now read.** It has to be a full commit id of 40 or 64
  hexadecimal characters; anything else is a 422.
- **`overall` is not another name for `gate`.** An exception or the gate
  policies can make one pass where the other fails
  ([the cases](../reference/gate-result-checks.md#disagree)). Read them before
  you change a pipeline from `gate` to `overall`.

With the commit pin of the 0.31.1 templates (`TRUSTEDOSS_PIN_COMMIT`,
`pin-commit`), a job is refused with 422 when a later scan of the same commit
finishes first. Run it again. A client that refuses unknown fields has to allow
the new ones.

To keep the answer as it was, set `GATE_CHECKS_ENABLED=false`
(`env.gateChecks=false` for Helm) and restart the backend. Nothing is stored, so
you can do this at any time. An empty value also turns it off. On Helm,
`--reuse-values` keeps the old chart's `false`; use `--reset-then-reuse-values`
to take the new default.

## Upgrading to 0.32.0: code host connections are on {#vcs-connections-default}

`VCS_CONNECTIONS_ENABLED` is on by default. Super admins get the **Code
connections** screen and its API for
[connections](../admin-guide/vcs-connections.md). Nothing is posted until a
connection is registered, or a GitHub App is allowed to post commit statuses, and
`GATE_VERDICTS_ENABLED` is on. That setting stays off by default. Merge request comments keep using `GITHUB_TOKEN` and
`GITLAB_TOKEN`.

- **You had turned it on once and off again.** Connections stored then, and
  GitHub App credentials allowed to post, are used again. With
  `GATE_VERDICTS_ENABLED` on, the portal starts to post commit statuses after the
  upgrade, and a branch rule that requires the status blocks merges while it is
  failing. An install whose `.env` no longer has the line is turned on by the
  upgrade. Follow the steps below.
- **A `false` you wrote stays.** `VCS_CONNECTIONS_ENABLED=false` in `.env`, or an
  empty value, keeps it off. So does `env.vcsConnections=false` for Helm. On Helm,
  `--reuse-values` keeps the old chart's `false`; use `--reset-then-reuse-values`
  to take the new default.
- **A token needs an encryption key.** A production install stores a connection
  only once
  [`GITHUB_APP_ENCRYPTION_KEY`](./docker-compose.md#after-the-wizard) is set.

If connections were ever on, check what is stored before statuses are posted. To
keep connections off instead, write `VCS_CONNECTIONS_ENABLED=false` before the
upgrade.

1. Set `GATE_VERDICTS_ENABLED=false` in `.env` (`env.gateVerdicts=false` for
   Helm), then upgrade. Nothing is posted in this state.
2. On the **Code connections** screen, check each connection, its groups and
   allowed namespaces, and which GitHub Apps may post.
3. Delete the connections you no longer use, and revoke their tokens on the code
   host. Deleting a connection does not revoke its token.
4. Set `GATE_VERDICTS_ENABLED` back to its earlier value and restart the backend,
   workers and beat process.

## Upgrading to 0.32.0: a loosening policy change needs approval in new organizations {#policy-change-approval}

An organization created on 0.32.0 or later starts with
`policy_change_approval` at `loosening_only`: a change that weakens a gate
policy, a service attribute or the organization's change settings becomes a
[change request](../user-guide/approvals.md#change-requests) that a second
person approves. License policies, their exceptions and group moves still apply
at once; see
[what waits for approval](../reference/change-requests-api.md#what-waits).
Migration `0146` changes the default only.

**Your existing organizations do not change.** Each keeps the value it has,
`off` unless you changed it, and a loosening there still applies at once. What
does change on an upgraded portal:

- `CHANGE_REQUESTS_ENABLED` and `CHECK_POLICIES_WRITE_ENABLED` are on by
  default. **Policies** gains the **Gate policy by check** table and
  **Approvals** gains the **Change requests** tab. No gate result changes until
  somebody writes a policy. A `.env` that sets either to `false`, or to an
  empty value, keeps it off.
- A Team Admin can write their group's per-gate check policy, and every member
  of the organization can read the organization's own policy rows and its change
  settings. A group's rows stay with those who can see the group. To keep both
  as they were, set `CHECK_POLICIES_WRITE_ENABLED=false`
  (`env.checkPoliciesWrite=false` for Helm) before you upgrade.
- On Helm, upgrade with `--reset-then-reuse-values` (Helm 3.14 or later), which
  takes the new chart's defaults and keeps the values you set yourself. With
  `--reuse-values` the 0.31.2 chart's `false` stays for the two keys. From an
  older chart the upgrade stops.
- A person who signs up after the upgrade gets an organization of their own,
  which is new and therefore `loosening_only`. They are its only
  administrator, so a super admin decides their requests.

To turn approval on for an existing organization, a super admin looks up its
id with `GET /v1/admin/organizations` and sends
`{"policy_change_approval": "loosening_only"}` to
[its settings](../reference/check-policies-api.md#settings).

To go back, send `"off"`. Lowering the setting is itself a loosening, so the
answer is 202 and another super admin approves it. This needs both
`CHANGE_REQUESTS_ENABLED` and `CHECK_POLICIES_WRITE_ENABLED` on: the setting is
part of the check policies API, and the approval is a change request. Setting
`CHANGE_REQUESTS_ENABLED=false` does not go back: the changes that need
approval are then refused (409 `change_requests_disabled`).

A new installation has one super admin, who cannot approve their own request.
See [a deployment with one administrator](../reference/change-requests-api.md#one-administrator).

## Upgrading to 0.32.0: one gate verdict on every screen {#one-gate-verdict}

Whether the build gate leaves out a critical finding that an approved exception
released is now a setting of each organization, `gate_reflects_exceptions`.
Migration `0154` adds it.

**Your existing organizations do not change.** The setting is off for them, and
a build that an excepted finding failed keeps failing. An organization created
on 0.32.0 or later, a new person's own organization included, starts with it on.

`GATE_FIELD_REFLECTS_EXCEPTIONS` still works and wins over the setting: `true`
turns it on and `false` turns it off for every organization, new ones included.
On Helm, `--reuse-values` keeps the old chart's `false`; use
`--reset-then-reuse-values` to leave the choice to each organization.

To turn it on for an existing organization, a super admin sends
`{"gate_reflects_exceptions": true}` to
[its settings](../reference/check-policies-api.md#settings)
([command](../reference/check-policies-api.md#turn-on-gate-exceptions)).
There is no screen for it. The change lets builds pass that failed before, so
where the organization asks for approval of loosening changes another super
admin approves it. `false` turns it off again; only an organization that asks for approval of every change (`all`) holds that too.

Where it is on, the project header, the Releases tab and the release comparison
state the same verdict as the gate result. Before you turn it on, know that:

- **An older release can change from Blocked to Pass**, and back when its
  exception ends. A release's gate is not a record of the release date. It is
  computed when you open it, with the policies and exceptions of that moment.
  The screens say so and show how many critical findings an exception released.
- A project whose only blocker was released leaves the list of blocked builds,
  so `gate_blocked_count` can drop without a new scan.
- `GET .../gate-result`, `.../governance`, `.../releases` and `.../diff` gain a
  field with the number released. See
  [where the verdict is shown](../reference/gate-result-checks.md#same-verdict).

Where the setting is off, the screens and answers stay as they were.

## Upgrading to 0.32.0: the approvals queue answers in pages {#approval-queue-pages}

`GET /v1/transition-approvals` used to return every waiting request in one
answer. It now returns the oldest 50, with `page` and `page_size` beside `items`,
and `total` counts the whole queue instead of the rows returned.

- A script that calls it without parameters and expects every row must read the
  next pages while `page * page_size` is below `total`, or ask for up to 200
  rows with `page_size`.
- A script that decides requests while it reads must read the same page again
  after deciding. A decided request leaves the queue and the ones behind it move
  up, so going on to the next page skips some.
- With fewer than 51 requests waiting, the rows are the ones you got before.
- It is the only call whose answer without parameters changes. `GET
  /v1/change-requests` answers in pages too, but it is first on by default in
  0.32.0. If you had turned it on before, the same applies to it, and to the
  `change_requests` list in the approvals queue, which holds the oldest 50.

## Upgrading to 0.32.0: accounts you have already anonymised {#anonymised-audit-rows}

Anonymising a user now also clears the client address and browser on audit rows that name no actor but are about that person's own sign-up, sessions, provider links and password resets. The upgrade changes no audit row. For an account anonymised before, open a new anonymisation request, have a second super admin approve it, and run the command again with its `SUBJECT_USER_ID`. If an investigation is under way, keep a copy of the rows it needs first. See [Audit rows without an actor](../admin-guide/user-anonymisation.md#rows-without-an-actor).

A request that was approved before the upgrade and has not run yet is refused afterwards, because its approval does not cover these rows. `GET /v1/user-anonymisation/awaiting-execution` lists such requests. If one can wait, [cancel it](../admin-guide/user-anonymisation.md#cancelling), upgrade, open a new request and have it approved: one run then clears everything. If it cannot wait, run the command before the upgrade; that account then counts as anonymised before, as above. Requests nobody has decided on yet are not affected.

## Upgrading to 0.32.0: the list of blocked builds follows the gate {#blocked-list-parity}

The dashboard's **Builds blocked** row and the project list filtered by
`gate=blocked` now hold the projects whose gate result is `fail`, whatever the
settings. The numbers can change right after the upgrade, without a new scan:

- **The scan is the gate's.** It is the latest succeeded scan of the default
  branch, or of any branch when the default branch has none. A project with no
  default branch set is judged as if it were `main`. A newer scan of a feature
  branch no longer adds a project to the list or takes one off it.
- **The gate policy counts.** An EPSS threshold, reachable-only blocking or
  malicious package blocking set for an organization or a team applies to the
  list too.
- **Every switched-on condition counts:** `GATE_REACHABLE_CRITICAL_ONLY`,
  `GATE_MALICIOUS_ENABLED`, `GATE_KEV_ENABLED`, `GATE_EOL_ENABLED`,
  `GATE_INCOMPLETE_SCAN_ENABLED`, and blocking when there is no data to judge
  with.

In `GET /v1/dashboard/action-queue`, `gate_blocked_by` gives the number of
projects per cause, and each `gate_blocked` item gains `kev_gate_count`,
`eol_gate_count`, `blocked_by` and `reason`. Where an
organization has `gate_reflects_exceptions` on, the list leaves out projects whose only
blocker an approved exception released, and `gate_released_count` says how many.

## Upgrading to 0.32.0: the dashboard and the project list count the current scan {#current-scan-counts}

These now read each project's current scan, the one the build gate and the
project's own Overview read: the latest succeeded scan of the default branch, or
of any branch when the default branch has none. Before, a newer scan of any
branch took over.

- the dashboard's **Vulnerability severity**, its license counts and the
  portfolio grid
- the dashboard's **KEV deadlines** row and the project list filtered by
  `kev_due=1`
- the severity and license columns of the project list, with the filters and the
  sort that use them
- *Open critical* and *Open KEV* in **Risk over time**, past days included. Each
  day is computed again with the same rule, from the scans that still exist and
  the default branch as it is set now, so the line can look different from before
  the upgrade. *New vs resolved* still counts the scans of every branch

There is no setting for this. The numbers can change right after the upgrade,
without a new scan, for a project that:

- is scanned on more than its default branch, for example on pull requests; or
- was once scanned on its default branch and since then only by scans without a
  branch. Its current scan is the older one of the default branch.

In that second case the next scan started with the **Scan** button or by a
schedule can bring the project up to date; see
[the next section](#fetched-branch). Uploads and container scans sent without a
ref never replace a scan of the default branch.

A project scanned on one branch only keeps its numbers.

The daily `vuln_sla_breach` alert and the overdue counts in the
`vuln_sla.overdue_at_boot` startup log line read the current scan too. The log
counts can therefore change at the upgrade, and they no longer include archived
projects.

With the default settings another task sends the deadline alerts, and it already
worked from default branch scans. Only findings whose deadline passed before
their project moved to the current deadline rules (at the upgrade to 0.31.0) can
be alerted differently, and only within 7 days of that move, for example when you
upgrade from an older release straight to 0.32.0.

Where `SECURITY_FINDING_STATES_ENABLED` is off, the number of alerts can go up or
down. A finding whose deadline passed while only another branch had it is no
longer announced, not even after it is merged into the default branch; look for
it on the `?sla=overdue` list. See
[Breach alerts](../user-guide/vulnerability-deadlines.md#breach-alerts).

## Upgrading to 0.32.0: a scan without a ref can become the current scan {#fetched-branch}

The **Scan** button, scheduled scans and API calls without `metadata.ref` scan
the repository's default branch. The portal now records the name of the branch
it received (`fetched_branch`). In a project that also has a successful source
scan which named its **Default branch** (`main` when the field is empty), a scan
that received the same branch counts as one of that branch, so the newest of them is
the project's current scan. The build gate without `?ref=`, the Overview and the
dashboard read it.

One kind of project changes: CI has sent source scans of the default branch, and
somebody scanned it with the **Scan** button or a schedule after the last of
them. Until now the CI scan stayed current. The build gate of such a project can
change in either direction, not during the upgrade but when the next scan of
this kind finishes. Scans from before the upgrade have no recorded branch and
keep counting as before.

Everything else stays as it was. A project without a successful source scan that
named its default branch is judged as before, so one whose CI sends only SBOMs or
container scans stays on those. Scans that name a
branch, a tag or a pull request, webhook scans, uploads and
`gate-result?ref=` do not change either. The retention sweep now also keeps each
project's current scan, whatever its age. An API call that sends
`metadata.ref` as `null` or an empty string records no branch; leave the key out.

To check a project, open its **Overview**. The **Build gate** card links to the
scan it judged, and the page of that scan shows its branch. Over the API, read
`fetched_branch` from `GET /v1/scans/{id}`. When you rename the repository's
default branch, change **Default branch** in **Project Settings** too, then scan
the new branch once with its name in `metadata.ref`. Until that source scan has
succeeded, scans that only receive the new name do not count as scans of the
default branch.

## Upgrading to 0.32.0: Go findings can change their reachability {#go-reachability}

[Reachability analysis](../reference/analysis-types.md#reachability-detail) now
runs without cgo and covers more Go modules, among them those that use the
standard library's `net` package. From the next source scan of such a project,
Go findings that were **Not analyzed** can read **Reachable** or **Not
reachable**. Nothing changes until that scan.

- **When Not reachable is stored.** It is stored when all of the
  module's own code was analyzed, neither it nor a dependency has code that needs
  cgo, and the build holds an affected version. A finding
  that read **Not reachable** can read **Not analyzed** after the next scan. This
  is the case in many repositories: a module with files for another operating
  system, a generator script marked `//go:build ignore` or a `tools.go` with a
  build tag gets no **Not reachable**, and neither does a vulnerability in the Go
  standard library.
- **Several Go modules.** In a repository with more than one Go module or a
  `go.work` file, or with Go files outside the module's folder, **Not reachable**
  is no longer stored, because one module is analyzed. Values from earlier scans
  stay until the next scan of the project, and those findings then read **Not
  analyzed**.
- **Priorities.** Where finding priorities are on, a reachable finding can move
  up and an unreachable one can move down. One that goes from **Not reachable** to
  **Not analyzed** can move up.
- **The build gate.** With `GATE_REACHABLE_CRITICAL_ONLY` or the policy's
  `reachable_critical_only`, a Critical finding that reads **Not reachable** no
  longer blocks. One that was not analyzed still does, so a build that passed
  can be blocked after the next scan when such a finding goes from **Not
  reachable** to **Not analyzed**.
- **The Overview** lists reachability analysis among the steps that did not
  complete when it failed or timed out, or when a Go finding has no verdict
  because only part of the code was seen.

## Upgrading to 0.32.0: failed sign-ins are counted {#sign-in-failure-counts}

[Sign-in failures](../admin-guide/users-and-teams.md#sign-in-failures) starts
empty and counts from the upgrade on. There is nothing to switch on. The portal
now keeps client addresses of failed sign-ins for 90 days; add that to your own
privacy notice if you have one.

The backend container gets 55 seconds to stop, for requests that are still open
and for the last counts. If you set `stop_grace_period` or
`terminationGracePeriodSeconds` for the backend yourself, use at least that.

## Upgrading to 0.31.2 {#upgrade-0-31-2}

0.31.2 has no database migration. It adds one container, `worker-build`, which runs the build tools of in-process source scans and Go reachability analysis ([Build worker](../admin-guide/scan-engine.md#build-worker)), and one Docker network, `trustedoss-scan-build`. `scripts/upgrade.sh` stops before it touches the running services when Docker cannot create the network.

Do these before the upgrade, where they apply:

| If this applies | Before the upgrade |
|---|---|
| The portal posts pull request or merge request comments with `GITHUB_TOKEN` or `GITLAB_TOKEN` | [List the repositories](#comment-repositories-0-31-2). Comments stop until you do |
| A super-admin issued a `team` or `project` API key that a pipeline uses for several teams | [Issue a key per team](#scoped-keys-0-31-2) |
| Any Docker Compose install | Have up to 6 GB of memory free for a build in `worker-build`, beside the other services. On a smaller host, lower the limit with `WORKER_BUILD_MEMORY_LIMIT`; a build that needs more then fails. A scan can hold up to four copies of the source on disk while it builds. Docker needs room for one more network |
| Your override file changes `worker-scan` (proxy, certificate, package registry files) | Add the same entries for `worker-build`. `scripts/upgrade.sh` names an override file that does not. A `.netrc` for git clones stays on `worker-scan`; one for packages goes on `worker-build` |
| `SCAN_ENGINE=inprocess` | Plan for one build at a time and [add containers](./docker-compose.md#build-worker-capacity) when scans wait. Dependencies are downloaded again for every scan. `.env` values that raise `SCAN_SOFT_TIME_LIMIT_SECONDS` need `WORKER_BUILD_JOB_SECONDS` (90 minutes) raised as well. Very large repositories, from about 40,000 components, can reach [the size limits of an SBOM](../admin-guide/scan-engine.md#build-worker) |
| `SCAN_EXECUTOR=local_docker` | Set `SCAN_WORKSPACE_VOLUME` and `SCAN_SIDECAR_NETWORK`, and use Docker Engine 26 or later. Otherwise builds run in `worker-build`. `SCAN_SIDECAR_NETWORK` must not be a network of the portal's containers. `SCAN_VOLUMES_FROM_ACK` and `SCAN_WORKER_CONTAINER` are no longer read |
| The database or Redis is outside the compose stack, or the host has its own firewall rules | Decide which addresses builds may reach. `worker-build` connects from a network of its own, `trustedoss-scan-build`, so rules written for the other networks do not cover it. See [the rules for that network](../admin-guide/scan-engine.md#build-worker) |
| You install with Helm | [Set the network policy and give `worker-build` its settings](#helm-0-31-2) |
| `SCANOSS_ENABLED=true` | A `scanoss.json` in a scanned repository is no longer applied |
| You run `docker-compose.dev.yml` | PostgreSQL and Redis listen on `127.0.0.1` only. Use an SSH tunnel from another machine |

After the upgrade, check once for components that are already flagged as malicious, because the weekly refresh notifies only about packages it newly flags. **Administration > System Health** shows how many are flagged. If there are any, open the project list with `?gate=blocked` (such a package blocks the build gate by default) and look for **Known-malicious packages** on each project's Overview.

The volumes `worker-scan-cache` and `worker-default-cache` are not used any more. Nothing deletes them. List them, and remove them when you no longer plan to go back:

<!-- docs-uat: id=upgrade-0-31-2-old-volumes kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker volume ls --filter name=worker-scan-cache --filter name=worker-default-cache
```

To go back to an older release, use its compose files and its `IMAGE_TAG` together, as in [Rollback](#rollback). With files of 0.31.2 and an older image, `worker-build` does not start and says so in its log.

### Helm: network policy and settings of the build worker {#helm-0-31-2}

- **Values.** Upgrade with your values file or with `--reset-then-reuse-values` (Helm 3.14 or later). With `--reuse-values` the upgrade stops and changes nothing, because the older values have no `worker.build`.
- **Network policy.** Set `networkPolicy.enabled=true` if it is off. The chart needs it while `worker.build.enabled` is on, which is the default, and the cluster needs a CNI that enforces it. With the BomLens engine it is on already.
- **Settings for builds.** `worker-build` gets nothing from `env.extraEnv`, `env.extraEnvFrom`, `env.extraVolumes`, `worker.scan.extraEnv` or `worker.scan.extraVolumes`. Repeat what builds need:

  | What | Where |
  |---|---|
  | Proxy (`HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY`), certificate (`SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`, `REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`), `GOPROXY`, `GOSUMDB`, `PIP_INDEX_URL`, `npm_config_*`, `MVN_ARGS` | `worker.build.extraEnv` |
  | The files they name, and `.netrc`, `.npmrc`, `pip.conf`, `settings.xml` | `worker.build.extraVolumes` and `extraVolumeMounts` |
  | An address inside your network | `networkPolicy.workerBuild.extraEgress` |

  A scanned project's build can read these, so use accounts that can only read packages and do not copy the portal's own credentials. The notes that `helm upgrade` prints list the names that are set elsewhere, without their values.
- **Memory and disk.** The limit is `worker.build.resources.limits.memory` (6 GiB). The node needs disk for the copies of the source.

See [Build worker on Helm](./helm.md#build-worker).

### Repositories that get comments {#comment-repositories-0-31-2}

`PR_COMMENT_REPOSITORIES` lists the repositories the portal may comment on with its own token, each with the group its project is in. It is empty by default, and the portal then posts no comment. This applies if `GITHUB_TOKEN`, `GITLAB_TOKEN` or a `TRUSTEDOSS_` spelling of them is set. Add the setting to `.env` (on Helm, `env.extraEnv`):

```ini
PR_COMMENT_REPOSITORIES=github:acme/shop=<group id>,gitlab:platform=<group id>
```

A super_admin finds the ids with `GET /v1/admin/teams?search=<group name>`. Give each token an entry for its own host, and leave the host name out of the path. Until then CI jobs still pass and print the reason. See [Repositories the tokens may comment on](../admin-guide/vcs-connections.md#comment-repositories).

### Team and project keys issued by a super-admin {#scoped-keys-0-31-2}

These keys work inside their scope: with the rights of a Team Admin, or of a viewer for a read-only key. If a pipeline uses one such key for several teams, issue a key per team or project, or an `org` key, and replace it before the upgrade.

To report deployments of a service that a parent group owns, use a `team` key of that group or an `org` key. A key of a subgroup, or of a project in it, gets 404. See [API keys](../admin-guide/api-keys.md).

## Upgrading to 0.31.1 {#upgrade-0-31-1}

0.31.1 has no database migration of its own. From 0.31.0, check the rows below that
apply to you and run [Step 2](#step-2--run-the-upgrade-wrapper).

From 0.30.1 or 0.30.2 you can go straight to 0.31.1:
[finish the verdict move](#sca-verdict-contract) first, and use 0.31.1 where the
0.31.0 sections name 0.31.0 as the release to install. Both sets of sections apply. An older
installation goes [through 0.30.2](#upgrade-0-31-0-from-older).

| If this applies | Before the upgrade |
|---|---|
| You run Docker Compose | [Check the settings in `.env` that start to work](#settings-now-passed) |
| People sign in through GitHub, Google or OIDC | [Register the callback address](#settings-now-passed) |
| `.env` sets `SCAN_BOMLENS_IMAGE` or `SCAN_BOMLENS_DEEP_LICENSE_IMAGE` | [Copy the 1.19.0 images and change both values](../admin-guide/offline-install.md#bomlens-engine-images) |
| `worker-engine` has a package registry variable such as `PIP_INDEX_URL` | [Check its value](../admin-guide/scan-engine.md#engine-registries): a value in the wrong form fails every source scan |
| `COSIGN_KEY_PATH` is set | [Decide on the public Rekor log and tell your verifiers](#signing-public-log) |
| CI posts pull request or merge request comments, or a script changes statuses in bulk | [Check the Git URLs and the script](#automation-0-31-1) |
| A script changes the repository URL of projects | [Send the token with it](#repository-url-scripts) |
| A notification rule names `cve_detected` | Check its recipients: the rule also covers a new Critical or High CVE and starts to send those |
| The build gate is used in CI | A component that was clear can be flagged by [the new malicious package list](../release-notes/v0.31.1.md#engine), and the gate then blocks the build |
| Branches other than the default one are scanned | Check the free disk space: such a project can keep [a second source archive](../release-notes/v0.31.1.md#before) |

After the upgrade, copy the CI templates again if they pin commits, request
password reset links again, and clean accounts that are already anonymised. The
[release notes](../release-notes/v0.31.1.md#after) have the details. These defaults change as
well: [format compatibility](#format-compat-default) and
[the record switches](#record-switches).

## Upgrading to 0.31.1: settings in `.env` that start to work {#settings-now-passed}

On Docker Compose, about thirty documented settings never reached the containers, so writing them in `.env` changed nothing. They are passed from 0.31.1, and a value you wrote earlier takes effect at the upgrade. List yours before upgrading, and remove what you no longer want:

<!-- docs-uat: id=upgrade-settings-now-passed kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
grep -nE '^(DISK_GUARD_EXTRA_PATHS|DISK_HARD_LIMIT_PCT|EOL_|JSONB_ROW_SIZE_LIMIT_BYTES|NOTIFICATION_HTTP_TIMEOUT_SECONDS|OAUTH_|PASSWORD_RESET_|(PIPELINE_)?WEBHOOK_(RATE|MAX)|REFRESH_RATE_LIMIT|REGISTRATION_RATE_LIMIT|SBOM_AUTHOR|SCAN_SCOPE_FILTER_|SMTP_(FROM|TIMEOUT|USE_)|TRIVY_TIMEOUT_SECONDS|WEBSOCKET_AUTH)' .env
```

Look at these in particular:

- `TRIVY_TIMEOUT_SECONDS`: remove a value below `1800`. The reference used to show `300` as the default and suggest `600` to `900`, but matching always ran with 30 minutes. Such a value now shortens it. On Helm, `env.trivy.timeoutSeconds` is still not read; the key is `env.trivy.sbomTimeoutSeconds`.
- `*_RATE_LIMIT`: the form is `5/minute`, with no zero in it. `upgrade.sh` stops on any other form, before it recreates a container.
- `DISK_HARD_LIMIT_PCT`: new scans stop at this disk usage, `95` when unset. The on-call runbook suggested `98` during an incident; left in `.env`, it now loosens the guard. A value below `95` stops scans earlier than today.
- `SMTP_USE_STARTTLS=false`: mail, and the mail server's password with it, goes out unencrypted.
- `OAUTH_*` and `PASSWORD_RESET_BASE_URL`: remove a `localhost` address. Empty now means the portal's own address.

If people sign in through GitHub, Google or OIDC, check the callback registered with the provider. The portal now announces `https://<your domain>/auth/oauth/<provider>/callback` (`PORTAL_PUBLIC_URL` in place of `https://<your domain>` when it is set). Behind a proxy that ends TLS it used to announce `http://`, so add the `https://` address before the upgrade, or the provider refuses the sign-in. A GitHub OAuth app that holds a single callback address cannot carry both: change it at the time of the upgrade.

`PORTAL_PUBLIC_URL` on another host name than the one people use changes the callback too, so register that one. A sign-in through a provider that starts on another host name moves to the public address first and ends there, so people must be able to reach it. With neither `DOMAIN` nor `PORTAL_PUBLIC_URL` set, signing in through a provider answers 503 instead of taking the address from the request. If the portal is opened over `http://`, set `PORTAL_PUBLIC_URL` to that address so that links in mails work; on Helm this is the case to check when `ingress.tls.enabled` is `false`. Signing in through a provider needs `https://`: the browser does not keep the sign-in's cookies on an `http://` portal.

## Upgrading to 0.31.1: automation and comments {#automation-0-31-1}

- Automation that changes the status of many SCA findings through `POST /v1/projects/{id}/vulnerabilities:bulk-transition` has to send a `justification` of at least 10 characters for `exploitable`, `not_affected` and `false_positive`. The answer is HTTP 200 also when rows are refused, so check `failed` and the `error` of each row (`justification_required`).
- Pull request and merge request comments go to the repository in the project's **Git URL**, and any other repository answers `422`. Check the Git URL of the projects whose requests get comments. If projects clone from another host name of the same GitLab, list it in `GITLAB_HOST_ALIASES` ([GitLab CI](../ci-integration/gitlab-ci.md)).

## Upgrading to 0.31.1: scripts that change a repository URL {#repository-url-scripts}

A project's stored Git token goes with the server of its repository URL. A script that changes `git_url` through `PATCH /v1/projects/{id}` to another scheme, host or port, or empties it, has to send `git_credential` or `clear_git_credential: true` in the same request when the project has a stored token. Without either, the API answers `422` with `reason: "git_credential_required"` and changes nothing. `has_git_credential` in the project response says whether there is a token. A change of path on the same server needs nothing more. See [Private repositories](../user-guide/projects.md#private-repositories).

## Upgrading to 0.31.1: BomLens upload format compatibility is on {#format-compat-default}

`BOMLENS_FORMAT_COMPAT_ENABLED` defaults to on, so an uploaded BomLens SBOM
and an imported VEX document are read as the engine's own scans are
([SBOMs written by BomLens 1.15.13 or later](../ci-integration/sbom-upload.md#bomlens-format)).
The default applies only where the setting is not written down. Two values
keep it off: a `BOMLENS_FORMAT_COMPAT_ENABLED=false` that you wrote in `.env`,
and the `env.bomlensFormatCompat: false` that a Helm release installed from the
0.31.0 chart keeps when you upgrade with `--reuse-values`. Remove that value, or
set it to `true`, to turn it on. The 0.30.1 and 0.30.2 charts do not have the
value, so it is on after such an upgrade from them. The `.env.example` line is a
comment, so `upgrade.sh` adds nothing to `.env`.

## Upgrading a deployment that signs SBOMs with a key {#signing-public-log}

This applies if `COSIGN_KEY_PATH` is set. Up to 0.31.0 every SBOM signature and
attestation made with the key was also written to the public Rekor log. After
the upgrade they are not, unless you ask for it.

- **To keep writing to the log**, set `COSIGN_KEY_REKOR_UPLOAD_ENABLED=true` in
  `.env` before you upgrade. With Helm, set it under `env.extraEnv`:
  `COSIGN_KEY_REKOR_UPLOAD_ENABLED: "true"`.
- **Tell your verifiers.** For scans signed after the upgrade the cosign
  command needs `--insecure-ignore-tlog=true`, and no log entry shows when the
  signature was made. `VERIFY.md` in each bundle has the right command.
  Signatures made before the upgrade verify as before, with or without the
  option.
- **Entries that are already in the log stay there.** Nobody can delete them,
  and neither the upgrade nor turning signing off changes that. They hold the
  signature, your public key and the SHA-256 digest of the SBOM.
- A deployment without internet access could not sign until now. Its next
  source scans are signed.

Keyless signing (`COSIGN_KEYLESS=true`) does not change. See
[The public Rekor log](../ci-integration/sbom-signature-verification.md#rekor).

## Upgrading to 0.31.1: record switches on by default {#record-switches}

`FINDING_HISTORY_ENABLED` and `POSTURE_SNAPSHOTS_ENABLED` are on by default
from 0.31.1. The first hourly pass opens an episode for each finding that is
open then, and the first snapshot is written the day you upgrade; nothing
reads either yet. To keep them off, set the variable to `false` in `.env`. With Helm, `helm upgrade --reuse-values` keeps
the previous release's values, so `env.findingHistory` and `env.postureSnapshots`
stay off; set them to `true` or upgrade with `--reset-then-reuse-values` or your values file.

The first processing of a large SBOM takes a little longer, and the first pass
after the upgrade fills the history of the findings you already have. On our
test server (4 CPUs for `worker-scan`, 2 for PostgreSQL), the first upload of an
SBOM with 58,725 components and 15,671 findings took about 51 seconds instead of
45, and filling the history of 62,684 findings took 16 seconds. Your times
depend on your server and your data.

## Upgrading to 0.31.0 {#upgrade-0-31-0}

| You run | Upgrade in this order |
|---|---|
| 0.30.1 or 0.30.2 | [Finish the verdict move](#sca-verdict-contract), then 0.31.0. 0.30.2 is not needed in between. Coming from 0.30.1, read [which repository tokens to replace](../release-notes/v0.30.2.md#replace-tokens) |
| 0.30.0 or older | [0.30.2 first](#upgrade-0-31-0-from-older), finish the verdict move there, then 0.31.0. The versions before 0.30.2 can be skipped in one `upgrade.sh` run ([Skipping versions](#skipping-versions)) |

### From 0.30.0 or older: through 0.30.2 {#upgrade-0-31-0-from-older}

This runs the `upgrade.sh` of 0.30.2, which differs from the one in 0.31.0 in three
ways:

- **It does not read `docker-compose.override.yml` by itself.** A private CA, a
  proxy or a volume set there would be missing from the containers it creates. If
  you have that file and `.env` sets no `COMPOSE_FILE`, the first lines below add it.
- **It overwrites `WORKER_CPU_LIMIT` in `.env`** with the host's CPU count, at most
  4. If you chose another value, note it and set it again before you go on to
  0.31.0, which keeps it.
- **It does not finish with separate database roles.** If `DATABASE_URL_APP` in `.env`
  names another database user than `DATABASE_URL_OWNER`, migrate the database
  [before you run it](#upgrade-0-31-0-separate-roles), or the portal stays down.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2 kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
through=0.30.2
# Adds the line only when the override file exists and .env has no COMPOSE_FILE
if [ -f docker-compose.override.yml ] && ! grep -q '^COMPOSE_FILE=' .env; then
  echo 'COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml' >> .env
fi

git fetch --tags &&
  git checkout "v$through" &&
  sed -i "s/^IMAGE_TAG=.*/IMAGE_TAG=$through/" .env
```

With [separate database roles](#upgrade-0-31-0-separate-roles), stop here: do
not run the next block, follow that section. Otherwise run:

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-run kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
bash scripts/upgrade.sh
```

#### With separate database roles {#upgrade-0-31-0-separate-roles}

Make sure that `grep '^AUTO_MIGRATE=' .env` prints `AUTO_MIGRATE=false`. If it
prints anything else or nothing, set that line in `.env`: otherwise the backend tries
to migrate as the runtime role and stops. If `.env`
names `ghcr.io/trustedoss` as `IMAGE_REGISTRY`, change it to `ghcr.io/bomlens` by
hand: you run `docker-compose pull` yourself here, before `upgrade.sh` gets to
rewrite the old name. After the first block above, run these commands. Run both blocks in the same shell session, because the second one uses the `owner` variable of the first. The owner's address is `DATABASE_URL_OWNER` in `.env`, or `DATABASE_URL` when that is empty ([database settings](../reference/env-variables.md#database)). Run the second block only after the first one says it is ready. The portal is
down from the `stop` until the second block ends. PostgreSQL has to be running: if it is
not, run `docker-compose start postgres` first, or `docker-compose up -d postgres` if
its container is gone.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-roles kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
owner="$(grep -E '^DATABASE_URL_OWNER=.+' .env | tail -1 | cut -d= -f2- | sed -E "s/^(['\"])(.*)\1\$/\2/")"
[ -n "$owner" ] || owner="$(grep -E '^DATABASE_URL=.+' .env | tail -1 | cut -d= -f2- | sed -E "s/^(['\"])(.*)\1\$/\2/")"
[ -n "$owner" ] && echo "owner address found"

if [ -z "$owner" ]; then
  echo "no owner address: set DATABASE_URL_OWNER in .env, then run this block again"
elif bash scripts/backup.sh &&
  docker-compose pull &&
  docker-compose stop backend beat worker-default worker-engine worker-scan worker-security-check; then
  echo "ready for the second block"
else
  owner=
  echo "backup, pull or stop failed: do not run the second block"
fi
```

If the block ends with a failure, read the last lines above the message. A failed
backup or pull leaves the old containers running. A failed `stop` can leave some
of them stopped; start them again, correct the cause and run the block again:

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-roles-start-again kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose start
docker-compose ps
```

Do not run `docker-compose up -d` here: it would create the containers again on
the new tag. To give up the upgrade, also set `IMAGE_TAG` back and check out the
release you came from.

On 0.21.0 and older, stop the single `worker` container now: find its name with
`docker ps` and run `docker stop <name>`. Newer releases have nothing to stop here.
Then run the second block.

<!-- docs-uat: id=upgrade-0-31-0-through-0-30-2-roles-migrate kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
[ -n "$owner" ] || echo "owner is empty: the first block did not finish, so run it again"
[ -n "$owner" ] \
  && DATABASE_URL="$owner" docker-compose run --rm --no-deps -T -e DATABASE_URL backend alembic upgrade head \
  && bash scripts/upgrade.sh
```

- `upgrade.sh` takes a second backup, after the migration. To go back, use the
  first one, whatever the script prints at its end. Check out the tag of 0.31.0
  before you run the [rollback commands](#rollback): the `restore.sh` of 0.30.2
  goes on after an error in the dump, and does not read `docker-compose.override.yml`.
- If the migration fails, the schema is unchanged when you come from 0.25.0 or
  later, and `docker-compose start` starts the old containers again. From 0.24.0
  or older, part of the migrations may have been kept: do not start the old
  release. Correct the cause and run the second block again, or go back with
  the first backup.
- If you ran `upgrade.sh` first and it stopped with an unhealthy backend, run the
  three `owner` lines and then the second block. The backup to go back with is
  the one that run took.

### After 0.30.2 {#upgrade-0-31-0-after-0-30-2}

Then [finish the verdict move](#sca-verdict-contract) and upgrade to 0.31.0 as in
[Step 2](#step-2--run-the-upgrade-wrapper).

You can leave the `COMPOSE_FILE` line in place on 0.31.0: it names the files that
release would read anyway. Remove it when you remove the override, because
`docker-compose` stops on a file that is missing.

An installation on 0.30.1 or 0.30.2 needs none of this, because the upgrade to
0.31.0 runs the `upgrade.sh` of 0.31.0.

**Migrations.** 0.31.0 runs 28 migrations from schema `0116` to `0145`: `0117`,
and `0119` to `0145` (there is no `0118`). They run in one transaction, so if one
fails the schema stays at `0116` and the previous release can be started on it
again.

**How long they take.** Most of them add empty tables or empty columns. These
depend on the size of your database:

| Migration | What it does | Measured |
|---|---|---|
| `0117` | Reads the scan findings once and copies the rows that held a verdict | Not measured on a large database |
| `0123` | Builds an index on `security_findings` | About 0.11 seconds for 1,000,000 findings |
| `0128` | Builds an index on `security_check_runs` | About 0.3 seconds for 1,000,000 runs |
| `0132` | Marks uploads whose results retention removed | About 6 seconds for 200,000 such uploads |

These are local measurements; a slower disk takes longer. The affected tables are
locked until the last migration ends. `upgrade.sh` has the workers stopped by
then.

A Helm upgrade runs the migrations while the old pods still serve. `0117` locks
the scan findings for reads too, so vulnerability pages, gate requests and scans
wait until the migrations end. After that the old pods look for columns that are
gone: their vulnerability pages, gate requests and scans can fail until the new
pods are ready. Upgrade when no scan is running, and expect CI jobs to need a
retry.

**If the upgrade is refused or a migration fails**, the schema is unchanged and
the previous release can run again. If `IMAGE_TAG` in `.env` already names
0.31.0, set it back to that release and check out its tag before you start the
stack. Otherwise the next start runs 0.31.0, which tries the migrations again.

**Going back after a finished upgrade.** The migrations cannot be undone. Restore the backup that
`upgrade.sh` took, on the release you came from, as in [Rollback](#rollback).
Anything written after the upgrade is lost. With Helm, `helm rollback` does not
bring the database back: take a backup before the upgrade and restore it with the
old chart version.

**After going back to 0.30.2 or earlier**, the [rollback commands](#rollback) keep
`docker-compose.override.yml`: they use the `restore.sh` of 0.31.0 and plain
`docker-compose`. The scripts of the older release do not read it. Before you run
its `upgrade.sh`, add the `COMPOSE_FILE` line [above](#upgrade-0-31-0-from-older).
Its `restore.sh` ignores that line too, so after a restore there, also when you
restore an older backup on 0.30.2, run `docker-compose stop`,
`docker-compose rm -f` and `docker-compose up -d` to create the containers with
your override again.

**API keys that post pull request comments.** If the person or service account
that issued the key is below `developer` in the project's group, the comments
stop while the build still passes, with only a warning in the job log, so check
that role after the upgrade
([who may change a project](../release-notes/v0.31.0.md#changes)).

The sections below say what else changes.

## Upgrading to 0.31.0: the scan findings' verdict columns go {#sca-verdict-contract}

0.31.0 removes the verdict, assignee, ticket and first detection columns of
the scan findings (migration 0117); the verdicts have lived on the finding
layer since 0.30.0. It can only be installed over a database on which
0.30.1 moved or finalized every project and check with findings, archived
projects included, and on which no two-person request names a scan finding
any more. That is what `python -m scripts.sca_verdict_cutover --check` of
0.30.1 or 0.30.2 reports, so check there first:

<!-- docs-uat: id=upgrade-sca-contract-check kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
# Docker Compose, on 0.30.1 or 0.30.2
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
# Helm, on 0.30.1 or 0.30.2
kubectl -n <namespace> exec deploy/<release>-trustedoss-backend -- \
  python -m scripts.sca_verdict_cutover --check
```

Continue when it prints `pairs_left: 0` and `approvals_left_finding_id: 0`
and exits 0. If it exits 1, finish the move there. You do not have to arm
anything first (`--arm`): arming only starts the background task, and the
commands below move the verdicts themselves. Read the output of each
`--dry-run` before the command after it; the
[release notes](../release-notes/v0.31.0.md#upgrade-action) explain what each
step changes. With Docker Compose:

<!-- docs-uat: id=upgrade-sca-contract-finish-compose kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
```

Read that output. Then make the move and preview what is left for `--finalize`:

<!-- docs-uat: id=upgrade-sca-contract-finish-compose-move kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize --dry-run
```

Read that preview. Then finalize and check:

<!-- docs-uat: id=upgrade-sca-contract-finish-compose-finalize kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --finalize
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

With Helm:

<!-- docs-uat: id=upgrade-sca-contract-finish-helm kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
backend=deploy/<release>-trustedoss-backend
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --dry-run
```

Read that output. Then, in the same shell (it holds `backend`), make the move and preview what is left:

<!-- docs-uat: id=upgrade-sca-contract-finish-helm-move kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --finalize --dry-run
```

Read that preview. Then finalize and check:

<!-- docs-uat: id=upgrade-sca-contract-finish-helm-finalize kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --finalize
kubectl -n <namespace> exec "$backend" -- python -m scripts.sca_verdict_cutover --check
```

If you set `fullnameOverride`, the names are `<fullnameOverride>-backend` and
`<fullnameOverride>-sca-verdict-check`.

`--finalize` alone leaves a project and check the move can take
(`pending`) as it is. An installation older than 0.30.1 upgrades to 0.30.2 first, which contains 0.30.1.

Three checks stop an upgrade that would meet an unfinished database:

- **`upgrade.sh`** reads the database's schema revision before the backup
  and the image pull. At or past `0117` there is nothing to check. Below
  `0116` (older than 0.30.1) it stops at once. Otherwise it runs `--check`
  in the running backend, or, when the stack is down, once on the stopped
  backend's image, and stops on a non-zero exit with what to do. A release
  without the script is older than 0.30.1 and stops too. When the check
  cannot run at all (the stopped backend's image is gone, or this compose
  file names another one), it stops and says so rather than reporting an
  unfinished move. Nothing is backed up or pulled when it stops; the only
  change is that a stopped postgres was started to read the revision.
- **Helm** runs the same `--check`, from the new backend image, as the
  pre-upgrade hook Job `<release>-trustedoss-sca-verdict-check` before the
  migration Job. It decides by the schema revision as above and fails the
  release with the reason in its log (`kubectl logs job/<release>-trustedoss-sca-verdict-check`).
  It is not a pre-install hook: a new installation has nothing to move.
- **The migration** checks the same conditions before it changes anything,
  and fails with `the SCA verdict cutover is not finished` and the same hint.
  The schema stays at `0116`, so 0.30.1 can be started on it again.

What the upgrade does:

- Copies what the scan findings held into
  `vulnerability_finding_verdict_archive` (one row per scan finding that had
  a status other than `new`, an analysis, an assignee, a deadline or a
  ticket) and then drops the columns, their indexes, the write ban trigger
  of 0.30.0, and `transition_approvals.finding_id`. It waits at most 10
  seconds for each table lock and fails rather than queueing scan saves
  behind it; run `upgrade.sh` again at a quieter moment if it does.
- Removes the cutover beat, `--dry-run`, `--arm` and `--finalize` of the
  cutover script (`--check` stays), the reverse sync script, and the
  settings `SCA_VERDICT_CUTOVER_ENABLED` and `SCA_VERDICT_FINALIZE_AFTER_DAYS`
  (Helm: `env.scaVerdictCutover`, `env.scaVerdictFinalizeAfterDays`). Remove
  them from `.env` and your values file; they are ignored.
- Starts a project and check seen for the first time finalized at its first
  scan, whatever the settings say. Two-person requests on a vulnerability
  still accept the scan finding's id (`finding_id`); the request is stored
  on the finding it links to and comes back with `security_finding_id` set.
- Drops any cutover task still queued in Redis
  (`trustedoss.sca_verdict_cutover`): 0.31.0 no longer registers it, so the
  workers discard it as unregistered. Nothing is lost, since every pair was
  moved or finalized before the upgrade.

A backup taken before 0.31.0 is restored on the release it was taken with,
or on 0.30.2, and finalized there before upgrading
([After a restore](../admin-guide/security-check-uploads.md#after-a-restore)).

## Upgrading to 0.31.0: uploaded SBOMs are matched again {#rematch-uploads}

Until 0.30.2 the [automatic re-match](../admin-guide/vulnerability-data.md#re-detection) left out uploaded SBOMs, and once 50 scans without a stored SBOM were waiting it reached no other scan. From 0.31.0 it matches both. Expect this in the first days:

- **More findings on old results.** An upload from months ago gets every CVE published since, in one run. Gate results, risk scores and SLA counts of those projects change with it.
- **More notifications.** New critical and high CVEs are announced. One scan sends at most 10 messages plus one summary per channel, and one run (every 6 hours) covers at most `VULN_REMATCH_BATCH_SIZE` scans, 50 by default. To spread them out, lower that setting before the upgrade and raise it again later.
- **A `degraded` row on `/admin/health`.** The **CVE re-matching** row counts the scans still waiting. It clears as the runs work through them, 200 scans a day by default. With more than about 600 scans to match it can stay: raise `VULN_REMATCH_BATCH_SIZE` (with Helm, through `env.extraEnv`) and recreate the worker containers.

Only the newest upload of each branch or tag is matched, so an older one with a release label is not. You do not have to upload these again. Migration 0143 adds two nullable columns to `scans`.

## Upgrading to 0.31.0: webhooks of several projects on one repository {#webhook-delivery-key}

Migration 0144 replaces the unique index of `webhook_deliveries`, so that each project checks for duplicate deliveries on its own. Existing rows are kept unchanged and there is nothing to do. The table cannot be written while the new indexes are built, which takes moments: it holds the deliveries of the last `WEBHOOK_DELIVERY_RETENTION_DAYS` (90) days.

If [several projects register one repository](../ci-integration/webhooks.md#shared-repository) and each has its webhook on the Git host, every one of them is scanned on a push from now on. Before, only one was. Expect more scans on those repositories.

## Upgrading to 0.31.0: account names already in the audit log {#audit-plaintext-rows}

From 0.31.0 the audit log masks the account names of registry, ticket tracker and code host connections, the picture links and provider ids of social sign-ins, and credentials in evidence links (except a password with an unescaped `/`). The upgrade does not change rows written before it: audit rows cannot be edited, and `AUDIT_LOG_RETENTION_DAYS` does not delete them on its own. They stay until you [purge exported rows by hand](../admin-guide/audit-log.md#retention). [Account names and links](../admin-guide/audit-log.md#account-names) has a query that counts them. Revoke a token that was recorded this way.

## Upgrading past migration 0123: stored finding priorities {#priority-columns}

Migration `0123` adds five priority columns, four checks and one index to
`security_findings`. It changes no data, and nothing writes the columns
until `PRIORITY_STORAGE_ENABLED` is turned on
([When the priority is computed](../user-guide/devsecops-findings.md#priority-storage)).

The migration locks `security_findings` against reads and writes from its
first statement until it commits, because building the index scans the
table under that lock. On a table of 1,000,000 findings (587 MB) it held
the lock for about 0.11 seconds in a local measurement with a warm cache;
a cold cache adds one read of the table. It runs in the upgrade window,
with the workers stopped, as `upgrade.sh` runs it. It waits at most 10
seconds for the lock and fails rather than queueing behind a long read;
run the upgrade again at a quieter moment if it does.

## Upgrading to 0.30.0: the vulnerability verdicts move {#sca-verdict-cutover}

Up to 0.29.x, a person's verdict on a vulnerability (status, analysis,
assignee, ticket and first detection) is kept on the findings of each scan.
From 0.30.0 it is kept on one finding per package and vulnerability, which
every scan's findings link to, and scans of the default branch resolve and
reopen that finding on their own. The move is made per project and check
(`sca`, `container`) after the upgrade, not during it. The details are in
[Upgrading to 0.30.0: the vulnerability verdicts move](#sca-verdict-cutover);
what users see is in
[Resolved automatically, and back again](../user-guide/triage.md#finding-lifecycle).

### What the upgrade does

- **Three migrations, no data migration.** `0113` records who started a
  scan on the portal's scan records, `0114` attaches the trigger that
  refuses a write of the moved columns on the scan findings of a moved
  project and check, and `0115` adds the refusal record of each project and
  check and the arming marker. Each waits at most 10 seconds for a table
  lock and fails rather than queueing writes behind it; if one fails, run
  `upgrade.sh` again at a quieter moment. No table is rewritten.
- **The cutover beat is on, but moves nothing yet.**
  `SCA_VERDICT_CUTOVER_ENABLED` (Helm: `env.scaVerdictCutover`) is `true` by
  default from 0.30.0. The beat still waits until an operator has run the
  preview below once on the installation: until then each of its runs is
  recorded as skipped with `not_armed`, and reads and writes stay as in
  0.29.x.

### Preview the move, then arm the beat

Run the preview after the upgrade, over every project. It arms nothing:

<!-- docs-uat: id=upgrade-sca-cutover-preview kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_verdict_cutover --dry-run
```

On Helm the deployment is named `<release>-trustedoss-backend`, or
`<fullnameOverride>-backend` when the chart's `fullnameOverride` is set.

The preview makes the whole move for each project and check and rolls it
back, and ends with `armed: no (preview only; rerun with --arm to arm)`. It
changes no verdict; the only thing it writes is the refusals it finds. Read
these counts:

- `pairs_cut_over`: the projects and checks a run would move now, and
  `skipped_<reason>` for the ones it would leave (the states are listed in
  [Upgrading to 0.30.0: the vulnerability verdicts move](#sca-verdict-cutover)).
- `verdicts_transferred` and `conflicts`: the persons' verdicts it moves,
  and the findings whose scans disagreed. The latest verdict wins. The audit
  entry of such a finding lists the 20 most recent verdicts that lost and
  counts the rest.
- `first_resolution_fixed` and `fixed_reopened`: findings the current
  default branch scan no longer reports, which it resolves, and the `fixed`
  verdicts that scan still reports, which it reopens.
- `gate_read_changes` and `gate_fixed_read_new`: findings whose build gate
  result changes on scans that are not default branch scans, such as pull
  request scans, and among them the `fixed` verdicts that read as open there.
- One `unit` line per image, SBOM subject or source of each project, with
  `held=empty_scan` or `held=drop` where the latest default branch scan
  dropped too many findings at once. A held one is left as it is.

When the counts are what you expect, arm the beat with the same preview and
`--arm`:

<!-- docs-uat: id=upgrade-sca-cutover-arm kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run --arm --operator <your-name>
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_verdict_cutover --dry-run --arm --operator <your-name>
```

It ends with `armed: yes` and writes the arming marker and an audit entry.
The move starts at the beat's next run, within 15 minutes. It ends with
`armed: no` and exits 1 when a project and check failed, was busy or ran
out of its time budget (run it again, or with `--pair-seconds 0`), or when
`SECURITY_FINDING_STATES_ENABLED` is off. `--arm` works only with
`--dry-run` over every project; with `--project` or without `--dry-run` the
script stops with a usage error (exit 2).

To stop the beat, before or after arming, set
`SCA_VERDICT_CUTOVER_ENABLED=false` in `.env` (Helm:
`env.scaVerdictCutover=false`) and create the containers again
(`docker-compose stop`, `docker-compose rm -f`, `docker-compose up -d`;
docker-compose 1.29 cannot recreate a container in place). Either way the
move has to be finished before you upgrade to 0.31.0 (below).

### Watch the move

**/admin/health** shows the
[vulnerability verdicts panel](../admin-guide/disk-and-health.md#sca-verdict-cutover-panel):
the projects and checks by state, whether and by whom the beat was armed,
the projects that need their default branch set, the ones that keep running
out of time, and the last daily consistency check. The same data is in the
admin status:

<!-- docs-uat: id=upgrade-sca-cutover-status-api kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
```
GET /v1/admin/sca-verdict-cutover
```

`--check` lists the projects and checks still left and why, and exits 1
while any is:

<!-- docs-uat: id=upgrade-sca-cutover-check kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

A project with no scan of its default branch (`no_baseline_scan`) or only
old ones (`stale_baseline_scan`) stays until its default branch is set and
scanned. The project's Overview tells its members so.

On 0.30.x a project and check could be moved back to the scan findings with
`python -m scripts.sca_verdict_reverse_sync` (turn the beat off first, or it
moves the check again at its next run); 0.31.0 removes it
([No way back](#sca-verdict-reverse-sync)).

### 0.30.1 is a required stop {#sca-verdict-cutover-required}

0.31.0 removes the verdict columns of the scan findings.
Its migration stops while any project and check, archived projects
included, is neither moved nor finalized, or while a two-person request
still names a scan finding, and its `upgrade.sh` and Helm upgrade run
`--check` against the installation first and stop while it exits 1
([Upgrading to 0.31.0](#sca-verdict-contract)). 0.30.0 alone is not enough: upgrade to 0.30.1, let the
move and the finalize finish, and continue only when `--check` prints
`pairs_left: 0` and `approvals_left_finding_id: 0` and exits 0. Do not skip
0.30.1, even in a single `upgrade.sh` run over several versions. 0.30.2
contains all of 0.30.1 and can take its place.

Projects and checks that nothing can move are finalized: 0.30.1 adds
`python -m scripts.sca_verdict_cutover --finalize`, which moves their
verdicts without a first resolution or a deadline, and the armed beat
finalizes one left in the same state for `SCA_VERDICT_FINALIZE_AFTER_DAYS`
(30 days by default). A finalized project and check counts as moved, so
`upload_only`, `no_baseline_scan` and `stale_baseline_scan` no longer hold
the upgrade back. A run or `--finalize` also moves the two-person requests.
To finish sooner than the beat's wait, run `--finalize` once after the
preview. See
[Finalized checks](#sca-verdict-finalize).

**Air-gapped installations.** Build an [offline bundle](../admin-guide/offline-install.md)
of 0.30.2 and upgrade to it. There, run the preview, the move and then
`--finalize` for what the move refuses, until `--check` exits 0, before you bring
the bundle of 0.31.0 across. The move reads only
the database, so it needs no network access. `upgrade.sh` pulls images, so the
host needs a registry it can reach that holds them.

<span id="after-upgrading-past-a-container-scan-identity-fix"></span>

## After upgrading past a container-scan identity fix (v0.21.0) {#container-scan-identity}

Container scans used to record every package in every image as an Alpine package — `pkg:apk/{name}@{version}`, package type `apk` — regardless of what the image actually contained. A Rocky image's rpms, a Debian image's debs and a pip package inside a Python image were all inventoried under the wrong ecosystem. Findings were never lost, so the counts were right and only the identity was wrong.

Scans now record the ecosystem the scanner reports. Two consequences, both limited to deployments that scanned rpm or deb based images:

- **Existing rows are not rewritten.** A past scan keeps the identity it was stored with; that is what the scan saw at the time. Re-scan the image to get a corrected inventory.
- **A re-scan resets that project's vulnerability triage.** The first-detected clock and any analyst verdict (accepted, false positive, …) are keyed on the component, and the corrected package is a different component. Findings on a re-scanned rpm or deb image come back as new, and verdicts have to be entered again.

Deployments that only ever scanned Alpine images are unaffected — those values were already correct.

## Package identities after the upgrade {#package-identity-backfill}

An `sca` or `container` finding is identified by its package and
vulnerability. From this release the package is read the same way for SARIF
uploads and for the portal's own scans: an rpm `epoch` qualifier stays in the
version (`pkg:rpm/rocky/openssl@1:3.0.7-24.el9`), and a `/`, `@` or `%`
inside a name, namespace or version is percent-encoded, so two different
packages never share an identity. A purl that holds a URL with a user name
or token (`git+https://user:token@host/...`) is read without that part: its
path is read again, decoded, without the user name and token. Two such purls
that differ only in how their parts were encoded can then share one
identity, which is accepted to keep credentials out of the findings.
Findings stored before the upgrade are moved to the new form, so a package
that an upload and a scan both report stays one finding, and no finding
reappears as new or fixed because of the change. Only findings of rpm packages with an epoch, and of the rare packages
whose names hold those characters, change.

The task `trustedoss.sca_identity_backfill` does this every 15 minutes on
`worker-security-check`, with no step needed from you. It also links the scan
findings that a scan could not link at the time (when an upload of the same
project and check held the judgment lock for too long). Once nothing is left,
a pass is two short database reads. Each project and check moves in one
transaction under its [judgment lock](../admin-guide/security-check-uploads.md#findings-workflow-lock); an upload of
that check moves it first when the task has not reached it yet. A scan whose
findings need a finding that does not exist yet is linked again by the link
task after that transaction, so an upload never relinks whole scans while it
holds the lock.

An uploaded finding is moved using the purl its latest upload sent, which the
portal keeps with the finding. When that purl was too large to keep, the
finding keeps its old identity (`no_raw_input` in the task's log). If it is
an rpm package with an epoch, the next upload of it then creates a new
finding and the old one is resolved as no longer seen.
Snapshot findings that a scan has to link to a new finding are unlinked until
the link task (or, if it never runs, the next pass of this task) links them.

When an upload's finding and a scan's finding turn out to be the same
package, they become one finding. The upload's finding keeps its id, status,
assignment, exceptions, approvals and audit history; the scan's findings are
linked to it and the other row is removed. Every changed and merged finding is
recorded in the audit log with the reason `fingerprint_recompute` (up to 500
rows per project and check, then a count in a summary row). If both findings
already carry a status or a decision (two uploads that wrote one rpm package
as `bash@5.1?epoch=1` and as `bash@1:5.1`, for example), neither is removed:
both keep their identity, the rest of the project and check moves, and the
conflict is recorded once in the audit log and the log
(`sca_identity_backfill.merge_conflict`). The next upload of that package
meets the finding already in the new form, and the older finding (the one the
upload had judged before) is resolved automatically as no longer seen, with
its status and history kept.
The check below counts a conflict as open while both findings exist. If
this happens, report it as an issue to the BomLens Portal project.

To run the work at once, or to see whether anything is left (exit status 1
while a project and check is not moved, a scan finding is not linked or a
conflict is open):

<!-- docs-uat: id=sca-identity-backfill-script kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
# Docker Compose
docker-compose exec backend python -m scripts.sca_identity_backfill
docker-compose exec backend python -m scripts.sca_identity_backfill --check
# Helm
kubectl exec deploy/<release>-trustedoss-backend -- python -m scripts.sca_identity_backfill --check
```

## Moving the vulnerability verdicts: what 0.31.0 removes {#sca-verdict-cutover-removal}

The status, analysis, assignee, ticket and first detection of a project's
`sca` and `container` vulnerabilities are kept on the one finding that each
scan's findings are linked to. Until 0.30.x they were kept on the findings of
each scan until the check was moved there (the cutover of 0.30.0) or
finalized (0.30.1). 0.31.0 removes those columns from the scan findings
(migration 0117), and with them the move: the beat
`trustedoss.sca_verdict_cutover`, the arming preview, `--finalize`, the
reverse sync script, and the settings `SCA_VERDICT_CUTOVER_ENABLED` and
`SCA_VERDICT_FINALIZE_AFTER_DAYS`. The upgrade to 0.31.0 checks that every
project and check was moved or finalized first
([Upgrading to 0.31.0](./upgrade.md#sca-verdict-contract)).

A project and check seen for the first time, such as a new project's first
scan or an old project's first container scan, starts finalized
(`new_pair`) when its first scan saves its findings. Its first default
branch scan then opens what it reports and starts the deadline
([Finalized checks](#sca-verdict-finalize)).

What the scan findings held when 0.31.0 removed the columns is kept in the
table `vulnerability_finding_verdict_archive`, one row per scan finding
whose status was not `new` or that had an analysis, assignee, deadline or
ticket: the scan finding, its scan and project, the finding it is linked to,
and every removed column. The move's audit entries list at most twenty
differing verdicts per finding and leave out the analysis source and the
VEX provenance; the table has them all. Nothing in the portal reads it; it
is there for an audit. A project's deletion removes its rows, and a deleted
user's name is cleared there as everywhere else.

`bomlens_portal_sca_verdict_pairs`, the admin status and the project page
still read where each project and check stands. Every one with a scan reads
`cut_over`; one also finalized is counted under `finalized` by the state it
was finalized for.

The only mode left of the script is `--check`, which an upgrade runs (see
the upgrade guide). On 0.31.0 it exits 0, since the columns are gone:

<!-- docs-uat: id=sca-verdict-contract-check kind=shell ctx=host tier=manual waiver=operator-step-with-release-placeholder -->
```bash
docker-compose exec backend python -m scripts.sca_verdict_cutover --check
```

The task `trustedoss.sca_verdict_consistency` checks every day at 03:25 UTC
that each verdict is kept in one place. The kinds of defect are listed with
the `bomlens_portal_sca_verdict_consistency_defects` metric in
[Scraping metrics](../admin-guide/disk-and-health.md#metrics). When it finds a defect,
every super admin gets a notification with the number of defects and of
projects and checks, on each day it finds some. The admin status lists them
by project:

<!-- docs-uat: id=sca-verdict-cutover-status kind=api auth=admin url=/v1/admin/sca-verdict-cutover expect=status:200 tier=nightly -->
```
GET /v1/admin/sca-verdict-cutover
```

The vulnerability list of a project's current scan shows the default
branch's automatic resolution only when that scan is a default branch scan.
When the newest scan is a pull request scan or an uploaded archive, the list
shows the persons' verdicts, as for a past scan.

### Finalized checks {#sca-verdict-finalize}

A finalized project and check (by `--finalize` or the beat on 0.30.1, or a
new one, `new_pair`) has its verdicts on the finding layer like a moved one,
without what the move added:

- **No first resolution.** Nothing was opened or resolved from the default
  branch scans, so a finding that had no status keeps none, the same as a
  finding only a pull request scan reported. The vulnerability list, the
  finding drawer, the CSV export and the build gate show the person's
  verdict, or `new` where nobody decided. A person's `fixed` reads as open
  on scans that are not default branch scans, such as pull request scans.
- **No deadline.** No remediation deadline started, so these findings are
  not in the overdue counts or the deadline alerts, and the drawer shows no
  deadline. The vulnerability list of a scan that is not a default branch
  scan shows the deadline the first detection and the committed date give,
  as for a past scan.

The next default branch scan of a finalized check is judged as any moved
check's: it opens what it reports, with the person's verdict where there is
one, and starts the deadline; the scans after it resolve what they no longer
report. A check whose project has no default branch scan stays finalized
until it has one: set the project's default branch to the branch its scans
name, or scan the repository from git.

### No way back {#sca-verdict-reverse-sync}

0.30.x could move a project and check back to the scan findings
(`python -m scripts.sca_verdict_reverse_sync`). 0.31.0 removed the columns
that held them, and the script with them. To go back to a state before the
move, restore a backup taken before it on the release it was taken with
([After a restore](../admin-guide/security-check-uploads.md#after-a-restore)).

## Common issues

### `KeyError: 'ContainerConfig'`

docker-compose 1.29 raises this when it recreates a container on Docker Engine 26 or later. The wrapper up to 0.23.1 stops there, with some services on the old version. Check out the new release and run `bash scripts/upgrade.sh` again. When you run `docker-compose up -d` by hand after changing the configuration, run `docker-compose stop` and `docker-compose rm -f` first.

### `alembic upgrade head` fails with a constraint violation

Usually a real data issue: a NOT-NULL column was added but a row predates the default value. Restore the backup, inspect the offending rows, and report the migration in the issue tracker.

### Health probe times out after 60 seconds

The pull may have brought down a service that needs a longer warm-up (e.g. worker after a JRE upgrade). Tail the logs:

<!-- docs-uat: id=upgrade-tail-logs kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose -f docker-compose.yml logs --tail=200 backend worker-scan worker-build worker-default worker-engine worker-security-check
```

If the backend is up but the worker is not, scans will queue but never run. With the default engine the scans run in `worker-engine`. Restart the workers manually:

<!-- docs-uat: id=upgrade-restart-workers kind=shell ctx=host tier=manual waiver=operator-step-on-a-production-stack -->
```bash
docker-compose -f docker-compose.yml restart worker-scan worker-build worker-default worker-engine worker-security-check beat
```

### Image pull rejected (403 / 401)

Your registry credentials expired. Re-authenticate:

<!-- docs-uat: id=upgrade-registry-login kind=shell ctx=host tier=manual waiver=registry-credentials-placeholder -->
```bash
docker login <your-registry>
```

Then re-run `bash scripts/upgrade.sh`.

## See also

- [Backup & restore](../admin-guide/backup-and-restore.md)
- [System health dashboard](../admin-guide/disk-and-health.md)
- [Release notes](https://github.com/bomlens/bomlens-portal/releases)
