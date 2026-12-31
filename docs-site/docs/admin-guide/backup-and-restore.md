---
id: backup-and-restore
title: Backup & restore
description: Schedule automated backups, take a manual snapshot, and restore from a known-good backup directory.
sidebar_label: Backup & restore
---

# Backup & restore

The portal ships two scripts: `scripts/backup.sh` and `scripts/restore.sh`. They cover the two artifacts that contain state — the PostgreSQL database and the workspace volume — plus a manifest that records the Alembic head at backup time.

:::note Audience
`super_admin` with `sudo` on the host. Familiarity with `pg_dump`, `tar`, and `cron`.
:::

## What is in a backup

Two directory naming formats coexist in this release:

- **CLI legacy** — `backups/YYYY-MM-DD-HHMMSS/` (used by `scripts/backup.sh` and the examples below).
- **UI / Celery** — `backups/(auto|manual)-YYYYMMDDTHHMMSSZ/` (used by `apps/backend/tasks/backup.py` and the `/admin/backup` page; the prefix marks whether the backup came from the daily Celery Beat job or an operator click). The `auto-` retention sweep that the [Trigger a backup](#trigger-a-backup) section refers to keys off this prefix.

The two formats also live in two different places on a Compose install:

| Made by | Where it is stored | Format |
|---|---|---|
| `scripts/backup.sh` (run on the host) | the `backups/` directory next to `docker-compose.yml` | CLI legacy |
| The daily Celery Beat job and the `/admin/backup` page | the `backups-data` named volume, mounted at `/opt/trustedoss/backups` in the containers | UI / Celery |

The host's `backups/` directory does not contain the daily or UI backups. To copy those off the host, take them out of the volume first, as described in [Off-host storage](#off-host-storage).

Both formats hold the same files (`postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`) and are interchangeable on the restore side; the restore script (and the UI restore endpoint) accept either.

```
backups/2026-05-09-030000/
├── postgres.sql.gz     # pg_dump --clean --if-exists | gzip
├── workspace.tar.gz    # the scan workspace (/workspace in the containers)
├── security-checks.tar.gz  # cleaned copies of uploaded security checks
└── manifest.json       # timestamp, release, alembic head, db size, workspace path
```

- **`postgres.sql.gz`** — full logical dump with `--clean --if-exists`. Re-applying it drops + recreates objects, then re-inserts data.
- **`workspace.tar.gz`**: the scan workspace, which compose mounts at `/workspace`. That is the `workspace` named volume, which an override file can [point at a host directory](./disk-and-health.md#workspace-host-directory). `.git` directories are left out: a scan that is still running keeps its clone token in `.git/config`. The copies of the engine's Maven and Gradle settings files that a running scan keeps are left out too. `backup.sh` reads it through the backend container, so it needs the backend running; without it the backup is DB-only and the manifest says `has_workspace: false`. The archive holds one top-level directory, `workspace/`. Contains the per-scan source clones (`<scan_id>/source/`), the scancode license-detection output (`<scan_id>/scancode/scancode.json`), the cdxgen SBOM cache (`<scan_id>/cdxgen/`), and the signed SBOM and signature of each project's latest signed scan (`sbom-signatures/`).
- **`security-checks.tar.gz`**: the cleaned copies of [security check uploads](./security-check-uploads.md). The `incoming/` directory (uploads not processed yet, which can contain secrets) is never included. Backups started from the UI or the daily job run on `worker-security-check`.
- **`manifest.json`**: `timestamp`, `portal_version` (the release that made the backup, recorded from 0.32.0), `alembic_head` (the database schema), `db_size`, `workspace_path`, `has_workspace`, `has_security_checks`, and a SHA-256 checksum for each file. The restore script checks the files against the checksums before it changes anything, [refuses a schema newer than its own](#backup-from-a-newer-release), and compares `alembic_head` with the live state afterwards.

`backup.sh` writes its files readable by the owner only (mode `0600`, directories `0700`), since the dump holds every credential the portal stores.

The portal does **not** back up `.env` (it contains secrets — store it via your existing secret-management tooling) and does **not** back up Traefik's ACME state (Let's Encrypt re-issues certificates within minutes).

## Recovery objectives (RPO/RTO) {#recovery-objectives}

**RPO (Recovery Point Objective).** This release ships periodic logical backup only, with no WAL archiving and no point-in-time recovery (PITR), so RPO is bounded by backup cadence, not continuous replication:

- Out of the box, the only backup that runs without extra configuration is the Celery Beat daily job (00:00 UTC). Worst case, that puts RPO at just under 24 hours: the moment right before the next scheduled backup.
- Add the [cron recipe](#schedule-automated-backups) at whatever interval your write volume and `pg_dump` duration tolerate, and RPO tightens to that interval (e.g. hourly cron → RPO ≤ 1 hour).

**Why not PITR.** Continuous WAL archiving would push RPO toward zero, but it is new infrastructure (an archive target, its own retention policy, a different restore procedure) beyond what a logical-dump backup needs, and a new data store needs an explicit, documented reason. Nothing on record calls for that yet: a `cron`-driven `backup.sh` at whatever interval an operator chooses already gets arbitrarily close to zero RPO for light write volumes, and no requirement tighter than that has come up. Treat this as the current, deliberate trade-off rather than a gap, to revisit if an actual deployment needs an RPO tighter than "however often `backup.sh` can run without eating too much of its window."

**RTO (Recovery Time Objective).** Measured end to end on a docker-compose dev stack (12-core / 18 GB host), seeded with `python -m scripts.seed_demo` (10 projects, ~12 MB database):

| Step | Measured |
|---|---|
| `scripts/backup.sh` (DB-only; this run had no workspace to tar) | 2s (36 KB compressed dump) |
| `scripts/restore.sh --confirm` (stop app containers → restore DB → `up -d` full stack → health check) | 33s |
| Backend healthy and serving again | +3s |

Restoring this demo-scale database and bringing the full stack back up took **~36 seconds** end to end (33 seconds for the restore and 3 for the backend to answer). That is a measured lower bound for the restore *procedure* itself: at this data size, container stop/start overhead dominates. `pg_dump`/`pg_restore` time grows with actual database size, so a production install with a multi-GB `postgres.sql.gz` will take proportionally longer to restore than this number suggests.

The [disaster-recovery runbook](#disaster-recovery-runbook) below adds host provisioning, DNS, and off-host download time on top of this restore step. Those depend on the operator's own infrastructure, and are not something this repository can measure generically; size them against your own provisioning and network-transfer times rather than treating any single figure as a guarantee.

## Take a manual backup

The scripts use the same compose files as `docker-compose` with no `-f`: `docker-compose.yml`, plus `docker-compose.override.yml` when it exists (where [a private CA](./private-ca.md) is mounted). If `.env` or the shell sets `COMPOSE_FILE`, they use those files instead.

<!-- docs-uat: id=backup-manual kind=shell ctx=host tier=nightly waiver=backup-restore-roundtrip-executed-by-install-uat -->
```bash
bash scripts/backup.sh
```

Output:

```text
Backup → backups/2026-05-09-030000

✓ wrote backups/2026-05-09-030000/postgres.sql.gz (12M)
✓ wrote backups/2026-05-09-030000/workspace.tar.gz (840M)
✓ wrote backups/2026-05-09-030000/manifest.json (alembic head = 0145)

Backup complete
  backups/2026-05-09-030000
```

The script prunes backups older than `BACKUP_RETENTION_DAYS` (default 7) at the end. Pass `--no-prune` to skip pruning.

## Manual backup with the admin UI

For operators who prefer the browser, `/admin/backup` exposes the same backup and restore flows without dropping to a shell.

![Admin backup page on a fresh install: the page header carries the actions, and an empty state stands in for the list until the first backup arrives](/img/screenshots/admin-backup-list.png)

The page header carries the actions: **Refresh**, **Upload and restore…**, and the primary **Run manual backup now** at the right. The list renders six columns: **Name**, **Kind**, **Created**, **Size**, **DB revision** and **Actions**. On a fresh install an empty state (*"No backups yet"*) takes the place of the table; run a manual backup or wait for the nightly auto job.

### Trigger a backup

1. Open `/admin/backup` (Admin sidebar → **Backup**).
2. Click **Run manual backup now**. The button is `super_admin`-only.
3. The portal queues a Celery task and shows the toast *"Manual backup queued."* The page has no progress bar and no status column. Click **Refresh** until the new row appears.
4. When the run is done, the row has a **Download** button in the **Actions** column.

![Admin backup — toast confirmation right after manual trigger](/img/screenshots/admin-backup-trigger-toast.png)

Each row shows the name, the kind (**Auto** for backups made by Celery Beat, **Manual** for the others), the creation time, the size, the database revision, and the **Download**, **Restore** and **Delete** actions. Auto backups are subject to the **7-day automatic retention** policy and are pruned in chronological order; the **Auto** label carries a tooltip that says so. A backup that did not finish (no `manifest.json`, which a run writes last) carries an **Incomplete** badge and cannot be restored. A backup that is still running shows the same badge until it finishes. Manual backups have no automatic retention and are deleted only when you click **Delete**.

The result of each run is in the audit log: `backup.completed`, `backup.failed`, `backup.restored` and `backup.restore_failed`.

### Schedule via Celery Beat

Daily backups at **00:00 UTC** are scheduled by default in `apps/backend/tasks/backup.py` and require no additional configuration. The schedule is always-on in this release — there is no env toggle to disable it (a `BACKUP_DAILY_ENABLED` switch is on the roadmap). If you prefer a host-side scheduler instead of Celery Beat, treat the auto-backups as a safety net and add the cron / systemd recipes below; the workflows are independent.

Super admins are [notified](./alerting.md#operator-alerts) when the automatic
backup failed or is overdue, and again when one has finished.

### Upload + restore from the UI

**Upload and restore…** accepts a previously downloaded `.tar.gz` archive (the download of a backup from this page, or a tar of one backup directory made by hand). `scripts/backup.sh` writes a directory, not an archive, so pack it first with its directory name at the top: `tar -C backups -czf backup.tar.gz 2026-05-09-030000`. The archive must hold exactly one top-level directory with `postgres.sql.gz` and `manifest.json` in it.

1. Click **Upload and restore…** in the page header and select the archive. The limits are 10 GB for the uploaded file, 5 GiB for any single file inside it, and 50 GiB for everything once unpacked. Check the unpacked size before you upload: a workspace archive over a limit fails after the database has been restored. Restore larger backups with `scripts/restore.sh` on Compose, which applies none of these limits. A confirmation dialog opens.
2. Read the warning in the dialog carefully. The restore overwrites the live database and workspace. The dialog also names the file you picked.
3. Type the word **`restore`** (lower case, exact match) into the confirmation field. The red **Restore** button stays disabled until the typing-gate matches.
4. Click **Restore**. **Cancel**, the close button or Escape closes the dialog without uploading anything.

![Restore confirmation dialog with the warning and a disabled Restore button (typing-gated to enable)](/img/screenshots/admin-backup-restore-modal.png)

Once the typing-gate matches, the destructive **Restore** button enables. The screenshot below captures the moment the gate unlocks — the typed `restore` token, the visible warning panel, and the now-actionable button:

![Admin backup — typing-gate satisfied, Restore button enabled](/img/screenshots/admin-backup-restore-typing-gate-enabled.png)

The frontend submits the form with an explicit `X-Confirm-Restore: yes` header alongside the typed confirmation; the backend validates **both** the header and the `super_admin` role before queuing the restore task. Missing or mismatched headers return **HTTP 412 (Precondition Failed)** with a problem document carrying `type=urn:trustedoss:problem:restore_confirmation_required` and `title="Restore confirmation header missing"`. The 412 status matches RFC 9110 §15.5.13 — the request shape is well-formed; what is missing is the destructive-restore precondition. The double-gate is deliberate — restore is destructive and irreversible.

The database is restored in one transaction that stops at the first error, and the workspace is replaced only after it succeeds. A damaged dump, a dump that was cut short, or an SQL error ends the restore as failed, and the database and the workspace stay as they were. The reason is in the audit log (`backup.restore_failed`).

A backup [from a newer release](#backup-from-a-newer-release) is refused on upload, and nothing is restored. For a backup that does not record its release, the queued message says so.

An installation with [separate database roles](./hardening.md) cannot restore from this screen. The portal runs as a role that does not own the tables, so the restore is refused before anything changes, and the reason names the script to use. Restore with [`scripts/restore.sh`](#restore-from-a-backup), which connects as the owner. A file that this screen or the daily job made holds no privileges, so the script gives the runtime role back the ones the database had before the restore. It does so in the restore's own transaction, so an interrupted restore can be run again. On a database without those privileges there are none to give back, and the script stops before it changes anything. In that case set `IMAGE_TAG` to the release the backup was made on, empty the schema as under [Rollback](../installation/upgrade.md#rollback), run `scripts/upgrade.sh`, then restore.

The page shows *"Restore queued."* Do not use the portal while the restore runs. The containers are not restarted. After about 30 seconds, sign in again and check the audit log for `backup.restored`. If a page shows an error once after the restore, reload it. If the backup came from an earlier schema, recreate the backend container so that it migrates the database forward: `docker-compose stop backend`, `docker-compose rm -f backend`, `docker-compose up -d`.

## Schedule automated backups

`cron` is the simplest path:

<!-- docs-uat: id=backup-cron-schedule kind=shell ctx=host tier=nightly waiver=host-cron-scheduler-config -->
```bash
sudo crontab -e
# Minute Hour DoM Month DoW Command
PATH=/usr/local/bin:/usr/bin:/bin
0 3 * * *  cd /opt/trustedoss-portal && bash scripts/backup.sh >> /var/log/trustedoss-backup.log 2>&1
```

This runs at 03:00 host-local time daily. Adjust the hour to a quiet window for your stack. The `PATH` line is there because cron's default `PATH` does not include `/usr/local/bin`, where `docker-compose` is usually installed. Replace `/opt/trustedoss-portal` with the directory you cloned the repository into.

For a managed scheduler (systemd timer), see the [systemd recipe](#systemd-timer-recipe) below.

## Backups on a Helm install {#helm}

The scripts in this guide drive `docker-compose` and do not apply to a
Kubernetes install. On Helm, the daily Celery Beat backup and the
`/admin/backup` page are the backup path, and the chart provides the storage
they write to.

**Where backups land.** The chart provisions a PVC named
`<release>-trustedoss-backups` and mounts it at `/opt/trustedoss/backups`
(`backups.mountPath`), with `BACKUPS_ROOT` pointing there. It is mounted on:

- the backend, which lists, downloads and deletes backups and stages an
  uploaded archive for restore;
- the security check worker (`worker-security-check`), which runs the backup
  and restore tasks.

All of these pods must see the same files, so on a multi-node cluster the PVC
must be `ReadWriteMany`, as for the scan workspace. Unless you set them,
`backups.persistence.accessMode` and `backups.persistence.storageClassName`
are taken from `workspace.persistence`, so the backup store lands on the class
your workspace already uses. The install notes warn when the effective class
is the cluster default with `ReadWriteMany`.

**Restoring by upload.** On ingress-nginx the restore path has its own limit
(10 GiB, see [Upload size limits](../installation/helm.md#upload-limits)) and
the upload is streamed to the backend. The backend writes it to its temporary
directory before copying it to the backup volume, so the node needs free space
for the archive. Uploads that take longer than your load balancer's own timeout
are cut off there.

**Upgrading from a chart without the backup volume.** The upgrade adds a new
PVC, and the backend and worker pods wait until it binds. Because it inherits
the workspace's access mode and class, an install whose workspace binds gets a
backup PVC on the same class. Before upgrading, set
`backups.persistence.storageClassName` explicitly if your workspace uses
`existingClaim` (the chart cannot see that claim's class), check that the
class can provision another `backups.persistence.size` volume, or point
`backups.persistence.existingClaim` at storage you created.

**Sizing.** A backup holds a compressed database dump and a tar of the scan
workspace, so it grows with the workspace rather than the database. Seven
daily `auto-` backups are kept, plus every manual backup until you delete it.
Budget roughly (dump + workspace) x 8 and set `backups.persistence.size`
(default `50Gi`).

```yaml
backups:
  persistence:
    storageClassName: nfs-rwx   # an RWX class on your cluster
    size: 200Gi
    # or bring your own claim:
    # existingClaim: trustedoss-backups
```

**Copy backups off the cluster.** Download a backup from `/admin/backup`, or
copy the directory out of a worker pod:

<!-- docs-uat: id=backup-helm-copy-off-cluster kind=shell ctx=host tier=manual waiver=needs-live-cluster -->
```bash
POD=$(kubectl -n trustedoss get pod -l app.kubernetes.io/component=worker-security-check \
  -o jsonpath='{.items[0].metadata.name}')
kubectl -n trustedoss exec "$POD" -- ls -l /opt/trustedoss/backups
kubectl -n trustedoss cp "$POD:/opt/trustedoss/backups/auto-20260509T000000Z" \
  ./auto-20260509T000000Z
```

**Restore.** Use **Upload and restore** on `/admin/backup`. The uploaded
archive is staged on the same PVC before the worker restores it. The same
limits apply as in [Upload + restore from the UI](#upload--restore-from-the-ui):
10 GB for the file, 5 GiB per file inside it, 50 GiB unpacked. `scripts/restore.sh` drives
`docker-compose`, so there is no command-line restore for a Helm install; a
backup beyond these limits cannot be restored through the chart.

A cluster whose portal runs under [separate database roles](./hardening.md)
cannot restore from this screen. The backups hold a plain `pg_dump`, so restore
one with `psql` as the owner role, then grant the runtime role its privileges
again. On `audit_logs` grant it only `SELECT` and `INSERT`, and run
`REVOKE ALL ON FUNCTION audit_logs_scrub_pii(uuid) FROM PUBLIC`.

**Uninstall.** The chart annotates its PVC with
`helm.sh/resource-policy: keep`, so `helm uninstall` leaves the backups in
place. Delete the PVC yourself once you no longer need them, or set
`backups.persistence.keepOnUninstall: false`.

## Off-host storage

Local backups protect against database corruption but not against host loss. Move backups off-host as part of your retention policy.

First copy the daily and UI backups out of the `backups-data` volume into the host's `backups/` directory. `docker-compose cp` does not exist in Compose V1, so use `docker cp` on the backend container:

<!-- docs-uat: id=backup-copy-volume-backups kind=manual tier=manual -->
```bash
docker cp "$(docker-compose ps -q backend)":/opt/trustedoss/backups/. ./backups/
```

`scripts/backup.sh` deletes directories directly under `backups/` that are older than `BACKUP_RETENTION_DAYS` (7 by default), whatever their name, so copies taken out of the volume are removed by it too. Sync them off the host before the next `backup.sh` run, or run it with `--no-prune`.

Then sync the directory. Run both commands from the directory that holds `docker-compose.yml` (the example uses `/opt/trustedoss-portal`):

<!-- docs-uat: id=backup-offhost-s3 kind=shell ctx=host tier=nightly waiver=external-s3-credentials -->
```bash
# Example: AWS S3 nightly sync (run after backup.sh)
aws s3 sync /opt/trustedoss-portal/backups/ \
  s3://acme-trustedoss-backups/backups/ \
  --exclude "*" --include "*.sql.gz" --include "*.tar.gz" --include "*manifest.json" \
  --storage-class STANDARD_IA
```

Other targets work the same way: `rclone copy` (Backblaze B2, Wasabi, GCS), `rsync` (NFS / SSH), or your existing backup agent.

## Restore from a backup

<!-- docs-uat: id=restore-cli kind=shell ctx=host tier=nightly waiver=interactive-hardcoded-dir-roundtrip-covered-by-install-uat -->
```bash
bash scripts/restore.sh backups/2026-05-09-030000
```

You will be prompted to confirm:

```text
About to restore from backups/2026-05-09-030000
! This will:
!   - REPLACE the current database content
!   - REPLACE the scan workspace (if workspace.tar.gz present)
Continue? [y/N]
```

Type **`y`** to proceed. To skip the prompt in a script, pass `--confirm` (`bash scripts/restore.sh --confirm backups/<directory>`).

The script:

1. Checks every file against the checksums in `manifest.json` and checks that each archive reads to the end. A mismatch, a file the manifest does not list, a file the manifest records that is missing, or a damaged archive stops the restore here, before anything is stopped. So does a workspace archive with an entry that would land outside the workspace: an absolute or `..` path, a hard link, a symlink pointing outside it, or more than one top-level directory. So does a database dump that does not end with the line pg_dump writes when it finishes (`-- PostgreSQL database dump complete`), checksums or not, since a dump cut short would otherwise restore as a partial database. A backup whose manifest has no checksums (taken by an older release) is still restored, and the script says the checksum check was skipped.

   The checksums detect damage, not tampering: anyone who can write to the backup directory can rewrite `manifest.json` as well. Write access to the backup directory is the trust boundary, so keep it to the people who may restore. The same goes for an archive you upload on `/admin/backup`: a restore runs its dump with `psql`, so upload only backups you trust.

   It then compares `alembic_head` with the schema versions the backend image of `IMAGE_TAG` knows, and stops here for a [newer one](#backup-from-a-newer-release). A backup that records no schema version is restored without this comparison, and the script says so. It also says when a backup does not record its release.
2. Stops `backend`, `frontend`, `worker-scan`, `worker-default`, `worker-security-check`, `beat` (and `worker-engine`). Postgres + Redis stay up. If they cannot be stopped, the restore ends here and the database is left as it was.
3. Restores `postgres.sql.gz` into the live database in one transaction that stops at the first error (`pg_dump --clean` drops objects first). From 0.31.1 it commits only after the whole dump has been applied, so a restore that is stopped before that is rolled back too. If any statement fails, the whole restore is rolled back: the database stays as it was, the script exits non-zero, and the application containers stay stopped until you run `docker-compose up -d`.
4. Restores `workspace.tar.gz` into the workspace volume through a one-off backend container. It is extracted into a staging directory in the same volume first, set-user-ID and set-group-ID bits are cleared, and only then are the old files replaced. If the extraction fails, the workspace stays as it was and the script says the database is restored but the workspace is not; run the restore again. It also restores `security-checks.tar.gz` into the security check volume. Backups taken by older releases, whose top-level directory is named after their `WORKSPACE_HOST_PATH`, restore the same way. Uploads that were still waiting when the backup was taken have no original, so those runs end as failed and their CI jobs have to upload again. A backup without this file leaves the volume as it is.
5. Records the restore in the audit log (`backup.restored`), as a restore from the app does. If that fails, the restore still counts as done and the script prints a warning; [System health](./disk-and-health.md) may then report the automatic backup as overdue until the next one finishes.
6. Restarts the application containers.
7. Verifies the live Alembic head matches `manifest.json` and warns if not.

The containers start with the `IMAGE_TAG` in `.env`. On a newer release than the backup, the restored database is migrated to that release's schema: by the backend with `AUTO_MIGRATE=true` (the default), or by `restore.sh` with separate database roles. To go back to an earlier release, set `IMAGE_TAG` first; see [Rollback](../installation/upgrade.md#rollback).

A successful restore prints:

```text
✓ artifacts match the checksums in manifest.json
...
✓ database restored
✓ workspace restored
✓ restore recorded in the audit log
✓ application restarted
✓ alembic head matches manifest (0145)

Restore complete
```

:::warning Keep the database and the workspace together
Files in the workspace belong to rows in the database. If you start the portal with an existing workspace and an empty or older database, the cleanup that runs every 6 hours treats uploaded SBOMs (`sbom-ingest/`) whose scan is not in the database as leftovers and deletes those more than 24 hours old, usually on its first run. Preserved scan sources of projects that are not in the database are deleted too. Restore the database first, or copy the workspace before you start the workers.
:::

### Backup from a newer release

A backup whose database schema the running release does not know was made by a newer release. Restoring it would put tables under code that cannot use or migrate them, so `restore.sh` and `/admin/backup` stop before anything changes and name the schema and release of the backup:

```text
✗ this backup has database schema 0200 (release 0.40.0), which this portal does not know: its newest is 0151. Nothing was restored. Set IMAGE_TAG in .env to the release that made the backup, or a newer one, and run the restore again.
```

A newer release that did not change the schema is not refused.

## Disaster-recovery runbook

If the host is lost entirely:

1. **Provision a replacement host** with the same OS / kernel / Docker version.
2. **Install the portal** from a clone, at the release that took the backup, not a newer one. A backup made from 0.32.0 records it as `portal_version` in `manifest.json`. For an older backup, keep the `IMAGE_TAG` of the lost host with your other secrets. A newer release creates its newer schema first, and the dump cannot drop tables that the newer tables depend on, so the restore fails and rolls back. Upgrade after the restore (step 6). Use the same public URL where possible (your DNS will repoint).

   ```bash
   git clone https://github.com/bomlens/bomlens-portal.git
   cd bomlens-portal
   git checkout "v<release>" && bash scripts/install.sh
   ```

   If you do not know which release the lost host ran and `manifest.json` has no
   `portal_version`, read `alembic_head` in the
   backup's `manifest.json` and run this in the clone, before the `git checkout`.
   It prints the releases with that schema; take the newest of them. In a clone that
   is older than the backup, run `git fetch --tags` first.

   <!-- docs-uat: id=backup-find-release kind=shell ctx=host tier=manual waiver=operator-step-on-a-replacement-host -->
   ```bash
   alembic_head=0145   # alembic_head in the backup's manifest.json
   for t in $(git tag --list 'v*' --sort=version:refname); do
     head=$(git ls-tree --name-only "$t" apps/backend/alembic/versions/ |
       sed -n 's#.*/\([0-9]\{4\}\)_.*#\1#p' | sort | tail -1)
     if [ "$head" = "$alembic_head" ]; then echo "$t"; fi
   done
   ```

   Run steps 3 to 5 in this folder (`bomlens-portal`): `docker-compose` and `restore.sh` read the files there.

3. **Stop the stack** so you can swap state cleanly:

   ```bash
   docker-compose stop backend frontend worker-scan worker-engine worker-default worker-security-check beat
   ```

   Then replace the values the installer generated in `.env` with those of the lost host. They are not in the backup, so keep a copy with your other secrets:

   | Value | Without it | If you have lost it |
   |---|---|---|
   | `API_KEY_HMAC_SECRET` | Every API key stops working (`401`) and has to be issued again | Keep the new value and issue new API keys |
   | `GITHUB_APP_ENCRYPTION_KEY`, if it was set | Stored credentials (Git, registry, webhook, source match service key, MFA secrets) cannot be read | Set a new key and enter the credentials again. If you sign SBOMs, also encrypt the cosign key password under the new key and replace `COSIGN_KEY_PASSWORD_ENCRYPTED` (step 2 of [Operator key setup](../ci-integration/sbom-signature-verification.md#5-operator-key-setup)). For second factors, see below |
   | `SECRET_KEY` | Everyone has to sign in again | Keep the new value |
   | `AUDIT_HASH_KEY`, if it was set | New audit log hashes of sign-in identities no longer match the older ones | Nothing to recover; older entries stay readable |
   | The files in `secrets/cosign/` and `COSIGN_KEY_PASSWORD_ENCRYPTED`, if you sign SBOMs | New SBOMs cannot be signed with the key your verifiers have | Make a new key pair and give your verifiers the new public key |

   Without the old encryption key, a user who turned on a second factor cannot
   sign in, with a recovery code either. A super admin who can sign in uses
   [Clear second factor](./users-and-teams.md#sign-in-recovery). If none can,
   [create another super admin](./users-and-teams.md#recovering-a-deactivated-super-admin)
   under a new email address and clear the factor from that account.

   Keep the new `POSTGRES_PASSWORD`: the new database was created with it. Step 5 recreates the containers with the values you put back.

4. **Copy a backup** from off-host storage into the `backups/` folder of the clone. The example needs the AWS CLI on this host, with credentials that can read the bucket:

   ```bash
   aws s3 cp s3://acme-trustedoss-backups/backups/2026-05-09-030000 \
     backups/2026-05-09-030000 --recursive
   ```

5. **Restore:**

   ```bash
   bash scripts/restore.sh backups/2026-05-09-030000
   ```

6. **Upgrade** if you want to run a newer release than the backup's: follow the [upgrade guide](../installation/upgrade.md), which migrates the restored database forward.

7. **Sign in** as the original super-admin. Verify projects, scans, and audit log.

Step 5 (the restore itself) is the only step measured directly; see [Recovery objectives (RPO/RTO)](#recovery-objectives) above (~36 seconds at demo scale, growing with database size). Steps 1-2 (provisioning a replacement host, installing the portal) and the download in step 4 depend on your own infrastructure and network, and this repository has no basis for putting a number on them: budget those against your actual provisioning and transfer times rather than a fixed total.

## Forward-only migrations and restore

The portal does not support `alembic downgrade`. If you upgrade to a release whose migration leaves the schema in a state your **older** backup cannot consume directly, the restore script's manifest check will warn:

```text
! alembic head mismatch. expected=0145 current=0116
! Run: docker-compose -f docker-compose.yml exec backend alembic upgrade head
```

Resolution: the restored database is at the **older** head. The current container code is at the **newer** head. Two options:

1. **Roll the code back**: follow the [Rollback](../installation/upgrade.md#rollback) section of the upgrade guide, with `backup` set to this backup's directory and `<previous-version>` set to the release that made it. Do not only set `IMAGE_TAG` and run `scripts/restore.sh`: the newer release has already migrated the restored database, and a dump cannot drop tables that newer tables depend on, so the restore fails and rolls back. The Rollback section empties the schema first. With [separate database roles](./hardening.md) and a backup that holds no privileges (one the daily job or `/admin/backup` made), run `scripts/upgrade.sh` after emptying the schema and before `scripts/restore.sh`.
2. **Re-apply forward migrations** — `alembic upgrade head` on the restored database. Forward-only data migrations should re-run cleanly because they are idempotent. **Test this in a staging environment first.**

We recommend option (1) for incident recovery and option (2) only as a deliberate planned step.

## Encrypted backups

The dump is plaintext SQL. To encrypt at rest:

<!-- docs-uat: id=backup-encrypt-gpg kind=shell ctx=host tier=nightly waiver=encrypt-at-rest-variant-needs-gpg-and-shred -->
```bash
bash scripts/backup.sh
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/postgres.sql.gz
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/workspace.tar.gz
gpg --symmetric --cipher-algo AES256 \
  backups/2026-05-09-030000/security-checks.tar.gz
shred -u backups/2026-05-09-030000/{postgres.sql.gz,workspace.tar.gz,security-checks.tar.gz}
```

This applies to backups made with `scripts/backup.sh`. The daily job and the `/admin/backup` page write plaintext files into the `backups-data` volume, and nothing here encrypts them; protect the volume itself. Restoring requires decrypting first, for each file: `gpg --output backups/<directory>/postgres.sql.gz --decrypt backups/<directory>/postgres.sql.gz.gpg`, then the same for the other two files, and then the standard restore flow. Test the decrypt path quarterly.

## systemd timer recipe

If you prefer systemd timers over cron:

```ini
# /etc/systemd/system/trustedoss-backup.service
[Unit]
Description=BomLens Portal nightly backup

[Service]
Type=oneshot
WorkingDirectory=/opt/trustedoss-portal
ExecStart=/usr/bin/env bash scripts/backup.sh
StandardOutput=journal
StandardError=journal

# /etc/systemd/system/trustedoss-backup.timer
[Unit]
Description=BomLens Portal nightly backup timer

[Timer]
OnCalendar=*-*-* 03:00:00
Persistent=true

[Install]
WantedBy=timers.target
```

Enable:

<!-- docs-uat: id=backup-systemd-enable kind=shell ctx=host tier=nightly waiver=host-systemd-timer -->
```bash
sudo systemctl daemon-reload
sudo systemctl enable --now trustedoss-backup.timer
```

## Verify it worked

After running a backup:

<!-- docs-uat: id=backup-verify-dir kind=manual tier=manual -->
1. The new directory under `backups/` exists with the four expected files (`postgres.sql.gz`, `workspace.tar.gz`, `security-checks.tar.gz`, `manifest.json`).
<!-- docs-uat: id=backup-verify-manifest kind=manual tier=manual -->
2. `manifest.json` decodes as JSON and has a non-empty `alembic_head`.
<!-- docs-uat: id=backup-verify-gzip kind=manual tier=manual -->
3. `gunzip -t backups/.../postgres.sql.gz` succeeds (gzip integrity check).

After running a restore:

<!-- docs-uat: id=restore-verify-signin kind=manual tier=manual -->
1. The portal signs in cleanly with the credentials from the backup era.
<!-- docs-uat: id=restore-verify-counts kind=manual tier=manual -->
2. Project counts, scan counts, and audit-log row counts match expectations.
<!-- docs-uat: id=restore-verify-health kind=manual tier=manual -->
3. **/admin/health** is all green.

## Troubleshooting

:::info Logs to check first
- `docker-compose logs --tail=500 beat | grep daily-auto-backup` — beat scheduler fired the task on schedule?
- `docker-compose logs --tail=2000 worker-security-check | grep "backup\."`: task outcome (completed / failed / pruned / restored).
- `GET /v1/admin/backup` API: the backups on disk, newest first, and whether each is `complete`. A run that failed in `pg_dump` leaves nothing here.
:::

### `pg_dump` errors with permission denied

The script runs `pg_dump` inside the postgres container — there should be no host permission issue. Confirm `.env`'s `POSTGRES_USER` matches the live user:

<!-- docs-uat: id=backup-troubleshoot-roles kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose exec postgres \
  sh -c 'psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "\du"'
```

### Restore stops with "checksum mismatch" or "is damaged"

A file in the backup directory is not the one the backup wrote, or was cut short when it was copied. Nothing was stopped or changed. Copy the backup again from off-host storage and re-run.

### "the database restore failed and was rolled back"

`psql` hit an error, so the whole restore was undone and the database is as it was before. The errors are printed above the message. The usual cause is restoring a backup over the newer schema of a later release; follow [Rollback](../installation/upgrade.md#rollback), which empties the schema first. The application containers are stopped; `docker-compose up -d` starts them again on the unchanged database.

### "the psql of another restore still runs"

From 0.31.1, `restore.sh` checks for this. It found the `psql` container of another restore of this installation, and stopped and changed nothing. Wait for that restore to finish.

If that restore was stopped, with Ctrl+C or because its terminal closed, its `psql` rolls back and its container ends once the current statement or its wait for a lock is over. The next `restore.sh` removes a container that has ended. If the container stays, remove it with the id from the message: `docker rm -f <container id>`. Its database session can outlive the container until that statement or wait is over, and the next restore waits for it.

The check does not catch two restores started at almost the same moment. Start only one at a time.

### Restore aborts at workspace step

The database has already been restored at this point. The workspace is replaced through a one-off `backend` container, so the backend image must be on the host. Fix what the error names and re-run the restore; restoring the database again is harmless.

### "alembic head mismatch" warning

See [forward-only migrations and restore](#forward-only-migrations-and-restore).

### Backup script silently succeeds with empty workspace tarball

`tar` skips files that change during the archive. Stop the workers that write to the workspace (`worker-scan` and `worker-engine`) before the backup if your workspace churns aggressively. A stopped worker waits for the scans it runs, up to 4,200 seconds, before it exits:

<!-- docs-uat: id=backup-troubleshoot-stop-worker kind=shell ctx=host tier=nightly waiver=production-compose-worker-pause -->
```bash
docker-compose stop worker-scan worker-engine
bash scripts/backup.sh
docker-compose start worker-scan worker-engine
```

This trades a pause in scanning, which lasts until the running scans finish and the backup completes, for a consistent workspace tar.

## Roadmap

The following affordances are referenced in early docs but are **not** shipped in this release:

- `BACKUP_DAILY_ENABLED=false` env toggle to opt out of the Celery Beat daily schedule (today the schedule is always on and the host scheduler cannot replace it; use the host scheduler in addition to it).

## See also

- [Install](../installation/docker-compose.md)
- [Upgrade](../installation/upgrade.md)
- [Disk & system health](./disk-and-health.md)
- [Hardening](./hardening.md) - encrypting backups is one line item on a longer production checklist.
- [Postgres sizing and connection tuning](./postgres-tuning.md)
