#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - upgrade the running stack to a newer image set.
#
# Flow:
#   0.6 SCA verdict contract check: the running release's --check must pass
#       unless the schema already includes migration 0117 (0.31.0).
#   0.7 Image registry: rewrite the pre-move default ghcr.io/trustedoss to
#      ghcr.io/bomlens; check that a custom registry has the new image names.
#   1. Take a pre-upgrade backup (always — safety net).
#   1.5 .env append-only sync (no destructive edits to operator values).
#   2. (v2.3 → v2.4 ONLY) DT migration prelude — drain Celery queue, stop the
#      dtrack-api container, optionally archive its volume, comment out DT_*
#      keys in .env, append TRIVY_* defaults. Skipped on v2.x → v2.x where no
#      DT artefacts are detected.
#   3. Pull the new images defined in docker-compose.yml.
#   4. Purge removed DT task names from the broker (NACK-loop guard).
#   5. stop, rm, up -d - every container is created fresh; named volumes stay.
#   6. Run alembic upgrade head.
#   6.5 Record the latest scans as security check runs (idempotent).
#   7. Wait for /health to return 200.
#
# CLAUDE.md compliance:
#   - core rule #6 : Alembic forward-only. Rollback path = restore.sh.
#   - core rule #10: docker-compose (V1, hyphenated).

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'
YELLOW='\033[0;33m'
RED='\033[0;31m'
BOLD='\033[1m'
RESET='\033[0m'

ok()    { printf "${GREEN}✓${RESET} %s\n" "$1"; }
warn()  { printf "${YELLOW}!${RESET} %s\n" "$1"; }
fail()  { printf "${RED}✗${RESET} %s\n" "$1" >&2; exit 1; }
note()  { printf "  %s\n" "$1"; }
title() { printf "\n${BOLD}%s${RESET}\n" "$1"; }

command -v docker-compose >/dev/null 2>&1 || fail "docker-compose (V1) is required."

# ---------------------------------------------------------------------------
# 0. Compose file selection — follow the deploy's own overlay
# ---------------------------------------------------------------------------
# Every docker-compose call below used to hard-code `-f docker-compose.yml`,
# which silently DROPS whatever overlay the deployment actually runs with. An
# explicit `-f` also overrides the standard COMPOSE_FILE variable, so declaring
# the overlay the documented way had no effect here.
#
# That is not cosmetic. A read-only demo host runs `docker-compose.yml` +
# `docker-compose.demo.yml`, and the overlay is what passes DEMO_READ_ONLY into
# the backend and what caps the worker at the box's 2 CPUs. Upgrading through
# the base file alone rebuilt the stack WITHOUT the public read-only lock and
# with the 4.0 CPU default — a deploy quietly turning off a safety boundary.
#
# The selection logic itself lives in scripts/lib/compose_args.sh (#441) so
# other docker-compose callers can share it instead of re-deriving it by hand.
# shellcheck source=scripts/lib/compose_args.sh
source "$ROOT_DIR/scripts/lib/compose_args.sh"
compose_args_from_env
note "compose files: ${COMPOSE_ARGS[*]}"

# ---------------------------------------------------------------------------
# 0.5 Version guard - refuse a downgrade or a skipped major (ER15)
# ---------------------------------------------------------------------------
# Alembic is forward-only (CLAUDE.md core rule #6): there is no downgrade path,
# so pointing this script at an OLDER image set does not roll anything back. It
# starts old code against a newer schema, which fails in ways a restore is the
# only exit from. Skipping a major has the same shape one step removed, since
# the release notes for the major in between are where the manual steps live
# (the v2.3 to v2.4 prelude below is exactly such a step).
#
# The running version is read from the backend container's own image tag rather
# than from the API: /health carries no version and /v1/about needs a login,
# neither of which an unattended upgrade has. When either side cannot be
# determined this warns and continues, because refusing to upgrade over a
# parsing failure would be worse than the risk it guards.
title "Version check"

# Prints "<major> <minor> <patch>" for an X.Y.Z tag, dropping any prerelease or
# build suffix. Returns non-zero for anything that is not a version.
semver_parts() {
  local raw="${1#v}"
  raw="${raw%%-*}"
  raw="${raw%%+*}"
  case "$raw" in
    [0-9]*.[0-9]*.[0-9]*) ;;
    *) return 1 ;;
  esac
  local major minor patch
  IFS=. read -r major minor patch <<< "$raw"
  case "${major}${minor}${patch}" in
    *[!0-9]*) return 1 ;;
  esac
  printf '%s %s %s\n' "$major" "$minor" "$patch"
}

running_version=""
backend_cid="$(docker-compose "${COMPOSE_ARGS[@]}" ps -q backend 2>/dev/null || true)"
if [ -n "$backend_cid" ]; then
  running_image="$(docker inspect -f '{{.Config.Image}}' "$backend_cid" 2>/dev/null || true)"
  if [ -n "$running_image" ] && [ "${running_image##*:}" != "$running_image" ]; then
    running_version="${running_image##*:}"
  fi
fi

target_version="${IMAGE_TAG:-}"
if [ -z "$target_version" ] && [ -f .env ]; then
  target_version="$(grep -E '^IMAGE_TAG=' .env | tail -1 | cut -d= -f2- || true)"
fi

if [ -z "$running_version" ] || [ -z "$target_version" ]; then
  warn "could not determine both versions - skipping the version check."
  note "running: ${running_version:-unknown}, target: ${target_version:-unknown}"
elif ! running_parts="$(semver_parts "$running_version")" ||      ! target_parts="$(semver_parts "$target_version")"; then
  warn "one of the versions is not an X.Y.Z tag - skipping the version check."
  note "running: ${running_version}, target: ${target_version}"
else
  read -r run_major run_minor run_patch <<< "$running_parts"
  read -r tgt_major tgt_minor tgt_patch <<< "$target_parts"
  note "running ${running_version} -> target ${target_version}"

  running_num=$(( run_major * 1000000 + run_minor * 1000 + run_patch ))
  target_num=$(( tgt_major * 1000000 + tgt_minor * 1000 + tgt_patch ))

  if [ "${UPGRADE_ALLOW_VERSION_SKIP:-false}" = "true" ]; then
    warn "UPGRADE_ALLOW_VERSION_SKIP=true - version checks bypassed."
  elif [ "$target_num" -lt "$running_num" ]; then
    fail "refusing to move from ${running_version} DOWN to ${target_version}. Migrations are forward-only, so this is not a rollback; to go back, restore a backup with scripts/restore.sh. Set UPGRADE_ALLOW_VERSION_SKIP=true only if you know the schema is unchanged between the two."
  elif [ "$tgt_major" -gt "$(( run_major + 1 ))" ]; then
    fail "refusing to skip a major version (${running_version} -> ${target_version}). Upgrade one major at a time so each major's release notes and migration prelude run. Set UPGRADE_ALLOW_VERSION_SKIP=true to override."
  elif [ "$target_num" -eq "$running_num" ]; then
    note "already at ${target_version} - continuing (image digests may still differ)."
  fi
  ok "version check passed"
fi

# ---------------------------------------------------------------------------
# 0.6 SCA verdict contract check - the installation went through 0.30.1
# ---------------------------------------------------------------------------
# 0.31.0 drops the scan rows' verdict columns (migration 0117, stage 2b-17).
# That is only safe once every project and gate with findings was cut over or
# finalized on 0.30.1 and no two-person request still names a scan row. The
# migration refuses otherwise, but by then the new images are pulled and the
# containers recreated, so the check runs here first, before the backup and
# the pull, with the RUNNING release's own script:
#   python -m scripts.sca_verdict_cutover --check
# It is decided by the database's Alembic revision, not by the version tag:
# at or past the contract (0117) there is nothing to check; an empty database
# has nothing to move; anything else runs the check and stops on a non-zero
# exit. A release older than 0.30.1 has no such script, and that is a stop
# too: upgrade to 0.30.2 first. There is no bypass; the migration's own check
# would refuse the same database a few steps later.
title "SCA verdict contract check"
sca_contract_revision=117
sca_finalize_revision=116
# The way through for a release older than 0.30.1. It names that release's own
# checkout, because this script refuses such a database whatever IMAGE_TAG
# says. upgrade-uat follows it from 0.30.0 (scripts/ci/required-stop-smoke.sh).
# A variable, so tools/release-refs does not move it to the next release.
sca_stop="0.30.2"
sca_through="An installation older than 0.30.1 goes through ${sca_stop}: run 'git fetch --tags' and 'git checkout v${sca_stop}', set IMAGE_TAG=${sca_stop} in .env, and run 'bash scripts/upgrade.sh' of that checkout. That release's scripts do not read docker-compose.override.yml by themselves: if you have one and .env sets no COMPOSE_FILE, first add COMPOSE_FILE=docker-compose.yml:docker-compose.override.yml to .env. They also overwrite WORKER_CPU_LIMIT in .env, so note yours and set it again afterwards."
sca_finish="On 0.30.1 or ${sca_stop}, run 'docker-compose exec backend python -m scripts.sca_verdict_cutover --dry-run' to see what the move changes, the same command without --dry-run to move what can be moved, then with --finalize for what the move refuses, until it exits 0 with --check. Then check out this release again, set its version as IMAGE_TAG in .env, and run its scripts/upgrade.sh."
# That release's script starts the whole stack before it migrates, and migrates as
# the runtime role, so with separate roles it stops with the portal down.
# shellcheck source=scripts/lib/owner_migration.sh
source "$ROOT_DIR/scripts/lib/owner_migration.sh"
if is_role_separated; then
  sca_through="This installation has separate database roles, so the upgrade.sh of ${sca_stop} cannot finish by itself: before you run it, do the steps of https://bomlens.github.io/bomlens-portal/docs/installation/upgrade#upgrade-0-31-0-separate-roles. ${sca_through}"
fi
sca_guidance="${sca_through} ${sca_finish}"
sca_started_postgres=false
# What the stop left behind. Nothing is backed up, pulled or recreated before
# this step; the only thing it may have done is start postgres to read from.
sca_fail() {
  if [ "$sca_started_postgres" = "true" ]; then
    fail "$1 Nothing was backed up or pulled; postgres was started to read the schema and is still running."
  fi
  fail "$1 Nothing was backed up, pulled or changed."
}

sca_pg_cid="$(docker-compose "${COMPOSE_ARGS[@]}" ps -q postgres 2>/dev/null || true)"
if [ -z "$sca_pg_cid" ] || \
   [ "$(docker inspect -f '{{.State.Running}}' "$sca_pg_cid" 2>/dev/null || echo false)" != "true" ]; then
  note "postgres is not running; starting it to read the schema revision."
  sca_started_postgres=true
  docker-compose "${COMPOSE_ARGS[@]}" up -d postgres
  for _ in $(seq 1 30); do
    if docker-compose "${COMPOSE_ARGS[@]}" exec -T postgres \
         sh -c 'pg_isready -U "$POSTGRES_USER" -d "$POSTGRES_DB"' >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done
fi

sca_psql() {
  # The container's own POSTGRES_USER / POSTGRES_DB (single quotes: expanded inside).
  docker-compose "${COMPOSE_ARGS[@]}" exec -T postgres \
    sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atc "$1"' _ "$1"
}

if ! sca_has_version="$(sca_psql "SELECT to_regclass('public.alembic_version') IS NOT NULL")"; then
  sca_fail "could not read the database to check the SCA verdict contract. Start postgres and re-run. ${sca_guidance}"
fi
sca_revision=""
if [ "$sca_has_version" = "t" ]; then
  if ! sca_revision="$(sca_psql "SELECT version_num FROM alembic_version")"; then
    sca_fail "could not read the schema revision. ${sca_guidance}"
  fi
fi

if [ "$sca_has_version" != "t" ] || [ -z "$sca_revision" ]; then
  note "the database has no schema yet; nothing to check."
elif [[ "$sca_revision" =~ ^[0-9]+$ ]] && [ "$((10#$sca_revision))" -ge "$sca_contract_revision" ]; then
  ok "schema revision ${sca_revision} already includes the contract; nothing to check"
elif [[ "$sca_revision" =~ ^[0-9]+$ ]] && [ "$((10#$sca_revision))" -lt "$sca_finalize_revision" ]; then
  # Below 0116 the release has no finalize and its --check (if any) does not
  # look at the two-person requests the contract drops.
  sca_fail "schema revision ${sca_revision} is older than 0.30.1 (0116). ${sca_guidance}"
else
  note "schema revision ${sca_revision:-unknown}: checking the running release with --check"
  sca_backend_cid="$(docker-compose "${COMPOSE_ARGS[@]}" ps -q backend 2>/dev/null || true)"
  sca_status=0
  if [ -n "$sca_backend_cid" ] && \
     [ "$(docker inspect -f '{{.State.Running}}' "$sca_backend_cid" 2>/dev/null || echo false)" = "true" ]; then
    sca_output="$(docker-compose "${COMPOSE_ARGS[@]}" exec -T backend \
      python -m scripts.sca_verdict_cutover --check 2>&1)" || sca_status=$?
  elif [ -n "${running_image:-}" ] && [ -n "$running_version" ]; then
    # The stack is down: the same check, one-off, on the OLD image (the tag
    # and registry of the stopped backend, read before .env is changed).
    # This compose file has to name that same image, and it has to be on
    # this host; otherwise docker-compose would pull something else, or
    # fail, and that is not the check's answer.
    note "the backend is not running; checking with its stopped image ${running_image}"
    sca_compose_image="$(IMAGE_TAG="$running_version" IMAGE_REGISTRY="${running_image%/*}" \
      docker-compose "${COMPOSE_ARGS[@]}" config 2>/dev/null \
      | awk '/^  backend:/ {in_backend=1; next} /^  [^ ]/ {in_backend=0} in_backend && $1 == "image:" {print $2; exit}' || true)"
    if [ "$sca_compose_image" != "$running_image" ]; then
      sca_fail "the backend is not running, and this compose file names its image ${sca_compose_image:-unknown}, not the stopped backend's ${running_image}, so the old release's check cannot run from here. Start the stack on its current release with its own compose files (docker-compose up -d) and re-run. ${sca_guidance}"
    fi
    if ! docker image inspect "$running_image" >/dev/null 2>&1; then
      sca_fail "the backend is not running and its image ${running_image} is not on this host, so the old release's check cannot run. Start the stack on its current release (docker-compose up -d) and re-run. ${sca_guidance}"
    fi
    sca_output="$(IMAGE_TAG="$running_version" IMAGE_REGISTRY="${running_image%/*}" \
      docker-compose "${COMPOSE_ARGS[@]}" run --rm --no-deps -e AUTO_MIGRATE=false backend \
      python -m scripts.sca_verdict_cutover --check 2>&1)" || sca_status=$?
  else
    sca_fail "the backend is not running and its image is unknown, so the SCA verdict check cannot run. Start the stack on its current release (docker-compose up -d) and re-run. ${sca_guidance}"
  fi
  printf '%s\n' "$sca_output" | sed 's/^/  /'
  if [ "$sca_status" -ne 0 ]; then
    # Here-strings, not pipes: under pipefail an early `grep -q` exit can
    # fail the printf with SIGPIPE and read as "not found".
    if grep -q "No module named" <<<"$sca_output"; then
      sca_fail "the running release is older than 0.30.1 (it has no SCA verdict check). ${sca_guidance}"
    fi
    # The check always prints its counts. Without them the exit code is the
    # container's or docker-compose's, not the check's answer.
    if ! grep -q '^pairs_left: ' <<<"$sca_output"; then
      sca_fail "the SCA verdict check could not run (exit ${sca_status}, see the lines above), so whether the cutover is finished is unknown. Fix that and re-run. ${sca_guidance}"
    fi
    sca_fail "the SCA verdict cutover is not finished on this installation (see the lines above). ${sca_finish}"
  fi
  ok "SCA verdict contract check passed"
fi

# ---------------------------------------------------------------------------
# 0.7 Image registry - move the old default to the new one
# ---------------------------------------------------------------------------
# The project moved from ghcr.io/trustedoss to ghcr.io/bomlens, and the images
# were renamed to bomlens-portal-*. An install made before the move has the
# old default written into .env, which the append-only sync in 1.5 would never
# change. The old default is rewritten here. Any other value is the
# operator's (a private mirror, an offline bundle's registry) and stays, but
# the new image names must exist there, so that is checked before the backup
# and the pull rather than discovered halfway through.
title "Image registry"
# shellcheck source=scripts/lib/image_registry.sh
source "$ROOT_DIR/scripts/lib/image_registry.sh"
image_registry_migrate .env
effective_registry="$(image_registry_effective .env)"
if [ -n "${IMAGE_REGISTRY:-}" ]; then
  note "IMAGE_REGISTRY=${IMAGE_REGISTRY} is set in the environment and takes precedence over .env."
fi
if [ "$effective_registry" = "$IMAGE_REGISTRY_NEW_DEFAULT" ]; then
  ok "images come from ${effective_registry}"
elif [ "${UPGRADE_SKIP_REGISTRY_CHECK:-false}" = "true" ]; then
  warn "UPGRADE_SKIP_REGISTRY_CHECK=true - not checking ${effective_registry} for the new image names."
else
  check_tag="$target_version"
  if [ -z "$check_tag" ]; then
    # The compose file's own default tag. The single quotes are deliberate:
    # the pattern matches the literal ${IMAGE_TAG:-X} text.
    # shellcheck disable=SC2016
    check_tag="$(sed -n 's/.*bomlens-portal-backend:\${IMAGE_TAG:-\([^}]*\)}.*/\1/p' docker-compose.yml | head -n 1)"
  fi
  [ -n "$check_tag" ] || fail "could not work out which IMAGE_TAG to check in ${effective_registry}."
  if ! image_registry_check "$effective_registry" "$check_tag"; then
    fail "the new image names are not in ${effective_registry}. No backup was taken and nothing was pulled. Set UPGRADE_SKIP_REGISTRY_CHECK=true only if the pull can reach images this host cannot inspect."
  fi
  ok "all three images found in ${effective_registry}"
fi

# An offline install names some images by tag in .env (scripts/install.sh).
# That value wins over the digest docker-compose.yml pins, now and in every
# later release, so an install that is no longer offline should drop it.
while IFS= read -r variable; do
  value="$(grep -E "^${variable}=" .env | tail -1 | cut -d= -f2- || true)"
  if [ -n "$value" ] && [[ "$value" != *@sha256:* ]]; then
    warn "${variable}=${value} in .env replaces the digest docker-compose.yml pins. Unless this host installs from an offline bundle, remove that line."
  fi
done < <(sed -n 's/^    image: \${\([A-Z][A-Z0-9_]*_IMAGE\):-.*/\1/p' docker-compose.yml)

# ---------------------------------------------------------------------------
# 1. Pre-upgrade backup
# ---------------------------------------------------------------------------
# Mandatory while there is a live database to dump — and skipped when there is
# not. backup.sh runs `pg_dump` through `docker-compose exec postgres`, which
# exits non-zero with "service \"postgres\" is not running" against a stopped
# stack. Failing here used to be unrecoverable in the one situation that needs
# this script most: a previous deploy that died AFTER stopping the containers
# left the stack down, and the next upgrade could not get past its own backup
# step to bring it back. A stopped database also has nothing to lose, so the
# safety net protects nothing here.
title "Pre-upgrade backup"
pg_cid="$(docker-compose "${COMPOSE_ARGS[@]}" ps -q postgres 2>/dev/null || true)"
if [ -n "$pg_cid" ] && \
   [ "$(docker inspect -f '{{.State.Running}}' "$pg_cid" 2>/dev/null || echo false)" = "true" ]; then
  note "Running scripts/backup.sh — this is mandatory before pulling new images."
  # Named here so the rollback steps at the end can name it too: a scheduled
  # backup taken after the upgrade would otherwise be the newest one.
  pre_upgrade_backup="backups/$(date +%Y-%m-%d-%H%M%S)"
  BACKUP_DIR="$pre_upgrade_backup" bash "$ROOT_DIR/scripts/backup.sh"
  ok "backup complete: ${pre_upgrade_backup}"
else
  warn "postgres is not running — skipping the pre-upgrade backup."
  note "There is no live database to dump. Continuing so a stack that is"
  note "already down can be brought back up."
fi

# What the rollback steps name. After an upgrade that stopped part way, the
# running release is already the new one and the backup just taken may hold a
# partly migrated database, so the first run leaves its own answer in a file
# until an upgrade completes.
rollback_version="$running_version"
rollback_backup="${pre_upgrade_backup:-}"
upgrade_state=backups/.upgrade-in-progress
upgrade_continued=false
if [ -f "$upgrade_state" ]; then
  { read -r state_from; read -r state_target; read -r state_schema; read -r state_backup; } <"$upgrade_state" || true
  if [ "$state_from" = "$running_version" ] && [ "$state_schema" = "${sca_revision:-}" ]; then
    :  # nothing has changed since that run started, or it was rolled back
  elif [ "$state_target" != "$target_version" ]; then
    warn "an upgrade from ${state_from} to ${state_target} did not finish here. The backup from before it: ${state_backup}. The rollback steps of this run name what is running now instead."
  elif [ ! -f "${state_backup}/postgres.sql.gz" ]; then
    warn "an upgrade from ${state_from} did not finish here, and its backup ${state_backup:-(none)} is not there any more. The rollback steps of this run name the backup just taken, which may hold a partly migrated database."
  else
    note "continuing an upgrade that did not finish: the way back is ${state_from} with ${state_backup}"
    rollback_version="$state_from"
    rollback_backup="$state_backup"
    upgrade_continued=true
  fi
fi
if [ "$upgrade_continued" = false ] && [ -n "$running_version" ] && [ -n "$rollback_backup" ]; then
  printf '%s\n' "$running_version" "$target_version" "${sca_revision:-}" "$rollback_backup" >"$upgrade_state"
fi

# ---------------------------------------------------------------------------
# 1.4 Secret pre-flight
# ---------------------------------------------------------------------------
# Checked BEFORE the pull, because the backend refuses to start on a template
# SECRET_KEY outside dev and the entrypoint applies Alembic migrations first.
# Without this the stack ends up migrated and crash-looping, and the only clue
# is in `docker-compose logs`. Here it is a message on the operator's terminal
# with the stack still up. The marker list mirrors
# apps/backend/core/config.py's _PLACEHOLDER_SECRET_MARKERS, pinned by
# apps/backend/tests/unit/test_placeholder_secret_rejection.py.
title "Secret pre-flight"
if [ -f .env ]; then
  preflight_app_env="$(sed -n 's/^APP_ENV=\(.*\)$/\1/p' .env | tail -n 1)"
  preflight_secret="$(sed -n 's/^SECRET_KEY=\(.*\)$/\1/p' .env | tail -n 1)"
  if [ "${preflight_app_env:-prod}" = "dev" ]; then
    note "APP_ENV=dev, so the placeholder guard does not apply."
  elif [ -z "$preflight_secret" ]; then
    fail "SECRET_KEY is empty in .env, and the backend will not start outside dev. Generate one with 'openssl rand -hex 32'."
  elif printf '%s' "$preflight_secret" | tr '[:upper:]' '[:lower:]' \
       | grep -qE 'change|replace|placeholder|example|your-secret|your_secret|yoursecret|insecure|do-not-use|donotuse|dev-only|min-32-chars'; then
    fail "SECRET_KEY in .env is a template value, not a generated one. The backend will refuse to start. Replace it with 'openssl rand -hex 32' output and re-run."
  else
    ok "SECRET_KEY looks like generated key material"
  fi
else
  warn ".env not found, skipping the secret pre-flight."
fi

# ---------------------------------------------------------------------------
# 1.5 .env sync — append-only (W6-chore-seed B)
# ---------------------------------------------------------------------------
title "Environment sync"
# shellcheck source=scripts/lib/env_sync.sh
source "$ROOT_DIR/scripts/lib/env_sync.sh"
env_append_only_sync .env.example .env
# shellcheck source=scripts/lib/runtime_dsn.sh
source "$ROOT_DIR/scripts/lib/runtime_dsn.sh"
runtime_dsn_prepare
ok "env sync complete (existing values preserved)"

# ---------------------------------------------------------------------------
# 2. v2.3 → v2.4 migration prelude (DT removal — ADR-0001 / W6-#43d)
# ---------------------------------------------------------------------------
# v2.4.0 removes Dependency-Track. Detect a v2.3 deployment by ANY of:
#   * `DT_URL` or `DT_API_KEY` set (non-comment, non-empty) in .env
#   * a `dtrack-api` container present (running or stopped)
# When detected, run the 5-step migration prelude BEFORE we pull v2.4 images
# (an in-flight scan + a swap to a worker image that no longer knows the DT
# tasks would NACK forever; the broker drain step below catches stragglers).
# On a v2.x→v2.x upgrade (no DT trace) we skip this section entirely.
title "v2.3 → v2.4 migration check (Dependency-Track removal)"

# Detect DT_URL / DT_API_KEY set (skip lines starting with '#' or whitespace+#).
dt_env_set=0
if grep -E '^[[:space:]]*(DT_URL|DT_API_KEY)=[^[:space:]]' .env >/dev/null 2>&1; then
  dt_env_set=1
fi
# Detect a dtrack-api container (running OR stopped — `docker ps -a -q`).
dt_container=""
if command -v docker >/dev/null 2>&1; then
  dt_container=$(docker ps -a --filter "name=dtrack-api" --format "{{.Names}}" 2>/dev/null | head -1 || true)
fi

if [[ $dt_env_set -eq 1 || -n "$dt_container" ]]; then
  note "v2.3 artefacts detected — running 5-step DT removal prelude."
  if [[ $dt_env_set -eq 1 ]]; then note "  - .env: DT_URL / DT_API_KEY set"; fi
  if [[ -n "$dt_container" ]]; then note "  - container: $dt_container present"; fi

  # ── 2.1 Drain Celery queue ────────────────────────────────────────────────
  # Wait for the active-task list to be empty so an upgrade does not interrupt
  # a running scan. Best-effort: if the worker container is already stopped /
  # the celery CLI is absent we WARN and continue (the broker purge in step 4
  # cleans up whatever is left behind).
  title "Step 2.1 — Draining the Celery queue (in-flight scan protection)"
  # Allow caller to skip the wait entirely (CI / forced upgrade).
  if [[ "${UPGRADE_SKIP_DRAIN:-0}" == "1" ]]; then
    warn "UPGRADE_SKIP_DRAIN=1 — skipping queue drain"
  else
    note "Polling \`celery inspect active\` for up to 10 minutes (set UPGRADE_SKIP_DRAIN=1 to skip)."
    drained=0
    # S3: the single
    # `worker` service split into `worker-scan` and `worker-default` - poll
    # BOTH, since an in-flight task can be active on either one.
    # Up to 60 polls x 10s = 10 minutes.
    for i in $(seq 1 60); do
      active=""
      for svc in worker-scan worker-default; do
        # Empty/no-output OR `{}`-only output → no active tasks. ``|| true``
        # so a non-zero exit from inspect (broker unreachable, no workers,
        # or a pre-split .env that no longer has this service) does not
        # abort the upgrade - we re-check at the end of the loop.
        svc_active=$(docker-compose "${COMPOSE_ARGS[@]}" exec -T "$svc" \
          celery -A tasks.celery_app inspect active --timeout=5 2>/dev/null || true)
        active="${active}${svc_active}"
      done
      # `inspect active` prints "- empty -" when there are no tasks, OR an
      # `<worker>: OK` line followed by `- empty -`. Treat both empties OR an
      # absent worker (no output at all) as drained.
      if [[ -z "$active" ]] || echo "$active" | grep -qE 'empty|^[[:space:]]*-[[:space:]]+$'; then
        drained=1
        break
      fi
      note "  still active — sleeping 10s (try $i/60)"
      sleep 10
    done
    if [[ $drained -eq 1 ]]; then
      ok "Celery queue is drained"
    else
      warn "queue still has active tasks after 10 minutes."
      if [[ "${NO_PROMPT:-0}" == "1" ]]; then
        warn "non-interactive — continuing anyway (UPGRADE_SKIP_DRAIN to silence this warning)"
      else
        read -r -p "Continue anyway? [y/N] " reply
        if [[ ! "${reply:-N}" =~ ^[Yy]$ ]]; then
          fail "aborted by operator — re-run when the queue is empty, or set UPGRADE_SKIP_DRAIN=1"
        fi
      fi
    fi
  fi

  # ── 2.2 Stop & remove the dtrack-api container (volume preserved) ─────────
  title "Step 2.2 — Stopping the dtrack-api container"
  if [[ -n "$dt_container" ]]; then
    # `rm -f -s` stops then removes — the named volume `trustedoss_dt-data`
    # (or whatever was used in your overlay) is INTENTIONALLY left in place so
    # 2.3 can archive it before the operator decides whether to drop it.
    docker rm -f "$dt_container" >/dev/null 2>&1 || true
    ok "dtrack-api container removed (volume preserved for archive)"
  else
    note "no dtrack-api container present — skipping"
  fi

  # ── 2.3 Optional DT volume archive ────────────────────────────────────────
  # docker volume name varies (trustedoss_dt-data / dt-data / a docker stack
  # prefix). We probe for the well-known prefix patterns and prompt the
  # operator. Default = N (do not delete). When the operator says yes we
  # tarball it under ./backup/ and leave deletion for later.
  title "Step 2.3 — Archive the DT data volume? (no deletion — backup only)"
  dt_volume=$(docker volume ls --format '{{.Name}}' 2>/dev/null \
    | grep -E '(^|_)dt-data($|[-_])|dtrack[-_]data' | head -1 || true)
  if [[ -n "$dt_volume" ]]; then
    note "Detected DT volume: $dt_volume"
    if [[ "${NO_PROMPT:-0}" == "1" ]]; then
      do_archive=0
      warn "non-interactive — skipping DT volume archive (preserved as-is)"
    else
      read -r -p "Archive '$dt_volume' to ./backup/ ? [y/N] " reply
      reply=${reply:-N}
      [[ "$reply" =~ ^[Yy]$ ]] && do_archive=1 || do_archive=0
    fi
    if [[ $do_archive -eq 1 ]]; then
      mkdir -p backup
      archive="backup/dt-volume-$(date +%Y%m%d-%H%M%S).tar.gz"
      # Use a throw-away busybox container to tar the volume mount-point.
      if docker run --rm \
          -v "${dt_volume}":/data:ro \
          -v "$ROOT_DIR/backup":/backup \
          busybox:1.36 \
          tar -C /data -czf "/backup/$(basename "$archive")" . 2>/dev/null; then
        ok "DT volume archived → $archive"
        note "(volume is NOT deleted — \`docker volume rm $dt_volume\` when you are ready)"
      else
        warn "archive failed — DT volume is unchanged"
      fi
    else
      note "DT volume preserved as-is — drop later with \`docker volume rm $dt_volume\`"
    fi
  else
    note "no recognisable DT volume detected — skipping archive"
  fi

  # ── 2.4 Comment out DT_* keys in .env + .env.example ──────────────────────
  # forward-only: we never DELETE the operator's lines (they may want to
  # consult the values later), just prepend `# ` so v2.4 ignores them and
  # the file stays diff-friendly. Idempotent: re-running just no-ops.
  title "Step 2.4 — Commenting out DT_* keys in .env"
  python3 - <<'PYTHON'
import re
from pathlib import Path

marker = "   # removed in v2.4.0"
for path in (".env", ".env.example"):
    p = Path(path)
    if not p.exists():
        continue
    text = p.read_text()
    # Match a line starting with DT_<UPPER>=<anything>, NOT already
    # commented. Append the marker only on the first commenting (idempotent).
    def _comment(m: re.Match) -> str:
        line = m.group(0)
        if marker.strip() in line:
            return line  # already migrated, no-op
        return "# " + line + marker
    new = re.sub(r"^(DT_[A-Z_]+=.*)$", _comment, text, flags=re.M)
    if new != text:
        p.write_text(new)
        print(f"  updated: {path}")
PYTHON
  ok "DT_* keys in .env (and .env.example) are commented out"

  # ── 2.5 Reminder: what the re-match does after the upgrade ───────────────
  title "Step 2.5 — Post-upgrade reminder"
  note "After the upgrade completes, the worker downloads the Trivy DB on"
  note "first boot (1-3 minutes) and the rematch beat re-walks every"
  note "project's most-recent SBOM on its 6-hourly schedule."
  note ""
  note "The admin health page (/admin/health) shows how far it has got."
  ok "v2.3 → v2.4 prelude complete"
else
  note "no DT artefacts detected — skipping v2.3 → v2.4 prelude."
fi

# ---------------------------------------------------------------------------
# 3. Pull new images
# ---------------------------------------------------------------------------
title "Pulling new images"
docker-compose "${COMPOSE_ARGS[@]}" pull
ok "images pulled"

# ---------------------------------------------------------------------------
# 3.5 Check configuration against the NEW image, before touching containers
# ---------------------------------------------------------------------------
# Evaluates every core/config.py accessor with the new image's code and the
# current .env. Catches an env var the new version now validates more
# strictly (or reads for the first time) BEFORE "Recreating containers"
# below takes the stack down, so a failure here leaves the old containers
# running untouched, instead of a bad config surfacing mid-recreate with the
# old fleet already stopped.
title "Checking configuration against the new image"
if ! docker-compose "${COMPOSE_ARGS[@]}" run --rm --no-deps -e AUTO_MIGRATE=false backend python -m scripts.check_config; then
  fail "configuration check failed against the new image; fix the value(s) above in .env before continuing (containers have not been touched)"
fi
ok "configuration OK"
owner_migration_preflight docker-compose "${COMPOSE_ARGS[@]}" \
  || fail "the database could not be migrated (see above). Fix that in .env and run upgrade.sh again (containers have not been touched)"
# Before anything is stopped: this release's stack has a network more.
# shellcheck source=scripts/lib/build_worker.sh
source "$ROOT_DIR/scripts/lib/build_worker.sh"
check_build_network || fail "no network could be made for worker-build (see above), so nothing was stopped. Correct it and run upgrade.sh again."
check_build_override "${COMPOSE_ARGS[@]}"
# shellcheck source=scripts/lib/mounted_files.sh
source "$ROOT_DIR/scripts/lib/mounted_files.sh"
check_runtime_role docker-compose "${COMPOSE_ARGS[@]}" \
  || fail "the backend could not sign in to the database (see above; containers have not been touched). If this installation never finished, run install.sh in place of upgrade.sh."

# ---------------------------------------------------------------------------
# 4. Drain removed-task names from the broker
# ---------------------------------------------------------------------------
# v2.4.0 removes the four Dependency-Track Celery tasks (trustedoss.dt_*).
# Any of those messages still queued in Redis when the new worker starts
# would hit ``NotRegistered``, NACK under ``task_acks_late=True``, and
# redeliver indefinitely. We purge them BEFORE the new image comes up so
# the new worker boots into a clean queue. Best-effort: ``|| true`` keeps
# the upgrade going if the worker container is already stopped or celery
# CLI is not present. `celery purge` is a broker-side operation (it does not
# matter which container issues it, only that it can reach the same Redis
# broker), so any one worker service works - we use `worker-default`, the
# service these non-scan legacy tasks would route to today. NOTE: prod
# services are ``worker-scan`` / ``worker-default`` (S3,
# docker-compose.yml); dev is still the single ``celery-worker``
# (docker-compose.dev.yml, not split by S3).
title "Draining removed DT tasks from the broker"
note "Purging trustedoss.dt_{resync,health,orphan_cleaner,orphan_cleanup}"
note "(in-flight DT messages would NACK forever against the new worker)."
docker-compose "${COMPOSE_ARGS[@]}" exec -T worker-default \
  celery -A tasks.celery_app purge -f \
    --task-names=trustedoss.dt_resync,trustedoss.dt_health,trustedoss.dt_orphan_cleaner,trustedoss.dt_orphan_cleanup \
    >/dev/null 2>&1 || true
ok "broker drain complete (best-effort)"

# ---------------------------------------------------------------------------
# 4.5 Worker CPU limit — clamp to the host's online CPU count
# ---------------------------------------------------------------------------
# Same clamp install.sh applies at 2c, repeated here because an .env can reach
# this point without it: installs that predate that step, hand-written files,
# or a host that was resized down. docker-compose.yml caps worker-scan at
# `${WORKER_CPU_LIMIT:-4.0}` (S3: this env var kept its pre-split name and
# now applies specifically to worker-scan, the heavier of the two split
# services; worker-default's own `WORKER_DEFAULT_CPU_LIMIT` defaults to a
# small enough value, 1.0, that it does not need this clamp), and Compose V2
# treats a cpus limit above the host's online CPU count as a HARD error at
# `up` ("range of CPUs is from 0.01 to N") - so the stock 4.0 aborts the
# recreate below on a 2-vCPU box, midway through, with services already
# stopped.
#
# A value already in .env is the operator's and stays, unless it is more than
# the host has, which is the one case `up` refuses. It used to be rewritten to
# min(CPUs, 4) on every run, so a limit set on purpose was lost at each
# upgrade (#568).
title "Worker CPU limit"
host_cpus=$(getconf _NPROCESSORS_ONLN 2>/dev/null || nproc 2>/dev/null || echo 4)
case "$host_cpus" in ''|*[!0-9]*) host_cpus=4 ;; esac
worker_cpu_result=$(python3 - "$host_cpus" <<'PYTHON'
import re, sys
from pathlib import Path
host = int(sys.argv[1])
env = Path(".env")
text = env.read_text()
pat = r"^WORKER_CPU_LIMIT=(.*)$"
found = re.findall(pat, text, flags=re.M)
current = found[-1].strip() if found else ""
try:
    number = float(current)
except ValueError:
    number = None
if number is not None and 0 < number <= host:
    print(f"kept {current}")
    sys.exit(0)
val = str(min(host, 4))
line = f"WORKER_CPU_LIMIT={val}"
text = re.sub(pat, line, text, flags=re.M) if found else text.rstrip() + f"\n{line}\n"
env.write_text(text)
print(f"set {val} {current}")
PYTHON
)
case "$worker_cpu_result" in
  kept\ *)
    ok "WORKER_CPU_LIMIT=${worker_cpu_result#kept } kept (host has ${host_cpus} online CPU(s))"
    ;;
  *)
    read -r _ worker_cpu_limit worker_cpu_previous <<<"$worker_cpu_result"
    if [ -n "${worker_cpu_previous:-}" ]; then
      warn "WORKER_CPU_LIMIT=${worker_cpu_previous} is not a CPU count this host can give (${host_cpus} online); set to ${worker_cpu_limit}."
    fi
    ok "WORKER_CPU_LIMIT=${worker_cpu_limit} (host has ${host_cpus} online CPU(s))"
    ;;
esac

# The way back. restore.sh starts the stack with the IMAGE_TAG in .env, which
# now names this release: run as it is, the new backend's AUTO_MIGRATE would
# migrate the restored database straight back to this release's schema. So
# IMAGE_TAG goes back first, and the guide's Rollback section empties the
# schema before the restore.
print_rollback_steps() {
  note "To go back to ${rollback_version:-the release you upgraded from}, restore the pre-upgrade backup on that release:"
  note "  1. Set IMAGE_TAG=${rollback_version:-<previous-version>} in .env (it names ${target_version:-this release} now)."
  note "     restore.sh starts the stack with that tag; left as it is, this release migrates the restored database again."
  note "  2. Follow \"Rollback\" in the upgrade guide with backup=${rollback_backup:-<the backup taken before this upgrade>}."
  note "     Its checkout step matters: docker-compose.yml and IMAGE_TAG have to be of the same release."
  if [ "$upgrade_continued" = true ]; then
    note "     It was taken on $(date -r "${rollback_backup}/postgres.sql.gz" '+%Y-%m-%d %H:%M'); what was changed in the portal after that is lost."
    note "     The backup this run took is ${pre_upgrade_backup}. It fits ${rollback_version} only if the schema had not changed by then."
  fi
}

# ---------------------------------------------------------------------------
# 5. Recreate containers
# ---------------------------------------------------------------------------
title "Recreating containers"
note "The portal will be briefly unavailable (typically <30s)."
# The BomLens engine is the default scan engine: make sure its volume names and
# egress network exist before the services that use them start.
# shellcheck source=scripts/lib/engine_env.sh
source "$ROOT_DIR/scripts/lib/engine_env.sh"
engine_env_prepare
# docker-compose 1.29 cannot recreate an existing container on Docker Engine 26
# or later (KeyError: 'ContainerConfig'): `up -d` stops halfway through. Remove
# the containers first so every one is created fresh. Data lives in named
# volumes, which `rm` without -v leaves alone. Never add -v here, and never use
# `down -v`. This also clears what an interrupted earlier upgrade left behind.
docker-compose "${COMPOSE_ARGS[@]}" stop
docker-compose "${COMPOSE_ARGS[@]}" rm -f

# ---------------------------------------------------------------------------
# 6. Start and alembic upgrade head
# ---------------------------------------------------------------------------
# With one database role: `up -d`, then the migration. With separate roles the
# containers cannot migrate and the rest of the stack waits for a backend at
# HEAD, so postgres, redis and the backend start first, the migration runs as
# the owner role, and the rest follows (scripts/lib/owner_migration.sh).
#
# No new container serves before the schema is at HEAD: with AUTO_MIGRATE=true
# the backend entrypoint migrates before uvicorn starts; with
# AUTO_MIGRATE=false the backend stays `health: starting` (/health/ready is 503
# until the schema is at HEAD), Traefik routes no traffic to a container that
# is not healthy, and workers and beat wait for `backend: service_healthy`. A
# contract migration (0117) that refuses leaves the schema at 0116 and the new
# backend unhealthy; set IMAGE_TAG back to the
# previous release and `up -d` to return to it (section 0.6 is there so this
# does not happen).
title "Starting the containers and migrating the database"
if ! start_stack_and_migrate docker-compose "${COMPOSE_ARGS[@]}"; then
  print_rollback_steps
  fail "the upgrade stopped here (see above). Fix the cause and run upgrade.sh again. Backend log: docker-compose ${COMPOSE_ARGS[*]} logs backend"
fi
ok "containers running, schema is at HEAD"

# ---------------------------------------------------------------------------
# 6.5 One-off data: security check records for scans made before the upgrade
# ---------------------------------------------------------------------------
# Safe to run on every upgrade: a scan that already has its record is skipped.
# A failure does not stop the upgrade, since the portal works without them.
title "Security check records for earlier scans"
if docker-compose "${COMPOSE_ARGS[@]}" exec -T backend python -m scripts.backfill_self_scan_runs; then
  ok "records are in place"
else
  warn "could not record them. Run this once the stack is healthy:"
  note "  docker-compose ${COMPOSE_ARGS[*]} exec backend python -m scripts.backfill_self_scan_runs"
fi

# ---------------------------------------------------------------------------
# 7. Health probe
# ---------------------------------------------------------------------------
title "Post-upgrade health probe"
for _ in $(seq 1 30); do
  if docker-compose "${COMPOSE_ARGS[@]}" exec -T backend curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
    ok "backend is healthy"
    rm -f "$upgrade_state"
    title "Upgrade complete"
    note "If something looks off:"
    print_rollback_steps
    exit 0
  fi
  sleep 2
done
print_rollback_steps
fail "backend did not become healthy. Inspect: docker-compose ${COMPOSE_ARGS[*]} logs backend"
