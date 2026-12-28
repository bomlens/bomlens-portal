#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - point-in-time backup.
#
# Output: backups/YYYY-MM-DD-HHMMSS/
#   - postgres.sql.gz       (pg_dump --clean --if-exists | gzip)
#   - workspace.tar.gz      (tar.gz of the scan workspace, read through the
#                            backend container from whatever compose mounts at
#                            /workspace: the `workspace` volume, or a host
#                            directory an override file mounts there)
#   - security-checks.tar.gz (cleaned copies of uploaded security check
#                            documents; incoming/ is never included)
#   - manifest.json         (timestamp, release, alembic head, db size, workspace path,
#                            has_workspace: false when the backend was not
#                            running and only the DB was captured)
#
# Retention: backups older than ${BACKUP_RETENTION_DAYS:-7} days are removed
# at the end (skipped if --no-prune is passed).

set -euo pipefail

# The dump holds every credential the portal stores, and a scan still running
# has its clone token in the workspace. Nothing this writes is for anyone but
# the owner.
umask 077

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

GREEN='\033[0;32m'
RED='\033[0;31m'
BOLD='\033[1m'
RESET='\033[0m'

ok()    { printf "${GREEN}✓${RESET} %s\n" "$1"; }
warn()  { printf "${RED}WARNING:${RESET} %s\n" "$1" >&2; }
fail()  { printf "${RED}✗${RESET} %s\n" "$1" >&2; exit 1; }
title() { printf "\n${BOLD}%s${RESET}\n" "$1"; }

PRUNE=1
for arg in "$@"; do
  case "$arg" in
    --no-prune) PRUNE=0 ;;
  esac
done

command -v docker-compose >/dev/null 2>&1 || fail "docker-compose (V1) is required."

[[ -f .env ]] || fail ".env not found — run scripts/install.sh first."
# shellcheck disable=SC1091
set -a; . ./.env; set +a

# The same compose files upgrade.sh uses: COMPOSE_FILE, or docker-compose.yml
# plus docker-compose.override.yml when there is one.
# shellcheck source=scripts/lib/compose_args.sh
source "$ROOT_DIR/scripts/lib/compose_args.sh"
compose_args_from_env
dc() { docker-compose "${COMPOSE_ARGS[@]}" "$@"; }

stamp=$(date +%Y-%m-%d-%H%M%S)
# Allow Celery / programmatic callers to pin the destination via BACKUP_DIR.
# When unset we fall back to the legacy behaviour (`backups/<stamp>`).
out_dir="${BACKUP_DIR:-backups/$stamp}"
mkdir -p "$out_dir"

title "Backup → $out_dir"

# SHA-256 of a file, on either of the two names this is shipped under:
# coreutils calls it sha256sum, macOS and some BSDs ship shasum instead.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

# ---------------------------------------------------------------------------
# 1. PostgreSQL dump
# ---------------------------------------------------------------------------
dc exec -T postgres \
  pg_dump --clean --if-exists -U trustedoss trustedoss \
  | gzip > "$out_dir/postgres.sql.gz"
ok "wrote $out_dir/postgres.sql.gz ($(du -h "$out_dir/postgres.sql.gz" | cut -f1))"

# ---------------------------------------------------------------------------
# 2. Workspace tar
# ---------------------------------------------------------------------------
# Read through the backend container, not from the host: compose mounts the
# `workspace` named volume at /workspace, so WORKSPACE_HOST_PATH on the host
# named a directory nothing wrote to and every backup came out DB-only (#568).
# Going through compose finds the volume whatever the project is called, and
# a host directory an override file mounts there instead. The path inside the
# container is the container's own WORKSPACE_HOST_PATH. Run as root so files
# a scan container wrote under another user are read too. The archive keeps
# the layout it always had: one top-level directory named after the path.
# .git is left out: a scan in progress keeps its clone token in .git/config,
# and a clone's history is of no use once restored. .registry and bomlens/tmp-*
# are left out too: a scan in progress keeps copies of the engine's Maven and
# Gradle settings there, credentials included.
workspace_dir='${WORKSPACE_HOST_PATH:-/workspace}'
has_workspace=false
workspace_path=$(dc exec -T -u 0 backend \
  sh -c "if test -d \"$workspace_dir\"; then printf '%s' \"$workspace_dir\"; else echo absent; fi" 2>/dev/null) \
  || workspace_path=unreachable
case "$workspace_path" in
  /*)
    # tar exits 1 when a file changed while it was read; the archive is usable.
    tar_status=0
    dc exec -T -u 0 backend \
      sh -c 'name=$(basename "$1") && tar -C "$(dirname "$1")" --exclude=.git \
        --anchored --no-wildcards-match-slash \
        --exclude="$name/*/.registry" --exclude="$name/*/bomlens/tmp-*" \
        -czf - "$name"' tar "$workspace_path" \
      > "$out_dir/workspace.tar.gz" || tar_status=$?
    [[ $tar_status -le 1 ]] || fail "could not archive the workspace (tar exit $tar_status)"
    gzip -t "$out_dir/workspace.tar.gz" || fail "the workspace archive is incomplete"
    ok "wrote $out_dir/workspace.tar.gz ($(du -h "$out_dir/workspace.tar.gz" | cut -f1))"
    has_workspace=true
    ;;
  absent)
    workspace_path=""
    ok "no workspace in this installation yet - nothing to archive"
    ;;
  *)
    workspace_path=""
    warn "the backend is not running, so this backup is DB-only (no workspace.tar.gz). Restoring it will NOT recover scan workspaces. has_workspace=false is recorded in manifest.json."
    ;;
esac

# ---------------------------------------------------------------------------
# 2b. Security check files
# ---------------------------------------------------------------------------
# They live in a named volume, so they are read through the backend container.
# incoming/ holds unprocessed uploads that may contain secrets: never archive
# it. The same list is in services/security_check_files.py.
SECURITY_CHECK_EXCLUDES=(--exclude=./incoming --exclude=./lost+found --exclude='*.tmp')
security_check_dir='${SECURITY_CHECK_STORAGE_PATH:-/var/lib/trustedoss/security-checks}'
has_security_checks=false
state=$(dc exec -T backend \
  sh -c "if test -d \"$security_check_dir\"; then echo present; else echo absent; fi" 2>/dev/null \
  | tr -d '[:space:]') || state=unreachable
case "$state" in
  present)
    # tar exits 1 when a file changed while it was read; the archive is usable.
    tar_status=0
    dc exec -T backend \
      sh -c "tar -C \"$security_check_dir\" \"\$@\" -czf - ." tar "${SECURITY_CHECK_EXCLUDES[@]}" \
      > "$out_dir/security-checks.tar.gz" || tar_status=$?
    [[ $tar_status -le 1 ]] || fail "could not archive the security check files (tar exit $tar_status)"
    # Exit 1 can also be a broken connection to the container.
    gzip -t "$out_dir/security-checks.tar.gz" || fail "the security check archive is incomplete"
    ok "wrote $out_dir/security-checks.tar.gz ($(du -h "$out_dir/security-checks.tar.gz" | cut -f1))"
    has_security_checks=true
    ;;
  absent)
    ok "no security check storage in this installation yet - nothing to archive"
    ;;
  *)
    warn "the backend is not running, so the security check files are NOT in this backup."
    ;;
esac

# ---------------------------------------------------------------------------
# 3. Manifest
# ---------------------------------------------------------------------------
# Read from postgres, which is up whenever there is a dump: asked through the
# backend, a DB-only backup would record no schema version.
alembic_head=$(dc exec -T postgres \
  psql -U trustedoss -d trustedoss -tAc 'SELECT version_num FROM alembic_version' 2>/dev/null \
  | tr -d '\r') || alembic_head=""
# Nothing, or more than one row, is not one schema.
[[ "$alembic_head" =~ ^[0-9A-Za-z_]{1,64}$ ]] || alembic_head=unknown
# The release the backend image was built as.
portal_version=$(dc exec -T backend sh -c 'printf %s "${TRUSTEDOSS_VERSION:-}"' 2>/dev/null \
  | tr -cd '0-9A-Za-z_.+-') || portal_version=""
portal_version=${portal_version:-unknown}
db_size=$(dc exec -T postgres \
  psql -U trustedoss -d trustedoss -tAc \
  "SELECT pg_size_pretty(pg_database_size('trustedoss'));" 2>/dev/null \
  | tr -d '[:space:]' || echo "unknown")

# Checksums, in the same shape tasks/backup.py writes. A restore re-verifies
# these before it replaces anything; a manifest without them is accepted for
# compatibility but skips that check and says so in the log, and a path we
# support should not be producing a permanent warning nobody can act on.
pg_sha=$(sha256_of "$out_dir/postgres.sql.gz")
checksums="\"postgres.sql.gz\": \"$pg_sha\""
if [[ "$has_workspace" == "true" ]]; then
  checksums="$checksums,
    \"workspace.tar.gz\": \"$(sha256_of "$out_dir/workspace.tar.gz")\""
fi
if [[ "$has_security_checks" == "true" ]]; then
  checksums="$checksums,
    \"security-checks.tar.gz\": \"$(sha256_of "$out_dir/security-checks.tar.gz")\""
fi

cat > "$out_dir/manifest.json" <<JSON
{
  "timestamp": "$stamp",
  "alembic_head": "$alembic_head",
  "portal_version": "$portal_version",
  "db_size": "$db_size",
  "workspace_path": "${workspace_path:-/workspace}",
  "has_workspace": $has_workspace,
  "has_security_checks": $has_security_checks,
  "checksums": {
    $checksums
  }
}
JSON
ok "wrote $out_dir/manifest.json (alembic head = $alembic_head)"

# ---------------------------------------------------------------------------
# 4. Retention
# ---------------------------------------------------------------------------
if [[ $PRUNE -eq 1 ]]; then
  retention=${BACKUP_RETENTION_DAYS:-7}
  removed=$(find backups -mindepth 1 -maxdepth 1 -type d -mtime "+$retention" -print -exec rm -rf {} + | wc -l)
  if [[ $removed -gt 0 ]]; then
    ok "pruned $removed backup(s) older than $retention days"
  fi
fi

title "Backup complete"
printf "  %s\n" "$out_dir"
