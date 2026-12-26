#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - restore from a backup directory.
#
# Usage:
#   bash scripts/restore.sh backups/2026-05-08-143000
#
# Steps:
#   0. Check every artifact against the manifest's checksums, and that the
#      archives read to the end, before anything is stopped or replaced.
#   1. Stop application services (backend, frontend, the workers and beat).
#      Postgres + Redis stay up — we restore in place.
#   2. Restore PostgreSQL via pg_dump's clean-and-load output, in one
#      transaction that stops at the first error, so a dump that fails leaves
#      the database as it was.
#   3. Restore the workspace tar and the security check files (if present),
#      then record the restore in the audit log.
#   4. Restart application services.
#   5. Verify alembic head matches the manifest.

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
title() { printf "\n${BOLD}%s${RESET}\n" "$1"; }

# Marathon bundle 4 (R / M5) — accept ``--confirm`` flag to skip the
# interactive prompt. Programmatic callers (CI / install-uat workflow)
# pass ``--confirm`` instead of ``BACKUP_RESTORE_CONFIRM=yes`` so the
# intent is visible in argv (``ps`` output) rather than buried in env.
# The legacy env var is no longer honoured — operators who automated
# against it now see a WARNING (below) and fall through to the
# interactive prompt unless they pass ``--confirm``.
CONFIRM=0
BACKUP_DIR=""
for arg in "$@"; do
  case "$arg" in
    --confirm)
      CONFIRM=1
      ;;
    --help|-h)
      printf 'Usage: bash scripts/restore.sh [--confirm] <backup-dir>\n'
      exit 0
      ;;
    -*)
      fail "unknown flag: $arg (only --confirm / --help supported)"
      ;;
    *)
      [[ -z "$BACKUP_DIR" ]] || fail "more than one backup-dir given"
      BACKUP_DIR="$arg"
      ;;
  esac
done
[[ -n "$BACKUP_DIR" ]] || fail "usage: bash scripts/restore.sh [--confirm] <backup-dir>"
[[ -d "$BACKUP_DIR" ]] || fail "no such directory: $BACKUP_DIR"
[[ -f "$BACKUP_DIR/postgres.sql.gz" ]] || fail "missing $BACKUP_DIR/postgres.sql.gz"

if [[ -f "$BACKUP_DIR/security-checks.tar.gz" ]]; then
  # Read in full before any service stops or any file is removed.
  security_check_members=$(tar -tzf "$BACKUP_DIR/security-checks.tar.gz") \
    || fail "security-checks.tar.gz is damaged"
  if grep -qE '^/|(^|/)\.\.(/|$)|^(\./)?(incoming|lost\+found)(/|$)' <<<"$security_check_members"; then
    fail "security-checks.tar.gz holds entries a backup does not write"
  fi
fi

# ---------------------------------------------------------------------------
# 0. Verify the artifacts before anything is stopped
# ---------------------------------------------------------------------------
# The same rule as tasks/backup.py: a manifest with checksums must account for
# every artifact present and match it; a manifest without them (older
# backups) is accepted and the log says the check was skipped. Either way the
# archives must read to the end, since a dump cut short would otherwise be
# replayed as far as it goes. An artifact the manifest records (a checksum, or
# has_workspace / has_security_checks) must be there: restoring without it
# would leave that part of the installation as it is and still say "complete".
#
# The checksums detect damage, not tampering: whoever can write the backup
# directory can rewrite manifest.json too. Write access to that directory is
# the trust boundary.
sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}
recorded_checksums=""
if [[ -f "$BACKUP_DIR/manifest.json" ]]; then
  recorded_checksums=$(python3 - "$BACKUP_DIR/manifest.json" <<'PYTHON'
import json, re, sys
try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        manifest = json.load(fh)
except (OSError, ValueError) as exc:
    sys.exit(f"manifest.json cannot be read: {exc}")
if not isinstance(manifest, dict):
    sys.exit("manifest.json is not a JSON object")
checksums = manifest.get("checksums")
recorded = set()
if isinstance(checksums, dict):
    for name, digest in checksums.items():
        print(f"checksum {name} {digest}")
        recorded.add(name)
if manifest.get("has_workspace") is True:
    recorded.add("workspace.tar.gz")
if manifest.get("has_security_checks") is True:
    recorded.add("security-checks.tar.gz")
for name in sorted(recorded):
    print(f"recorded {name}")
# Schema and release of the backup, for the comparison below. The same rules as
# services/backup_service.py: the release is only information, so one that is
# not a release reads as not recorded.
schema = manifest.get("alembic_head")
if schema not in (None, "", "unknown"):
    if not (isinstance(schema, str) and re.fullmatch(r"[0-9A-Za-z_]{1,64}", schema)):
        sys.exit("manifest.json holds an invalid alembic_head")
    print(f"schema {schema}")
release = manifest.get("portal_version")
if isinstance(release, str) and release != "unknown" and re.fullmatch(r"[0-9A-Za-z_.+-]{1,64}", release):
    print(f"release {release}")
PYTHON
  ) || fail "$BACKUP_DIR/manifest.json is damaged"
fi
while read -r kind artifact _; do
  [[ "$kind" == "recorded" ]] || continue
  [[ -f "$BACKUP_DIR/$artifact" ]] \
    || fail "manifest.json records $artifact but it is not in $BACKUP_DIR: the backup is incomplete"
done <<<"$recorded_checksums"
backup_schema=$(awk '$1 == "schema" {print $2}' <<<"$recorded_checksums")
backup_release=$(awk '$1 == "release" {print $2}' <<<"$recorded_checksums")
recorded_checksums=$(awk '$1 == "checksum" {print $2, $3}' <<<"$recorded_checksums")
for artifact in postgres.sql.gz workspace.tar.gz security-checks.tar.gz; do
  [[ -f "$BACKUP_DIR/$artifact" ]] || continue
  if [[ -n "$recorded_checksums" ]]; then
    expected=$(awk -v n="$artifact" '$1 == n {print $2}' <<<"$recorded_checksums")
    [[ -n "$expected" ]] \
      || fail "no checksum recorded for $artifact: the manifest does not account for it, so its contents cannot be trusted"
    actual=$(sha256_of "$BACKUP_DIR/$artifact")
    [[ "$actual" == "$expected" ]] \
      || fail "checksum mismatch on $artifact: expected=$expected actual=$actual"
  fi
  gzip -t "$BACKUP_DIR/$artifact" 2>/dev/null || fail "$artifact is damaged: it does not read to the end"
done
# pg_dump ends a dump it finished with this block, and with nothing after it
# but blank lines and, from pg_dump 16.10 and 17.6, `\unrestrict <key>`:
#   --
#   -- PostgreSQL database dump complete
#   --
# A dump cut off at a line boundary (pg_dump stopped while the backup was
# taken) is still a valid gzip, and psql would end its COPY there and commit
# a partial database. The whole block is required, so a COPY row that reads
# like its middle line does not pass. Read as a stream.
gunzip -c "$BACKUP_DIR/postgres.sql.gz" | awk '
  state == 2 && ($0 == "" || $0 ~ /^\\unrestrict [A-Za-z0-9]+$/) { next }
  state == 1 && $0 == "--" { state = 2; next }
  prev == "--" && $0 == "-- PostgreSQL database dump complete" { state = 1; prev = $0; next }
  { state = 0; prev = $0 }
  END { exit state == 2 ? 0 : 1 }
' || fail "the last lines of postgres.sql.gz are not pg_dump's closing block ('-- PostgreSQL database dump complete' between two '--' lines): the dump was cut short when the backup was taken, or the file was changed after pg_dump wrote it"
if [[ -n "$recorded_checksums" ]]; then
  ok "artifacts match the checksums in manifest.json"
else
  warn "this backup records no checksums (an older backup): only checked that the archives read to the end"
fi

if [[ -f "$BACKUP_DIR/workspace.tar.gz" ]]; then
  # One top-level directory, named after the workspace path of the install
  # that wrote it (`workspace` unless that path was changed). Its contents go
  # into this install's workspace whatever the name was. It is extracted as
  # root, so every entry has to stay inside that directory: no absolute or
  # `..` names, no hard links, and no symlink that points outside it. A
  # symlink to somewhere else inside the tree is kept; source trees have them
  # (node_modules/.bin, for one), but nothing may sit below an archived
  # symlink. Read by entry type with tarfile, since the
  # `tar -tv` listing differs between tar implementations.
  python3 - "$BACKUP_DIR/workspace.tar.gz" <<'PYTHON' || exit 1
import posixpath, sys, tarfile

def refuse(reason):
    sys.exit(f"\033[0;31m✗\033[0m workspace.tar.gz {reason}")

try:
    with tarfile.open(sys.argv[1], "r:gz") as tf:
        members = tf.getmembers()
except (OSError, EOFError, tarfile.TarError) as exc:
    refuse(f"is damaged: {exc}")
def components(member):
    return [p for p in member.name.split("/") if p not in ("", ".")]

# A member below an archived symlink would be written through that link, so
# its real location is not the one its name says. tar may or may not defer
# symlinks until the end; extraction runs as root, so nothing relies on it.
symlinks = {"/".join(components(m)) for m in members if m.issym()}
tops = set()
for m in members:
    below = components(m)
    for depth in range(1, len(below)):
        if "/".join(below[:depth]) in symlinks:
            refuse(f"holds an entry below a symlink in the archive: {m.name}")
    name = m.name
    if name.startswith("/") or ".." in name.split("/"):
        refuse(f"holds an entry outside the workspace: {name}")
    parts = [p for p in name.split("/") if p not in ("", ".")]
    if not parts:
        continue
    tops.add(parts[0])
    if len(parts) > 1 and parts[1] == ".restore-staging":
        refuse(f"holds an entry with a name the restore uses: {name}")
    if m.islnk():
        refuse(f"holds a hard link, which a backup does not write: {name}")
    if m.issym():
        target = m.linkname
        resolved = posixpath.normpath(posixpath.join(posixpath.dirname("/".join(parts)), target))
        if target.startswith("/") or not (resolved == parts[0] or resolved.startswith(parts[0] + "/")):
            refuse(f"holds a symlink that points outside the workspace: {name} -> {target}")
    if not (m.isfile() or m.isdir() or m.issym()):
        refuse(f"holds a device or other special file: {name}")
if len(tops) != 1:
    refuse("does not hold a single workspace directory")
PYTHON
fi

command -v docker-compose >/dev/null 2>&1 || fail "docker-compose (V1) is required."

# Migration warning for operators still wired against the legacy env var.
if [[ -n "${BACKUP_RESTORE_CONFIRM:-}" ]]; then
  warn "BACKUP_RESTORE_CONFIRM env var is no longer honoured (Marathon bundle 4)."
  warn "Pass --confirm as an argv flag instead: bash scripts/restore.sh --confirm <dir>"
fi

[[ -f .env ]] || fail ".env not found — restore requires the same env that took the backup."
# shellcheck disable=SC1091
set -a; . ./.env; set +a

# The same compose files upgrade.sh uses: COMPOSE_FILE, or docker-compose.yml
# plus docker-compose.override.yml when there is one.
# shellcheck source=scripts/lib/compose_args.sh
source "$ROOT_DIR/scripts/lib/compose_args.sh"
compose_args_from_env
dc() { docker-compose "${COMPOSE_ARGS[@]}" "$@"; }
# psql connects to postgres over the network as the owner role, so it needs
# that role's password. It goes in through the environment only.
[[ -n "${POSTGRES_PASSWORD:-}" ]] || fail "POSTGRES_PASSWORD is not set in .env, so psql cannot sign in to postgres"
# Signed in once before anything stops, so a password rotated in postgres but
# not in .env is found while the application still runs. The worker image
# carries the psql this script needs: docker-compose.yml runs that image as
# worker-security-check, docker-compose.dev.yml as its one celery-worker.
PSQL_SERVICE=""
for candidate in worker-security-check celery-worker; do
  if signed_in="$(PGPASSWORD="$POSTGRES_PASSWORD" dc run --rm --no-deps -T -e PGPASSWORD "$candidate" \
      psql -h postgres -U trustedoss -d trustedoss -tAc 'select 1' 2>&1)" \
      && [[ "$(tail -n 1 <<<"$signed_in" | tr -d '[:space:]')" == 1 ]]; then
    PSQL_SERVICE="$candidate"
    break
  fi
  grep -qiF "no such service: $candidate" <<<"$signed_in" \
    || fail "psql cannot sign in to postgres as trustedoss with POSTGRES_PASSWORD from .env; check it is the owner role's current password and postgres is running. psql said: ${signed_in}"
done
[[ -n "$PSQL_SERVICE" ]] \
  || fail "${COMPOSE_ARGS[*]} has neither worker-security-check nor celery-worker, so there is no psql to restore with. A release before 0.25.0 is restored with the restore.sh of that release."

# A backup with a schema this release does not know was made by a newer one.
# Its tables would be replayed under code that cannot use or migrate them, so it
# is refused before anything stops. Asked of the backend image that would start.
if [[ -z "$backup_schema" ]]; then
  warn "this backup does not record its database schema version, so it was not compared with this portal's"
else
  known_schemas="$(dc run --rm --no-deps -T --entrypoint python backend -c '
from alembic.config import Config
from alembic.script import ScriptDirectory
for revision in ScriptDirectory.from_config(Config("alembic.ini")).walk_revisions():
    print(revision.revision)' | tr -d '\r')" \
    && [[ -n "$known_schemas" ]] \
    || fail "the schema versions this release knows could not be read (see above), so the backup was not compared with them. Nothing was restored."
  grep -qxF -- "$backup_schema" <<<"$known_schemas" \
    || fail "this backup has database schema ${backup_schema} (release ${backup_release:-not recorded}), which this portal does not know: its newest is $(sort <<<"$known_schemas" | tail -n 1). Nothing was restored. Set IMAGE_TAG in .env to the release that made the backup, or a newer one, and run the restore again."
  ok "the backup's schema ${backup_schema} is known to this release"
  [[ -n "$backup_release" ]] || echo "  It does not record the release that made it (an older backup)."
fi

# A backup made on the admin screen or by the daily job holds no privileges.
# With separate database roles, replaying one recreates the tables without the
# runtime role's rights, and the portal could then change nothing. The rights
# this database has now are read first and given back after the replay.
# shellcheck source=scripts/lib/owner_migration.sh
source "$ROOT_DIR/scripts/lib/owner_migration.sh"
privileges_sql=""
before_sql=""
if is_role_separated; then
  app_role="${POSTGRES_APP_USER:-trustedoss_app}"
  # The name goes into SQL below; the same rule as scripts/postgres-init.sh.
  [[ "$app_role" =~ ^[a-zA-Z_][a-zA-Z0-9_]*$ ]] || fail "illegal POSTGRES_APP_USER in .env: $app_role"
  owner_migration_preflight dc || fail "the application could not be started again after a restore (see above), so nothing was restored."
  # pg_dump quotes a name with a capital letter.
  app_ident="$app_role"
  [[ "$app_role" != *[A-Z]* ]] || app_ident="\"$app_role\""
  in_dump="$(gunzip -c "$BACKUP_DIR/postgres.sql.gz" | grep -cE "^GRANT .* TO ${app_ident};\$" || true)"
  if [[ "$in_dump" == 0 ]]; then
    # Read whole before it is filtered: part of it would pass for all of it.
    schema_dump="$(dc exec -T postgres pg_dump --schema-only --schema=public -U trustedoss trustedoss)" \
      || fail "the privileges this database has now could not be read (see above), and this backup holds none. Nothing was restored."
    # A schema dump has no rows in it, so these lines are all pg_dump's own.
    saved_privileges="$(grep -E '^(GRANT|REVOKE) .*;$' <<<"$schema_dump" || true)"
    grep -qE "^GRANT .*UPDATE.* TO ${app_ident};\$" <<<"$saved_privileges" \
      || fail "this backup holds no privileges for ${app_role}, and the database has none to keep, so the portal could not change data after the restore. Nothing was restored. Either restore a backup made by scripts/backup.sh, or build the privileges first: with IMAGE_TAG set to the release the backup was taken on, empty the schema as under Rollback in the upgrade guide, run scripts/upgrade.sh, then run this restore again."
    # Given back in the transaction that replays the dump, so an interrupted
    # or failed restore leaves the database with the ones it has. A table or
    # function the backup does not have is skipped with a warning; any other
    # error rolls everything back.
    privileges_sql="$(
      printf 'REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %s;\n' "$app_ident"
      while IFS= read -r line; do
        # shellcheck disable=SC2016  # dollar quotes of PostgreSQL
        printf 'DO $restore$BEGIN EXECUTE $line$%s$line$; EXCEPTION WHEN undefined_table OR undefined_function THEN RAISE WARNING $msg$not in this backup, skipped: %%$msg$, $line$%s$line$; END$restore$;\n' "${line%;}" "${line%;}"
      done <<<"$saved_privileges"
    )"
  else
    # The dump names only what each table grants. This database's default
    # privileges would add theirs to every table it creates again (INSERT on
    # one that is read only), so they go first; the dump sets its own last.
    before_sql="ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON TABLES FROM ${app_ident};
ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON SEQUENCES FROM ${app_ident};"
  fi
  # Whichever side the privileges come from: refuse a result in which the
  # runtime role can change nothing, or can change the audit log.
  privileges_sql+="$(
    cat <<SQL

DO \$restore\$BEGIN
  IF NOT EXISTS (SELECT FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind = 'r'
                 AND has_table_privilege('${app_role}', oid, 'UPDATE')) THEN
    RAISE EXCEPTION 'the runtime role ${app_role} could change no table';
  END IF;
  IF coalesce(has_table_privilege('${app_role}', to_regclass('public.audit_logs'), 'UPDATE, DELETE, TRUNCATE'), false)
     OR coalesce(has_function_privilege('${app_role}', to_regprocedure('public.audit_logs_scrub_pii(uuid)'), 'EXECUTE'), false) THEN
    RAISE EXCEPTION 'the runtime role ${app_role} could change the audit log; the privileges come from the backup, or from this database when the backup holds none';
  END IF;
END\$restore\$;
SQL
  )"
fi

# Confirm with the operator before destructive ops. The ``--confirm``
# flag skips the interactive prompt for automated callers (CI / Celery
# wrapper); direct CLI use without the flag still pauses for [y/N].
title "About to restore from $BACKUP_DIR"
warn "This will:"
warn "  - REPLACE the current database content"
warn "  - REPLACE the scan workspace (if workspace.tar.gz present)"
if [[ $CONFIRM -eq 1 ]]; then
  ok "--confirm flag passed — skipping interactive prompt"
else
  read -r -p "Continue? [y/N] " reply
  [[ "$reply" =~ ^[Yy]$ ]] || fail "aborted"
fi

# ---------------------------------------------------------------------------
# 1. Stop application services (DB + Redis remain up)
# ---------------------------------------------------------------------------
replay_label="bomlens-portal.restore=$(cd "$ROOT_DIR" && pwd -P)"
# Another restore of this installation, or the psql of one that was killed: that
# psql rolls back by itself, but holds locks until its statement is done. Asked
# of docker, because docker-compose versions differ in whether they list it.
running="$(docker ps -q --filter "label=$replay_label")" \
  || fail "docker could not list its containers, so nothing was stopped or restored."
[[ -z "$running" ]] \
  || fail "the psql of another restore still runs in container ${running//$'\n'/ }, so nothing was stopped or restored. Wait for that restore. If it was killed, its psql ends by itself and rolls back. docker rm -f removes the container, but its database session stays until its statement or its wait for a lock is over."
ended="$(docker ps -aq --filter "label=$replay_label")" \
  || fail "docker could not list its containers, so nothing was stopped or restored."
if [[ -n "$ended" ]]; then
  # shellcheck disable=SC2086  # one id per word
  docker rm $ended >/dev/null 2>&1 \
    || [[ -z "$(docker ps -aq --filter "label=$replay_label")" ]] \
    || fail "the psql container of an earlier restore could not be removed (${ended//$'\n'/ }), so nothing was stopped or restored."
fi
replay="$(mktemp -d)" && mkfifo "$replay/to-psql" "$replay/from-psql" \
  || fail "no named pipes could be made in ${TMPDIR:-/tmp}, so nothing was stopped or restored."
trap 'rm -rf "$replay"' EXIT

title "Stopping application containers"
# Every service that can write to the database, in any compose file here.
# docker-compose stops nothing at all when one name is unknown to it, so an
# unknown name is dropped and the rest tried again. Any other failure ends the
# restore: replaying a dump under a running application would mix the two.
APP_SERVICES=(backend frontend worker-scan worker-default worker-security-check beat worker-engine celery-worker celery-beat)
until stopped="$(dc stop "${APP_SERVICES[@]}" 2>&1)"; do
  known=()
  for service in "${APP_SERVICES[@]}"; do
    grep -qiE "no such service: ${service}[[:space:]]*\$" <<<"$stopped" || known+=("$service")
  done
  # An empty list would stop postgres too, so it never reaches docker-compose.
  if [[ ${#known[@]} -eq ${#APP_SERVICES[@]} || ${#known[@]} -eq 0 ]]; then
    fail "the application could not be stopped, so nothing was restored. docker-compose said: ${stopped}. To start what did stop: docker-compose ${COMPOSE_ARGS[*]} up -d"
  fi
  APP_SERVICES=("${known[@]}")
done
# Removed too, so the `up -d` below creates them fresh: docker-compose 1.29
# cannot recreate a container on Docker Engine 26 or later. Volumes stay.
dc rm -f "${APP_SERVICES[@]}" 2>/dev/null || true
# Asked for, not assumed: docker-compose 1.29 exits 0 from a stop that Docker
# refused, and rm leaves a running container alone.
restart_hint="To start the application again on the unchanged database: docker-compose ${COMPOSE_ARGS[*]} up -d"
left="$(dc ps -q "${APP_SERVICES[@]}")" \
  || fail "docker-compose could not say whether the application stopped, so nothing was restored. ${restart_hint}"
[[ -z "$left" ]] \
  || fail "these application containers are still there, so nothing was restored: ${left//$'\n'/ }. Remove them with docker rm -f and run the restore again. ${restart_hint}"
ok "application stopped"

# ---------------------------------------------------------------------------
# 2. PostgreSQL restore
# ---------------------------------------------------------------------------
title "Restoring PostgreSQL"
# The dump is replayed with psql from the worker image, the client that wrote
# in-app backups: pg_dump 17.6 and later start a dump with `\restrict`, which
# psql in the postgres image (17.2) does not know. A one-off container, so it
# runs with the application containers stopped, and --no-deps starts nothing
# else. The password reaches it as PGPASSWORD from this shell's environment,
# never on a command line.
# One transaction, stopped at the first error. The dump starts by dropping
# every object (--clean), so without both a failure part way through left
# those drops committed, and psql still exited 0.
# psql takes the end of its input for the end of the script, and goes on alone
# with what it was given when this script is killed. So the COMMIT is written by
# this shell itself, once psql printed that it applied everything before it: with
# the script gone, psql finds the end of its input there and rolls back.
applied="the whole dump was applied"
{
  PGPASSWORD="$POSTGRES_PASSWORD" dc run --rm --no-deps -T -e PGPASSWORD -e PGAPPNAME=bomlens-portal-restore \
    --label "$replay_label" "$PSQL_SERVICE" \
    psql -v ON_ERROR_STOP=1 -h postgres -U trustedoss -d trustedoss <"$replay/to-psql" \
    | while IFS= read -r line; do
        # First, so that a terminal that is held up does not hold it up too.
        [[ "$line" != *"$applied"* ]] || printf 'applied\n' >&7
        printf '%s\n' "$line"
      done 7>"$replay/from-psql"
} &
replay_pid=$!
exec 8>"$replay/to-psql" 9<"$replay/from-psql"
# A psql that stopped at an error reads no further. The write then fails, which
# must not end this script before it has said what happened.
trap ':' PIPE
sent=0
if printf 'BEGIN;\n%s\n' "$before_sql" >&8 2>/dev/null \
  && gunzip -c "$BACKUP_DIR/postgres.sql.gz" >&8 \
  && printf "\n%s\nSELECT '%s' AS restore;\n" "$privileges_sql" "$applied" >&8 2>/dev/null \
  && IFS= read -r _ <&9 \
  && printf 'COMMIT;\n' >&8 2>/dev/null; then
  sent=1
fi
exec 8>&- 9<&-
replayed=0
wait "$replay_pid" || replayed=$?
trap - PIPE
if [[ $sent -eq 1 && $replayed -ne 0 ]]; then
  fail "psql ended with an error after the COMMIT was sent (see above), so it is not known whether the database was restored. The workspace was not. The application containers are stopped. Run this restore again: it gives the same result either way."
fi
if [[ $sent -eq 0 ]]; then
  fail "the database restore failed and was rolled back, so the database is as it was before. The application containers are stopped; to start them again on that database: docker-compose ${COMPOSE_ARGS[*]} up -d"
fi
ok "database restored"
[[ -z "$privileges_sql" ]] || ok "the runtime role ${app_role} has its privileges"

# ---------------------------------------------------------------------------
# 3. Workspace restore (optional)
# ---------------------------------------------------------------------------
# Into whatever compose mounts at /workspace (the `workspace` volume, or a host
# directory an override file mounts there), through a one-off backend
# container as root so the owners in the archive are kept. The directory
# itself stays: it is a mount point. The archive is extracted into a staging
# directory in the same volume first, and the old contents are replaced only
# once that succeeded, so a failed extraction leaves the workspace as it was.
# Set-user-ID and set-group-ID bits are cleared: nothing in a workspace needs
# them, and the extraction runs as root.
if [[ -f "$BACKUP_DIR/workspace.tar.gz" ]]; then
  title "Restoring workspace"
  dc run --rm --no-deps -T -u 0 --entrypoint sh backend -ec '
    w="${WORKSPACE_HOST_PATH:-/workspace}"
    s="$w/.restore-staging"
    mkdir -p "$w"
    rm -rf "$s"
    mkdir "$s"
    if ! tar -C "$s" --strip-components=1 --numeric-owner -xzf -; then
      rm -rf "$s"
      exit 1
    fi
    find "$s" ! -type l \( -perm -4000 -o -perm -2000 \) -exec chmod ug-s {} +
    find "$w" -mindepth 1 -maxdepth 1 ! -name lost+found ! -name .restore-staging -exec rm -rf {} +
    find "$s" -mindepth 1 -maxdepth 1 -exec mv {} "$w"/ \;
    rmdir "$s"
  ' < "$BACKUP_DIR/workspace.tar.gz" \
    || fail "the database is restored, but the workspace is not. Fix the error above and run the restore again; restoring the database a second time is harmless. The application containers are stopped until then."
  ok "workspace restored"
else
  warn "no workspace.tar.gz in backup — skipping workspace restore"
fi

# ---------------------------------------------------------------------------
# 3b. Security check files (optional)
# ---------------------------------------------------------------------------
# A named volume, replaced through a one-off backend container, which every
# compose file has. --entrypoint skips the start-up migration. incoming/ is left
# as it is: it is never part of a backup.
if [[ -f "$BACKUP_DIR/security-checks.tar.gz" ]]; then
  title "Restoring security check files"
  dc run --rm --no-deps -T --entrypoint sh backend -ec '
    cd "${SECURITY_CHECK_STORAGE_PATH:-/var/lib/trustedoss/security-checks}"
    find . -mindepth 1 -maxdepth 1 ! -name incoming ! -name lost+found -exec rm -rf {} +
    tar --no-overwrite-dir --no-same-owner -xzf -
  ' < "$BACKUP_DIR/security-checks.tar.gz"
  ok "security check files restored"
  warn "uploads that were still waiting when the backup was taken have no original;"
  warn "they end as failed, and their CI jobs have to upload again."
else
  warn "no security-checks.tar.gz in backup - leaving the security check files as they are"
fi

# ---------------------------------------------------------------------------
# 3c. Audit row
# ---------------------------------------------------------------------------
# The row a restore from the app leaves (tasks/backup.py). The restored
# database has no record of the backup it came from, since that row is written
# after the dump, so without this one System health reports the automatic
# backup as overdue until the next one. Written as the owner role, before the
# start-up migration: these columns are in every audit_logs table a backup can
# hold, and a table that has none (a backup from before the first release) is
# one more reason why a failure here does not fail a finished restore. The
# values go in as psql variables, quoted by psql; the statement comes on stdin
# because psql does not read variables in -c.
revision=""
if [[ -f "$BACKUP_DIR/manifest.json" ]]; then
  revision=$(python3 -c 'import json, sys
print(json.load(open(sys.argv[1], encoding="utf-8")).get("alembic_head") or "")' \
    "$BACKUP_DIR/manifest.json" 2>/dev/null) || revision=""
fi
if recorded="$(PGPASSWORD="$POSTGRES_PASSWORD" dc run --rm --no-deps -T -e PGPASSWORD "$PSQL_SERVICE" \
    psql -v ON_ERROR_STOP=1 -v name="$(basename "$BACKUP_DIR")" -v revision="$revision" \
    -h postgres -U trustedoss -d trustedoss 2>&1 <<'SQL'
INSERT INTO audit_logs (target_table, target_id, action, user_agent, diff)
VALUES ('backups', left(:'name', 64), 'backup.restored', 'scripts/restore.sh',
        jsonb_build_object('revision_before', nullif(:'revision', ''),
                           'revision_after', nullif(:'revision', '')));
SQL
)"; then
  ok "restore recorded in the audit log"
else
  warn "the restore is done, but it could not be recorded in the audit log. System health may"
  warn "report the automatic backup as overdue until the next one finishes. psql said:"
  printf '%s\n' "$recorded" | sed 's/^/    /'
fi

# ---------------------------------------------------------------------------
# 4. Restart application
# ---------------------------------------------------------------------------
title "Restarting application"
if is_role_separated; then
  start_stack_and_migrate dc \
    || fail "the data is restored, but the application did not start (see above). Backend log: docker-compose ${COMPOSE_ARGS[*]} logs backend"
else
  dc up -d
fi
ok "application restarted"

# ---------------------------------------------------------------------------
# 5. Manifest validation
# ---------------------------------------------------------------------------
if [[ -f "$BACKUP_DIR/manifest.json" ]]; then
  # Empty for a manifest without the key: nothing to compare with.
  expected=$backup_schema
  # Wait for backend to be up before asking it.
  for _ in $(seq 1 30); do
    if dc exec -T backend curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
      break
    fi
    sleep 2
  done
  current=$(dc exec -T backend alembic current 2>/dev/null \
    | tail -1 | awk '{print $1}' || echo "unknown")
  if [[ -z "$expected" ]]; then
    :
  elif [[ "$expected" == "$current" ]]; then
    ok "alembic head matches manifest ($current)"
  else
    warn "alembic head mismatch. expected=$expected current=$current"
    warn "Run: docker-compose ${COMPOSE_ARGS[*]} exec backend alembic upgrade head"
    # 0.31.0 drops the scan rows' SCA verdict columns (migration 0117) and
    # refuses a database whose verdicts were not moved on 0.30.1 first.
    if [[ "$expected" =~ ^[0-9]+$ ]] && (( 10#$expected < 117 )); then
      warn "This backup predates 0.31.0 (schema $expected). If the upgrade above refuses with"
      warn "'the SCA verdict cutover is not finished', restore it on 0.30.2 instead"
      warn "(IMAGE_TAG=0.30.2), run 'python -m scripts.sca_verdict_cutover' there and then"
      warn "'... --finalize' until '--check' exits 0, then upgrade with scripts/upgrade.sh."
    fi
  fi
fi

# ---------------------------------------------------------------------------
# 6. Encrypted columns open with the keys this deployment has
# ---------------------------------------------------------------------------
# A backup carries ciphertext written under whatever key was current when it
# was taken. If the encryption key has been rotated since, and the old one has
# been removed from GITHUB_APP_ENCRYPTION_KEY, those columns cannot be read.
#
# Nothing about that is visible otherwise. The restore succeeds, every row is
# there, the app starts, and the failure arrives later as a webhook that stops
# being accepted or a private registry that stops authenticating. This asks
# the question here, while the person who did the restore is still watching.
title "Checking encrypted columns against the configured keys"
# shellcheck source=scripts/lib/encryption_check.sh
source "$ROOT_DIR/scripts/lib/encryption_check.sh"
check_code=0
check_output=$(dc exec -T backend \
  env MODE=count python -m scripts.reencrypt_secrets 2>&1) || check_code=$?
report_encryption_check "$check_code" "$check_output"

title "Restore complete"
