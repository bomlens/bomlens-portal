#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - run the schema migration as the role that owns the tables.
#
# An installation with separate database roles gives the containers only the
# runtime role's DSN (DATABASE_URL_APP), which cannot run DDL, and sets
# AUTO_MIGRATE=false. The migration then has to run once, with the owner's DSN
# from .env, before anything that waits for a healthy backend is started: the
# backend is healthy only when the schema is at HEAD.
#
# Usage (from the directory holding .env):
#   source "$ROOT_DIR/scripts/lib/owner_migration.sh"
#   owner_migration_preflight docker-compose "${COMPOSE_ARGS[@]}"
#   alembic_upgrade_as_owner docker-compose "${COMPOSE_ARGS[@]}"
#   start_stack_and_migrate docker-compose "${COMPOSE_ARGS[@]}"
#
# The arguments are the compose command to run. The owner's DSN goes to it
# through the environment (`-e NAME`), never as an argument, where every user
# of the host could read it in the process list.

_owner_migration_say() {
  if declare -F note >/dev/null 2>&1; then note "$1"; else printf '  %s\n' "$1"; fi
}

# A value from .env, read as docker-compose reads it: the last line wins, a
# carriage return, surrounding blanks and a comment after a blank are dropped,
# and so is one pair of quotes. `$` references are not expanded.
_owner_migration_env() {
  local value
  value="$(grep -E "^[[:space:]]*(export[[:space:]]+)?$1[[:space:]]*=" .env 2>/dev/null | tail -1 || true)"
  value="${value#*=}"
  value="${value#"${value%%[![:space:]]*}"}"
  case "$value" in
    \"*\"*) value="${value#\"}"; value="${value%%\"*}" ;;
    \'*\'*) value="${value#\'}"; value="${value%%\'*}" ;;
    \#*) value="" ;;
    *)
      value="${value%%[[:space:]]#*}"
      value="${value%"${value##*[![:space:]]}"}"
      ;;
  esac
  printf '%s' "$value"
}

# The DSN the migration runs with: the owner's, or the only one there is.
owner_dsn() {
  local owner
  owner="$(_owner_migration_env DATABASE_URL_OWNER)"
  [ -n "$owner" ] || owner="$(_owner_migration_env DATABASE_URL)"
  printf '%s' "$owner"
}

# The role a DSN names, with its percent-encoding undone.
_owner_migration_user() {
  local rest="${1#*://}" user=""
  rest="${rest%%[:@]*}"
  while [[ "$rest" =~ ^([^%]*)%([0-9A-Fa-f]{2})(.*)$ ]]; do
    user+="${BASH_REMATCH[1]}$(printf '%b' "\\x${BASH_REMATCH[2]}")"
    rest="${BASH_REMATCH[3]}"
  done
  printf '%s' "$user$rest"
}

# Whether the containers run as another role than the one that owns the schema.
# The runtime DSN is DATABASE_URL_APP, or DATABASE_URL without it, as in
# docker-compose.yml. Only the role names are compared: with one role the two
# DSNs may still differ, in a host name, an option, or a password that was
# changed in one of them.
is_role_separated() {
  local owner runtime
  owner="$(owner_dsn)"
  runtime="$(_owner_migration_env DATABASE_URL_APP)"
  [ -n "$runtime" ] || runtime="$(_owner_migration_env DATABASE_URL)"
  [ -n "$owner" ] && [ -n "$runtime" ] &&
    [ "$(_owner_migration_user "$owner")" != "$(_owner_migration_user "$runtime")" ]
}

# Whether the backend container migrates when it starts (docker-entrypoint.sh).
# A variable of this shell wins over .env, as it does for docker-compose.
_owner_migration_auto() {
  local value="${AUTO_MIGRATE:-}"
  [ -n "$value" ] || value="$(_owner_migration_env AUTO_MIGRATE)"
  case "$(printf '%s' "${value:-true}" | tr '[:upper:]' '[:lower:]')" in
    true|1|yes|on) return 0 ;;
  esac
  return 1
}

# With separate roles: check what start_stack_and_migrate will need, while
# nothing has been stopped. Reads only. postgres has to be running.
owner_migration_preflight() {
  is_role_separated || return 0
  if _owner_migration_auto; then
    _owner_migration_say "this installation has separate database roles, but AUTO_MIGRATE is not false, so the backend would try to migrate as the runtime role and stop. Set AUTO_MIGRATE=false in .env"
    return 1
  fi
  # The URL is read as alembic/env.py reads it. The messages name no part of it:
  # the drivers quote pieces of one they cannot parse. Without the entrypoint,
  # which would print this program.
  DATABASE_URL="$(owner_dsn)" "$@" run --rm --no-deps -T -e DATABASE_URL -e DATABASE_URL_OWNER= --entrypoint python backend -c '
import sys
from sqlalchemy import create_engine
from core.config import database_url_owner_sync
try:
    conn = create_engine(database_url_owner_sync(), connect_args={"connect_timeout": 10}).raw_connection()
except Exception as exc:
    refused = "authentication failed" in str(exc)
    sys.exit("the owner role in DATABASE_URL_OWNER (or DATABASE_URL) in .env cannot sign in to postgres: "
             + ("the password is not its current one" if refused else "no connection was made; check the URL"))
cur = conn.cursor()
cur.execute("SELECT count(*) FROM pg_class WHERE relnamespace = to_regnamespace(%s) "
            "AND relkind IN (%s, %s) AND NOT pg_has_role(current_user, relowner, %s)",
            ("public", "r", "p", "USAGE"))
if cur.fetchone()[0]:
    sys.exit("the role in DATABASE_URL_OWNER (or DATABASE_URL) in .env does not own the tables, so it cannot migrate them")
'
}

alembic_upgrade_as_owner() {
  if ! is_role_separated; then
    "$@" exec -T backend alembic upgrade head
    return
  fi
  DATABASE_URL="$(owner_dsn)" "$@" exec -T -e DATABASE_URL backend alembic upgrade head
}

# Wait until Docker itself reports the backend healthy, which is what the
# services depending on it are held for.
_owner_migration_wait_healthy() {
  local tries="$1" cid state
  shift
  for _ in $(seq 1 "$tries"); do
    cid="$("$@" ps -q backend 2>/dev/null | head -1 || true)"
    state=""
    [ -z "$cid" ] || state="$(docker inspect -f '{{.State.Health.Status}}' "$cid" 2>/dev/null || true)"
    [ "$state" != healthy ] || return 0
    sleep 2
  done
  return 1
}

# Start the containers and bring the schema to HEAD.
start_stack_and_migrate() {
  if ! is_role_separated && _owner_migration_auto; then
    "$@" up -d || return 1
    alembic_upgrade_as_owner "$@"
    return
  fi
  _owner_migration_say "the containers do not migrate the database here: migrating before the rest starts"
  "$@" up -d postgres redis backend || return 1
  local live=""
  for _ in $(seq 1 60); do
    if "$@" exec -T backend curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
      live=1
      break
    fi
    sleep 2
  done
  if [ -z "$live" ]; then
    _owner_migration_say "the backend did not answer /health, so the schema was not migrated"
    return 1
  fi
  alembic_upgrade_as_owner "$@" || return 1
  # A backend that was unhealthy for want of the migration would make `up` fail.
  if ! _owner_migration_wait_healthy 60 "$@"; then
    _owner_migration_say "the schema is migrated, but the backend is not healthy (see its log)"
    return 1
  fi
  "$@" up -d
}
