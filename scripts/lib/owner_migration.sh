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
#   alembic_upgrade_as_owner docker-compose "${COMPOSE_ARGS[@]}"
#   start_stack_and_migrate docker-compose "${COMPOSE_ARGS[@]}"
#
# The arguments are the compose command to run. The owner's DSN goes to it
# through the environment (`-e NAME`), never as an argument, where every user
# of the host could read it in the process list.

_owner_migration_say() {
  if declare -F note >/dev/null 2>&1; then note "$1"; else printf '  %s\n' "$1"; fi
}

_owner_migration_env() {
  local value
  value="$(grep -E "^$1=" .env 2>/dev/null | tail -1 | cut -d= -f2- || true)"
  # Compose drops one pair of quotes around a value; so does this.
  case "$value" in
    \"*\") value="${value#\"}"; value="${value%\"}" ;;
    \'*\') value="${value#\'}"; value="${value%\'}" ;;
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

# Whether the containers run as another role than the one that owns the schema.
# The runtime DSN is DATABASE_URL_APP, or DATABASE_URL without it, as in
# docker-compose.yml.
is_role_separated() {
  local owner runtime
  owner="$(_owner_migration_env DATABASE_URL_OWNER)"
  runtime="$(_owner_migration_env DATABASE_URL_APP)"
  [ -n "$runtime" ] || runtime="$(_owner_migration_env DATABASE_URL)"
  [ -n "$owner" ] && [ -n "$runtime" ] && [ "$owner" != "$runtime" ]
}

alembic_upgrade_as_owner() {
  local dsn
  dsn="$(owner_dsn)"
  if [ -z "$dsn" ]; then
    _owner_migration_say "neither DATABASE_URL_OWNER nor DATABASE_URL is set in .env"
    return 1
  fi
  DATABASE_URL="$dsn" "$@" exec -T -e DATABASE_URL backend alembic upgrade head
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
  if ! is_role_separated; then
    "$@" up -d || return 1
    "$@" exec -T backend alembic upgrade head
    return
  fi
  _owner_migration_say "separate database roles: migrating as the owner role before the rest starts"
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
  if ! _owner_migration_wait_healthy 60 "$@"; then
    _owner_migration_say "the schema is migrated, but the backend is not healthy (see its log)"
    return 1
  fi
  "$@" up -d
}
