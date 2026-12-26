#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - files of the host that a container has to read.
#
# The containers read some files of this directory as another account than the
# one that made the clone. A clone made with a restrictive umask (077, say)
# leaves them unreadable there: PostgreSQL then stops in the middle of its first
# start, restarts without the setup that was left, and never runs it again.
#
# Usage (from the directory holding .env):
#   source "$ROOT_DIR/scripts/lib/mounted_files.sh"
#   check_mounted_files docker-compose "${COMPOSE_ARGS[@]}"
#   check_first_start <1 if there was no postgres container> docker-compose "${COMPOSE_ARGS[@]}"
#   check_runtime_role docker-compose "${COMPOSE_ARGS[@]}"
#
# The arguments are the compose command to run. They print what is wrong and how
# to correct it, and return 1. None changes a permission or the database.

# shellcheck source=scripts/lib/owner_migration.sh
source "$(dirname "${BASH_SOURCE[0]}")/owner_migration.sh"

_POSTGRES_SETUP=/docker-entrypoint-initdb.d/10-trustedoss-app-role.sh

_mounted_files_say() { printf '  %s\n' "$1" >&2; }

# The host directory docker-compose.yml mounts: a setting, or its default.
_mounted_dir() {
  local value
  value="$(_owner_migration_env "$1")"
  printf '%s' "${value:-$2}"
}

# Asked in a container, as the account that reads the file: the mode bits seen
# from the host say nothing about user namespaces, ACLs or SELinux.
check_mounted_files() {
  local out bad=0 path key registry
  # The setup files PostgreSQL runs on its first start, an override's included.
  # shellcheck disable=SC2016  # expanded in the container
  if ! out="$("$@" run --rm --no-deps -T --user postgres --entrypoint sh postgres -c '
      for f in /docker-entrypoint-initdb.d/*.sh /docker-entrypoint-initdb.d/*.sql /docker-entrypoint-initdb.d/*.sql.*; do
        [ -e "$f" ] || continue
        [ -f "$f" ] && [ -r "$f" ] || echo "unreadable:$f"
      done
      echo checked' 2>&1)" || ! grep -q '^checked' <<<"$out"; then
    printf '%s\n' "$out" >&2
    _mounted_files_say "could not check the files the postgres container reads (see above)"
    return 1
  fi
  while IFS= read -r path; do
    bad=1
    if [ "$path" = "$_POSTGRES_SETUP" ]; then
      _mounted_files_say "the postgres container cannot read scripts/postgres-init.sh. The file holds no secret. Correct it with:"
      _mounted_files_say "  chmod o+r scripts/postgres-init.sh"
    else
      _mounted_files_say "the postgres container cannot read ${path}; give the file you mount there read permission for its postgres user"
    fi
  done < <(tr -d '\r' <<<"$out" | sed -n 's/^unreadable://p')

  # The signing key and the registry credentials are secrets and optional, so
  # they are looked at only when they are in use, and only named: who may read
  # them is the operator's decision.
  key="$(_owner_migration_env COSIGN_KEY_PATH)"
  case "$key" in /cosign/*) ;; *) key="" ;; esac
  registry="$(_mounted_dir REGISTRY_CONFIG_HOST_PATH ./secrets/registry)"
  # The installing account may be unable to list a directory it gave away.
  if [ -z "$(find "$registry" -mindepth 1 -maxdepth 1 ! -name .gitkeep 2>/dev/null)" ]; then
    registry=""
  fi
  if [ -n "$key$registry" ]; then
    # shellcheck disable=SC2016  # expanded in the container
    if ! out="$("$@" run --rm --no-deps -T --entrypoint sh worker-scan -c '
        [ -z "$1" ] || [ -r "$1" ] || echo "unreadable:key"
        d=/etc/bomlens-portal/registry
        if [ -n "$2" ]; then
          if [ -r "$d" ] && [ -x "$d" ]; then
            for f in "$d"/* "$d"/.[!.]*; do
              [ "$f" = "$d/.gitkeep" ] || [ ! -e "$f" ] || [ -r "$f" ] || echo "unreadable:registry"
            done
          else
            echo "unreadable:registry"
          fi
        fi
        echo checked' sh "$key" "$registry" 2>&1)" || ! grep -q '^checked' <<<"$out"; then
      printf '%s\n' "$out" >&2
      _mounted_files_say "could not check the files the worker reads (see above)"
      return 1
    fi
    if grep -q '^unreadable:key' <<<"$out"; then
      bad=1
      path="$(_mounted_dir COSIGN_KEYS_HOST_PATH ./secrets/cosign)"
      _mounted_files_say "the worker (uid 1000) cannot read the signing key COSIGN_KEY_PATH names. Do not open it to everyone; give it to the worker's group:"
      _mounted_files_say "  sudo chgrp 1000 '${path}' '${path}/${key#/cosign/}' && sudo chmod g+rx '${path}' && sudo chmod g+r '${path}/${key#/cosign/}'"
    fi
    if grep -q '^unreadable:registry' <<<"$out"; then
      bad=1
      _mounted_files_say "the worker (uid 1000) cannot read every file in ${registry}. They hold credentials, so do not open them to everyone; give them to the worker's group:"
      _mounted_files_say "  sudo chgrp -R 1000 '${registry}' && sudo chmod -R g+rX '${registry}'"
    fi
  fi
  return "$bad"
}

# With separate roles: whether the role the containers sign in as exists.
# PostgreSQL makes it on its first start only. postgres has to be running.
check_runtime_role() {
  local dsn role found
  is_role_separated || return 0
  dsn="$(_owner_migration_env DATABASE_URL_APP)"
  case "$dsn" in *@postgres:* | *@postgres/*) ;; *) return 0 ;; esac
  role="$(_owner_migration_user "$dsn")"
  # shellcheck disable=SC2016  # expanded in the container
  if ! found="$("$@" exec -T postgres sh -c '
      echo "select count(*) from pg_roles where rolname = :'"'r'"'" \
        | psql -U "$POSTGRES_USER" -d "$POSTGRES_DB" -v ON_ERROR_STOP=1 -v r="$1" -tA' sh "$role" 2>&1)"; then
    printf '%s\n' "$found" >&2
    _mounted_files_say "could not ask PostgreSQL for its roles (see above)"
    return 1
  fi
  [ "$(tail -n 1 <<<"$found" | tr -d '[:space:]')" != 1 ] || return 0
  _mounted_files_say "the database role ${role}, which the portal signs in as, does not exist. PostgreSQL makes it"
  _mounted_files_say "with scripts/postgres-init.sh, on its first start only, and that did not finish."
  if "$@" exec -T --user postgres postgres test -r "$_POSTGRES_SETUP" >/dev/null 2>&1; then
    _mounted_files_say "The cause: $* logs postgres"
  else
    _mounted_files_say "The postgres container cannot read that file. It holds no secret. Correct it with:"
    _mounted_files_say "  chmod o+r scripts/postgres-init.sh"
  fi
  _mounted_files_say "Then make the role with the password in .env, and run this script again with the same .env:"
  _mounted_files_say "  $* exec -T postgres bash ${_POSTGRES_SETUP}"
  _mounted_files_say "The database keeps its data."
  return 1
}

# PostgreSQL runs its setup files once, on the first start with an empty data
# directory. When one of them fails, the container restarts on the database made
# so far and looks healthy.
check_first_start() {
  local fresh="$1" i log
  shift
  # The server of the first start listens on a socket only, so an answer on
  # TCP comes from the one that stays.
  for i in $(seq 1 30); do
    if "$@" exec -T postgres pg_isready -q -h 127.0.0.1 >/dev/null 2>&1; then break; fi
    if [ "$i" -eq 30 ]; then
      _mounted_files_say "PostgreSQL does not answer. Its log: $* logs postgres"
      return 1
    fi
    sleep "${FIRST_START_POLL_SECONDS:-2}"
  done

  check_runtime_role "$@" || return 1
  [ "$fresh" = 1 ] || return 0
  if ! log="$("$@" logs --no-color postgres 2>&1)"; then
    printf '%s\n' "$log" >&2
    _mounted_files_say "could not read PostgreSQL's log (see above)"
    return 1
  fi
  if grep -q 'Skipping initialization' <<<"$log" \
    && grep -q 'You can now start the database server using' <<<"$log" \
    && ! grep -q 'PostgreSQL init process complete' <<<"$log"; then
    _mounted_files_say "PostgreSQL's first start did not finish, so not all of its setup files ran."
    _mounted_files_say "It does not run them again. The cause: $* logs postgres"
    return 1
  fi
  return 0
}
