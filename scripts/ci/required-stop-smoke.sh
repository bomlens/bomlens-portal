#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - an installation older than the required stop 0.30.1 follows
# what scripts/upgrade.sh tells it to do.
#
# Usage (from the checkout under test, with the old release running and no .env):
#   scripts/ci/required-stop-smoke.sh <state-file> <old .env.example>
#
# 1. This checkout's upgrade.sh refuses the old database before it backs up,
#    pulls or changes anything, and names a tag, an IMAGE_TAG and a command.
# 2. Those three are taken from the printed text, not from this file: the
#    named tag is checked out in place, as an operator does, its IMAGE_TAG goes
#    into .env and its own upgrade.sh runs. The installation has a
#    docker-compose.override.yml, whose setting has to survive this through
#    the COMPOSE_FILE line the text gives.
# 3. The stack then runs that release on schema 0116 with the seeded project
#    still there, and this checkout is back.
#
# It leaves the containers of the named release stopped and removed (volumes
# kept), and no .env and no engine network, so the steps that start from a
# running 0.30.x can follow. Prints "through=<version>" to GITHUB_OUTPUT.
#
# Environment: APP_ENV, SECRET_KEY, DATABASE_URL, POSTGRES_USER, POSTGRES_DB and
# the other values production compose interpolates. IMAGE_TAG must be unset for
# step 2, since the shell wins over .env; the refusal gets its own.
set -euo pipefail

die() {
  echo "::error::$1"
  exit 1
}

container() {
  docker ps -q --filter "label=com.docker.compose.service=$1"
}

psql_value() {
  docker exec "$(container postgres)" psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    -v ON_ERROR_STOP=1 -qtAc "$1" | tr -d '[:space:]'
}

container_snapshot() {
  docker ps -a --no-trunc \
    --format '{{.ID}} {{.Image}} {{.State}} {{.Label "com.docker.compose.service"}}' | sort
}

# The whole script is one function: `git checkout` replaces this file while it
# runs, and bash has to have read all of it by then.
main() {
  local state_file="${1:?usage: required-stop-smoke.sh <state-file> <old .env.example>}"
  local old_example="${2:?usage: required-stop-smoke.sh <state-file> <old .env.example>}"
  : "${UPGRADE_IMAGE_TAG:?}" "${APP_ENV:?}" "${SECRET_KEY:?}" "${DATABASE_URL:?}"
  : "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  [ -z "${IMAGE_TAG:-}" ] || die "IMAGE_TAG is set in the environment, so .env would not decide the release"
  [ ! -e .env ] || die ".env exists before upgrade.sh runs, so its absence afterwards would prove nothing"

  local log revision before code tag named files project head
  log="$(mktemp)"
  revision="$(psql_value 'select version_num from alembic_version')"
  [ "$((10#$revision))" -lt 116 ] || die "the old release left schema ${revision}; this check needs one older than 0116"

  # 1. Refused, with nothing changed.
  before="$(container_snapshot)"
  code=0
  IMAGE_TAG="$UPGRADE_IMAGE_TAG" bash scripts/upgrade.sh >"$log" 2>&1 || code=$?
  cat "$log"
  [ "$code" != "0" ] || die "upgrade.sh succeeded over schema ${revision}"
  grep -Fq "schema revision ${revision} is older than 0.30.1 (0116)" "$log" \
    || die "upgrade.sh failed, but not because the schema is older than the required stop"
  [ "$before" = "$(container_snapshot)" ] || die "containers changed although upgrade.sh refused"
  [ ! -e .env ] || die "upgrade.sh wrote .env although it refused"
  [ ! -d backups ] || [ -z "$(ls -A backups)" ] || die "upgrade.sh took a backup although it refused"

  # 2. What the text says, as it says it.
  tag="$(grep -oE "git checkout v[0-9]+\.[0-9]+\.[0-9]+" "$log" | head -1 | cut -d' ' -f3)"
  named="$(grep -oE "IMAGE_TAG=[0-9]+\.[0-9]+\.[0-9]+" "$log" | head -1 | cut -d= -f2)"
  [ -n "$tag" ] || die "the refusal names no release to check out"
  [ "$tag" = "v${named}" ] || die "the refusal checks out '${tag}' but sets IMAGE_TAG=${named:-nothing}"
  grep -Fq "bash scripts/upgrade.sh" "$log" || die "the refusal names no command to run on ${tag}"
  grep -Fq "git fetch --tags" "$log" || die "the refusal does not say to fetch the tags"
  files="$(grep -oE "COMPOSE_FILE=[A-Za-z0-9.:-]+" "$log" | head -1 | cut -d= -f2)"
  [ -n "$files" ] || die "the refusal gives no COMPOSE_FILE for a docker-compose.override.yml"
  [ ! -e docker-compose.override.yml ] || die "docker-compose.override.yml exists already"
  # The ports of the CI runner too (see that file): the named release does not
  # have it, and its network was created with that option.
  cp scripts/ci/loopback-ports.yml docker-compose.override.yml
  printf 'services:\n  backend:\n    environment:\n      UAT_OVERRIDE_MARKER: kept\n' >>docker-compose.override.yml
  printf 'APP_ENV=%s\nSECRET_KEY=%s\nDATABASE_URL=%s\nIMAGE_TAG=%s\nCOMPOSE_FILE=%s\n' \
    "$APP_ENV" "$SECRET_KEY" "$DATABASE_URL" "$named" "$files" >.env
  grep -E '^IMAGE_REGISTRY=' "$old_example" | tail -1 >>.env

  head="$(git rev-parse HEAD)"
  git fetch --no-tags --depth=1 origin "refs/tags/${tag}:refs/tags/${tag}"
  git checkout --quiet "$tag"
  code=0
  env -u COMPOSE_FILE bash scripts/upgrade.sh 2>&1 || code=$?
  [ "$code" = "0" ] || die "upgrade.sh of ${tag} exited ${code} on an installation the refusal sent there"

  # 3. The stack is on that release, ready for the move.
  case "$(docker inspect -f '{{.Config.Image}}' "$(container backend)")" in
    *":${named}") ;;
    *) die "the backend does not run ${named} after upgrade.sh of ${tag}" ;;
  esac
  docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$(container backend)" \
    | grep -Fxq "UAT_OVERRIDE_MARKER=kept" \
    || die "${tag} dropped docker-compose.override.yml although .env has COMPOSE_FILE=${files}"
  revision="$(psql_value 'select version_num from alembic_version')"
  [ "$revision" = "0116" ] || die "after ${tag} the schema is ${revision}, not 0116"
  project="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["project_id"])' "$state_file")"
  [[ "$project" =~ ^[0-9a-f-]{36}$ ]] || die "project_id in the state file is not a UUID"
  [ "$(psql_value "select count(*) from projects where id = '${project}'")" = "1" ] \
    || die "the project seeded on the old release is gone after ${tag}"
  echo "upgrade.sh sent schema < 0116 to ${tag}, and that release's upgrade.sh took it to 0116"

  COMPOSE_FILE=docker-compose.yml docker-compose stop
  COMPOSE_FILE=docker-compose.yml docker-compose rm -f
  docker network rm trustedoss-scan-egress >/dev/null 2>&1 || true
  rm -rf .env backups docker-compose.override.yml
  git checkout --quiet "$head"
  [ -z "${GITHUB_OUTPUT:-}" ] || echo "through=${named}" >>"$GITHUB_OUTPUT"
  exit 0
}

main "$@"
