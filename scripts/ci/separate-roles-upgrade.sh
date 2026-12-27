#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - an installation with separate database roles, older than the
# required stop 0.30.1, goes to this checkout the way the upgrade guide says.
#
# Usage (from the checkout under test; each step is one call):
#   scripts/ci/separate-roles-upgrade.sh install <dir> <start tag> [override file]
#   scripts/ci/separate-roles-upgrade.sh through <dir> <stop tag>
#   scripts/ci/separate-roles-upgrade.sh head    <dir> <registry> <image tag>
#
# install  Installs the start release with its own install.sh in <dir>, a git
#          worktree, with POSTGRES_APP_PASSWORD set, and seeds demo data.
# through  Runs the commands of the guide's section for separate roles as they
#          stand there, then finishes the verdict move on that release.
# head     Runs this checkout's upgrade.sh, then takes a backup as the runtime
#          role, and restores one of backup.sh and one of the daily job with
#          this checkout's restore.sh.
#
# The release before the fix stopped here with the portal down: the containers
# hold only the runtime role's DSN, which cannot change the schema.
set -euo pipefail

GUIDE=docs-site/docs/installation/upgrade.md
GUIDE_BLOCK=upgrade-0-31-0-through-0-30-2-roles

die() {
  echo "::error::$1"
  exit 1
}

usage() {
  die "usage: separate-roles-upgrade.sh <install|through|head> <dir> ..."
}

COMMAND="${1:-}"
DIR="${2:-}"
[ -n "$COMMAND" ] && [ -n "$DIR" ] || usage
shift 2
SOURCE="$(pwd)"

env_value() {
  grep -E "^$1=" "$DIR/.env" | tail -1 | cut -d= -f2-
}

set_env() {
  sed -i "/^$1=/d" "$DIR/.env"
  printf '%s=%s\n' "$1" "$2" >>"$DIR/.env"
}

compose() {
  (cd "$DIR" && docker-compose "$@")
}

psql_value() {
  compose exec -T postgres psql -U trustedoss -d trustedoss -v ON_ERROR_STOP=1 -qtAc "$1" | tr -d '\r'
}

# What the runtime role may do with each table, as one string per table.
runtime_privileges() {
  psql_value "select relname, string_agg(p, ',' order by p) from pg_class c,
    unnest(array['SELECT','INSERT','UPDATE','DELETE']) p
    where relnamespace = 'public'::regnamespace and relkind in ('r', 'p')
      and has_table_privilege('trustedoss_app', c.oid, p) group by relname order by relname"
}

rows() {
  psql_value "select (select count(*) from projects) || ' ' || (select count(*) from vulnerability_findings)"
}

# The state every step has to leave: the release, its schema, the seeded rows,
# a backend that finds the schema at its head, and the runtime role in it.
assert_state() {
  local image="$1" schema="$2" actual
  actual="$(docker inspect -f '{{.Config.Image}}' "$(compose ps -q backend)")"
  [ "${actual##*:}" = "$image" ] || die "the backend runs ${actual}, not ${image}"
  actual="$(psql_value 'select version_num from alembic_version')"
  [ "$actual" = "$schema" ] || die "the schema is ${actual}, not ${schema}"
  [ "$(rows)" = "$(cat "$DIR/.seeded-rows")" ] || die "the seeded rows changed: $(rows)"
  compose exec -T backend curl -fsS http://localhost:8000/health/ready >/dev/null \
    || die "the backend is not ready on schema ${schema}"
  actual="$(compose exec -T backend python -c 'import os
from sqlalchemy.engine import make_url
print(make_url(os.environ["DATABASE_URL"]).username)' | tr -d '\r')"
  [ "$actual" = trustedoss_app ] || die "the backend signs in as ${actual}, not as the runtime role"
}

# The daily backup runs pg_dump as the runtime role.
backup_as_runtime_role() {
  compose exec -T worker-default python -c 'import tempfile
from pathlib import Path
from tasks.backup import _run_pg_dump
with tempfile.TemporaryDirectory() as work:
    target = Path(work) / "postgres.sql.gz"
    _run_pg_dump(target)
    assert target.stat().st_size > 1000' \
    || die "the runtime role cannot take a backup $1"
}

# Restores a backup after its rows were deleted.
restore_and_check() {
  psql_value 'delete from vulnerability_findings' >/dev/null
  [ "$(rows)" != "$(cat "$DIR/.seeded-rows")" ] || die "nothing was deleted before the restore of $1"
  (cd "$DIR" && bash scripts/restore.sh --confirm "backups/$1")
  assert_state "$tag" "$expected"
  diff <(printf '%s\n' "$privileges") <(runtime_privileges) \
    || die "the restore of $1 changed what the runtime role may do"
  backup_as_runtime_role "after the restore of $1"
}

case "$COMMAND" in
  install)
    start="${1:?install needs the start tag}"
    override="${2:-$SOURCE/scripts/ci/loopback-ports.yml}"
    git rev-parse -q --verify "refs/tags/v${start}" >/dev/null \
      || git fetch --no-tags --depth=1 origin "refs/tags/v${start}:refs/tags/v${start}"
    git worktree add --detach "$DIR" "v${start}"
    umask 077
    cp "$override" "$DIR/docker-compose.override.yml"
    cp "$DIR/.env.example" "$DIR/.env"
    # An override needs this line on a release older than 0.31.0.
    set_env COMPOSE_FILE docker-compose.yml:docker-compose.override.yml
    set_env TRIVY_DB_BOOTSTRAP_ON_START false
    if [ -n "${EXTRA_ENV_FILE:-}" ]; then
      cat "$EXTRA_ENV_FILE" >>"$DIR/.env"
    fi
    # That release's installer names only the base file.
    sed -i 's/-f docker-compose\.yml/-f docker-compose.yml -f docker-compose.override.yml/g' "$DIR/scripts/install.sh"
    (
      cd "$DIR"
      POSTGRES_APP_PASSWORD="$(openssl rand -hex 16)"
      INSTALL_ADMIN_PASSWORD="$(openssl rand -hex 12)"
      export POSTGRES_APP_PASSWORD INSTALL_ADMIN_PASSWORD
      INSTALL_REUSE_ENV=1 INSTALL_HOST=https://localhost INSTALL_TLS_EMAIL=admin@example.com INSTALL_ADMIN_EMAIL=admin@example.com \
        bash scripts/install.sh --no-prompt
    )
    [ "$(env_value AUTO_MIGRATE)" = false ] || die "install.sh did not set AUTO_MIGRATE=false"
    compose exec -T -e APP_ENV=demo backend python -m scripts.seed_demo >/dev/null
    rows >"$DIR/.seeded-rows"
    echo "projects and findings: $(cat "$DIR/.seeded-rows")"
    case "$(cat "$DIR/.seeded-rows")" in 0\ * | *\ 0) die "the demo seed left no project or no finding" ;; esac
    ;;

  through)
    stop="${1:?through needs the stop tag}"
    block="$(python3 - "$GUIDE" "$GUIDE_BLOCK" "${GUIDE_BLOCK}-migrate" <<'PYTHON'
import sys
text = open(sys.argv[1], encoding="utf-8").read()
# The guide runs both blocks in one shell: the second uses the first's variable.
for block_id in sys.argv[2:]:
    _, found, rest = text.partition(f"<!-- docs-uat: id={block_id} ")
    if not found:
        sys.exit(f"no block {block_id} in {sys.argv[1]}")
    print(rest.split("```bash\n", 1)[1].split("\n```", 1)[0])
PYTHON
)"
    printf 'from %s:\n%s\n' "$GUIDE" "$block"
    git rev-parse -q --verify "refs/tags/v${stop}" >/dev/null \
      || git fetch --no-tags --depth=1 origin "refs/tags/v${stop}:refs/tags/v${stop}"
    git -C "$DIR" checkout -q -f "v${stop}"
    set_env IMAGE_TAG "$stop"
    (cd "$DIR" && bash -euo pipefail -c "$block")
    assert_state "$stop" 0116
    move() { compose exec -T backend python -m scripts.sca_verdict_cutover "$@"; }
    # Exits 1 while something is left for --finalize, and for a failure too.
    status=0
    summary="$(move 2>&1)" || status=$?
    printf '%s\n' "$summary"
    if [ "$status" -ne 0 ]; then
      { [ "$status" -eq 1 ] && grep -q '^pairs_failed: 0' <<<"$summary" && grep -q '^pairs_left: [1-9]' <<<"$summary"; } \
        || die "the verdict move failed (exit ${status})"
    fi
    move --finalize
    move --check
    ;;

  head)
    registry="${1:?head needs the registry}"
    tag="${2:?head needs the image tag}"
    expected="$(python3 scripts/ci/alembic_head.py apps/backend/alembic/versions)"
    git -C "$DIR" checkout -q -f "$(git rev-parse HEAD)"
    set_env IMAGE_REGISTRY "$registry"
    set_env IMAGE_TAG "$tag"
    (cd "$DIR" && bash scripts/upgrade.sh)
    assert_state "$tag" "$expected"

    backup_as_runtime_role "after the upgrade"
    privileges="$(runtime_privileges)"
    [ -n "$privileges" ] || die "the runtime role has no privileges after the upgrade"

    (cd "$DIR" && BACKUP_DIR=backups/roles bash scripts/backup.sh --no-prune)
    restore_and_check roles

    # The daily job's backup holds no privileges: restore.sh keeps the ones the
    # database has. Copied out of its volume as the backup guide says.
    name="$(compose exec -T worker-default python -c 'from tasks.backup import _run_backup
print("backup=" + _run_backup(None, kind="auto", actor_user_id=None)["name"])' | tr -d '\r' | sed -n 's/^backup=//p')"
    [ -n "$name" ] || die "the daily backup left no name"
    docker cp "$(compose ps -q worker-default):/opt/trustedoss/backups/${name}" "$DIR/backups/daily"
    ! gunzip -c "$DIR/backups/daily/postgres.sql.gz" | grep -q '^GRANT ' \
      || die "the daily backup holds privileges, so this does not cover a backup without them"
    restore_and_check daily
    ;;

  *)
    usage
    ;;
esac
echo "${COMMAND}: ok"
