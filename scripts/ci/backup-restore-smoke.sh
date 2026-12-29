#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - backup.sh and restore.sh checks for upgrade-uat.yml (#568).
#
# Usage, from the checkout root of a running compose stack:
#   scripts/ci/backup-restore-smoke.sh private-ca
#   scripts/ci/backup-restore-smoke.sh ca-check
#   scripts/ci/backup-restore-smoke.sh damaged    <backup-dir> <state-file>
#   scripts/ci/backup-restore-smoke.sh interrupted <backup-dir> <state-file>
#   scripts/ci/backup-restore-smoke.sh legacy-backup  <previous-tag> <state-file>
#   scripts/ci/backup-restore-smoke.sh legacy-restore <state-file>
#   scripts/ci/backup-restore-smoke.sh in-app         <state-file>
#
# private-ca     Mounts a throwaway private CA the way the admin guide's
#                private CA page says (docker-compose.override.yml next to
#                docker-compose.yml), checks that compose_args_from_env picks
#                that file up, applies it with the guide's own commands, and
#                checks every service the override names trusts the CA.
# ca-check       After backup.sh and restore.sh ran with the override (the
#                workflow runs both under set -e and pipefail, so an error
#                fails the step): every service the override names, started
#                again by restore.sh, has the CA mounted and trusts it.
# damaged        restore.sh refuses a damaged copy of a good backup and keeps
#                the database: a truncated dump the checksums catch, the same
#                dump under a manifest with no checksums (gzip -t catches it),
#                a dump cut at a line boundary inside a COPY (it has no
#                closing block from pg_dump), and a whole dump with one broken
#                COPY row (psql fails part way and the transaction rolls back).
# interrupted    While the psql of one restore.sh waits for a lock, a second
#                restore.sh is refused and stops nothing. The first is then
#                killed: its psql rolls back and its container ends.
# legacy-backup  Runs the previous release's own scripts/backup.sh against the
#                previous release's running stack, with a file where that
#                release keeps the workspace: a host directory before
#                0.31.0, /workspace of the backend from then on.
# legacy-restore Restores that backup with this tree's restore.sh on the
#                upgraded stack, after emptying the schema as the upgrade
#                guide's Rollback does, and checks the data comes back.
# in-app         Takes a backup through /v1/admin/backup (the worker image's
#                pg_dump, which writes `\restrict`), downloads it as an
#                operator would, restores it with restore.sh, and checks a
#                change made after the backup is undone and the CA still holds.
set -euo pipefail

COMMAND="${1:?usage: backup-restore-smoke.sh <private-ca|ca-check|damaged|interrupted|legacy-backup|legacy-restore|in-app> ...}"
shift

# The services the admin guide's override mounts the CA into, plus
# worker-engine, which the guide asks for when the BomLens engine runs.
CA_SERVICES=(backend worker-scan worker-build worker-default beat worker-engine)
CA_NAME="BomLens UAT Private CA"
CA_BUNDLE=/etc/ssl/corp/ca-bundle.pem
# The override file and the commands that apply it are read from the guide,
# so the job runs what an operator is told to run.
CA_GUIDE=docs-site/docs/admin-guide/private-ca.md

# Prints the fenced block of the guide that follows the docs-uat annotation
# with this id, or, given `first-line:<text>`, the first block whose first line
# is that text.
guide_block() {
  python3 - "$CA_GUIDE" "$1" <<'PYTHON'
import sys
lines = open(sys.argv[1], encoding="utf-8").read().split("\n")
key = sys.argv[2]
start = None
for i, line in enumerate(lines):
    if key.startswith("first-line:"):
        if line.startswith("```") and i + 1 < len(lines) and lines[i + 1] == key[len("first-line:"):]:
            start = i + 1
            break
    elif line.startswith("<!-- docs-uat: id=" + key + " "):
        start = next(j for j in range(i + 1, len(lines)) if lines[j].startswith("```")) + 1
        break
if start is None:
    sys.exit(f"no block {key!r} in {sys.argv[1]}")
end = next(j for j in range(start, len(lines)) if lines[j].startswith("```"))
print("\n".join(lines[start:end]))
PYTHON
}

die() { echo "::error::$*"; exit 1; }

container_of() {
  docker ps -q --filter "label=com.docker.compose.service=$1" | head -1
}

psql_value() {
  docker exec "$(container_of postgres)" \
    psql -U "${POSTGRES_USER:-trustedoss}" -d "${POSTGRES_DB:-trustedoss}" -tAc "$1" | tr -d '[:space:]'
}

# docker-compose as an operator's shell runs it, and as the scripts do: with
# .env read over this job's environment. Otherwise a value the job sets, such
# as WORKER_CPU_LIMIT, differs from .env and compose recreates postgres, which
# docker-compose 1.29 cannot do on this Docker Engine.
compose() {
  # shellcheck disable=SC1091
  ( set -a; . ./.env; set +a; docker-compose "$@" )
}

project_id_from() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["project_id"])' "$1"
}

# Every service the override names is running, has the CA in SSL_CERT_FILE,
# and trusts it: Python's default context reads SSL_CERT_FILE, as the
# portal's own outbound calls do, so the authority has to be in what it loaded.
check_ca() {
  local when="$1" service id names
  for service in "${CA_SERVICES[@]}"; do
    id="$(container_of "$service")"
    [ -n "$id" ] || die "${service} is not running ${when}"
    [ "$(docker exec "$id" printenv SSL_CERT_FILE)" = /etc/ssl/corp-ca.pem ] \
      || die "${service} has no SSL_CERT_FILE from the override ${when}"
    names="$(docker exec "$id" python3 -c 'import ssl
for cert in ssl.create_default_context().get_ca_certs():
    print(dict(part[0] for part in cert["subject"]).get("commonName", ""))')"
    grep -qxF "$CA_NAME" <<<"$names" || die "${service} does not trust the private CA ${when}"
    echo "${service} (${id:0:12}) trusts ${CA_NAME}"
  done
}

# The compose files the scripts resolve, printed as one line.
resolved_compose_args() {
  # shellcheck disable=SC2016 # expanded by the inner shell
  env -u COMPOSE_FILE bash -c \
    'source scripts/lib/compose_args.sh; compose_args_from_env; echo "${COMPOSE_ARGS[*]}"'
}

case "$COMMAND" in
  private-ca)
    [ -z "${COMPOSE_FILE:-}" ] || die "COMPOSE_FILE is set, so docker-compose would not read the override"
    ! grep -qE '^COMPOSE_FILE=' .env || die ".env sets COMPOSE_FILE, so docker-compose would not read the override"
    work="${RUNNER_TEMP:?}/private-ca"
    mkdir -p "$work"
    openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj "/CN=${CA_NAME}" \
      -keyout "$work/ca.key" -out "$work/ca.pem" 2>/dev/null
    # The guide's bundle: the private authority and the public roots in one file.
    sudo mkdir -p "$(dirname "$CA_BUNDLE")"
    cat "$work/ca.pem" /etc/ssl/certs/ca-certificates.crt | sudo tee "$CA_BUNDLE" >/dev/null
    sudo chmod 644 "$CA_BUNDLE"
    # The guide's file as it is, plus worker-engine, which its next paragraph
    # asks for when the BomLens engine runs (the default).
    override="$(guide_block 'first-line:# docker-compose.override.yml')"
    grep -qF -- "- ${CA_BUNDLE}:/etc/ssl/corp-ca.pem:ro" <<<"$override" \
      || die "the guide's override no longer mounts ${CA_BUNDLE}"
    {
      printf '%s\n' "$override"
      printf '  worker-engine:\n    volumes:\n      - %s:/etc/ssl/corp-ca.pem:ro\n    environment: *corp-ca-env\n' "$CA_BUNDLE"
      # The stack was started with this, so the scripts need it too.
      cat scripts/ci/loopback-ports.yml
    } > docker-compose.override.yml
    cat docker-compose.override.yml
    args="$(resolved_compose_args)"
    echo "compose_args_from_env: ${args}"
    [ "$args" = "-f docker-compose.yml -f docker-compose.override.yml" ] \
      || die "compose_args_from_env returned '${args}', not docker-compose.yml and docker-compose.override.yml"
    # Applied with the guide's own commands, run as they stand there: plain
    # `docker-compose`, which reads the override, in a shell with .env read.
    apply="$(guide_block private-ca-apply)"
    [ -n "$(tr -d '[:space:]' <<<"$apply")" ] || die "the guide's private-ca-apply block is empty"
    printf 'from %s:\n%s\n' "$CA_GUIDE" "$apply"
    # shellcheck disable=SC1091
    ( set -a; . ./.env; set +a; bash -euo pipefail -c "$apply" )
    healthy=0
    for _ in $(seq 1 60); do
      if docker exec "$(container_of backend)" curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
        healthy=1
        break
      fi
      sleep 3
    done
    [ "$healthy" = 1 ] || die "the backend did not become healthy after the guide's commands"
    # The guide's commands must have put the CA in effect: if they recreated
    # nothing, the containers still run without it.
    check_ca "after the guide's commands"
    ;;

  ca-check)
    check_ca "after restore.sh"
    ;;

  damaged)
    good="${1:?damaged needs a backup dir}"
    state="${2:?damaged needs the state file}"
    project="$(project_id_from "$state")"
    work="${RUNNER_TEMP:?}/damaged"
    rm -rf "$work"
    mkdir -p "$work"
    tables_before="$(psql_value "select count(*) from information_schema.tables where table_schema = 'public'")"
    [ "$(psql_value "select count(*) from projects where id = '${project}'")" = 1 ] \
      || die "the seeded project is not in the database before the damaged restores"

    expect_refused() {
      # $1 case name, $2 backup dir, $3 the message restore.sh must give.
      local name="$1" dir="$2" message="$3" code=0 log="$work/$1.log"
      bash scripts/restore.sh --confirm "$dir" >"$log" 2>&1 || code=$?
      cat "$log"
      [ "$code" -ne 0 ] || die "${name}: restore.sh exited 0 on a damaged backup"
      grep -qF "$message" "$log" || die "${name}: restore.sh did not say '${message}'"
      [ "$(psql_value "select count(*) from projects where id = '${project}'")" = 1 ] \
        || die "${name}: the seeded project is gone after the refused restore"
      [ "$(psql_value "select count(*) from information_schema.tables where table_schema = 'public'")" = "$tables_before" ] \
        || die "${name}: the refused restore changed the schema"
    }
    drop_checksums() {
      python3 - "$1/manifest.json" <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    manifest = json.load(fh)
manifest.pop("checksums", None)
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(manifest, fh, indent=2)
PYTHON
    }

    # 1 and 2 are refused before anything stops: same containers, same ids.
    running_before="$(docker ps -q --no-trunc | sort)"
    cp -r "$good" "$work/truncated"
    head -c 2000 "$good/postgres.sql.gz" > "$work/truncated/postgres.sql.gz"
    expect_refused truncated "$work/truncated" "checksum mismatch on postgres.sql.gz"
    [ "$(docker ps -q --no-trunc | sort)" = "$running_before" ] \
      || die "truncated: restore.sh stopped or replaced a container before refusing"

    cp -r "$work/truncated" "$work/truncated-no-checksums"
    drop_checksums "$work/truncated-no-checksums"
    expect_refused truncated-no-checksums "$work/truncated-no-checksums" \
      "postgres.sql.gz is damaged: it does not read to the end"
    [ "$(docker ps -q --no-trunc | sort)" = "$running_before" ] \
      || die "truncated-no-checksums: restore.sh stopped or replaced a container before refusing"

    gunzip -c "$good/postgres.sql.gz" > "$work/full.sql"
    line="$(grep -n '^COPY public\.projects ' "$work/full.sql" | head -1 | cut -d: -f1)"
    [ -n "$line" ] || die "the dump has no COPY for projects"

    # 3 is what pg_dump leaves when it stops part way: a valid gzip that ends
    # after a whole row. psql would end the COPY there and commit the rest.
    cp -r "$good" "$work/cut-at-line-boundary"
    drop_checksums "$work/cut-at-line-boundary"
    head -n "$((line + 1))" "$work/full.sql" | gzip > "$work/cut-at-line-boundary/postgres.sql.gz"
    expect_refused cut-at-line-boundary "$work/cut-at-line-boundary" \
      "are not pg_dump's closing block"
    [ "$(docker ps -q --no-trunc | sort)" = "$running_before" ] \
      || die "cut-at-line-boundary: restore.sh stopped or replaced a container before refusing"

    # 4 is whole, so restore.sh stops the app and replays it. The first row of
    # projects keeps only part of its first column: psql fails there, after
    # the dump's DROP statements ran, and the transaction has to undo them.
    cp -r "$good" "$work/bad-row-mid-copy"
    drop_checksums "$work/bad-row-mid-copy"
    { head -n "$line" "$work/full.sql"
      sed -n "$((line + 1))p" "$work/full.sql" | cut -f1 | cut -c1-10
      tail -n "+$((line + 2))" "$work/full.sql"; } \
      | gzip > "$work/bad-row-mid-copy/postgres.sql.gz"
    rm -f "$work/full.sql"
    expect_refused bad-row-mid-copy "$work/bad-row-mid-copy" "the database restore failed and was rolled back"
    grep -qF "this backup records no checksums" "$work/bad-row-mid-copy.log" \
      || die "bad-row-mid-copy: restore.sh did not warn that the manifest records no checksums"
    echo "all four damaged backups were refused and the database was kept"
    ;;

  interrupted)
    good="${1:?interrupted needs a backup dir}"
    state="${2:?interrupted needs the state file}"
    project="$(project_id_from "$state")"
    work="${RUNNER_TEMP:?}/interrupted"
    mkdir -p "$work"
    label="label=bomlens-portal.restore=$(pwd -P)"
    renamed="renamed-before-the-interrupted-restore"
    docker exec "$(container_of postgres)" psql -U "${POSTGRES_USER:-trustedoss}" -d "${POSTGRES_DB:-trustedoss}" \
      -v ON_ERROR_STOP=1 -c "update projects set name = '${renamed}' where id = '${project}'"
    # Holds the replay at its first statement on projects.
    docker exec "$(container_of postgres)" psql -U "${POSTGRES_USER:-trustedoss}" -d "${POSTGRES_DB:-trustedoss}" \
      -c "set application_name = 'uat-lock'; begin; select count(*) from projects; select pg_sleep(600)" >/dev/null 2>&1 &
    bash scripts/restore.sh --confirm "$good" >"$work/first.log" 2>&1 &
    first=$!
    waits=0
    for _ in $(seq 1 120); do
      waits="$(psql_value "select count(*) from pg_stat_activity where application_name = 'bomlens-portal-restore' and wait_event_type = 'Lock'")"
      [ "$waits" = 1 ] && break
      sleep 2
    done
    [ "$waits" = 1 ] || { cat "$work/first.log"; die "the first restore did not reach the lock"; }
    running_before="$(docker ps -q --no-trunc | sort)"
    code=0
    bash scripts/restore.sh --confirm "$good" >"$work/second.log" 2>&1 || code=$?
    cat "$work/second.log"
    [ "$code" -ne 0 ] || die "a second restore ran beside the first"
    grep -qF "the psql of another restore still runs" "$work/second.log" \
      || die "the second restore was not refused for the first one"
    [ "$(docker ps -q --no-trunc | sort)" = "$running_before" ] \
      || die "the refused restore stopped or replaced a container"
    kill -9 "$first"
    wait "$first" 2>/dev/null || true
    psql_value "select pg_terminate_backend(pid) from pg_stat_activity where application_name = 'uat-lock'" >/dev/null
    for _ in $(seq 1 60); do
      [ -n "$(docker ps -q --filter "$label")" ] || break
      sleep 2
    done
    [ -z "$(docker ps -q --filter "$label")" ] || die "the psql of the killed restore still runs"
    [ "$(psql_value "select name from projects where id = '${project}'")" = "$renamed" ] \
      || die "the killed restore changed the database"
    echo "the second restore was refused and the killed one was rolled back"
    ;;

  legacy-backup)
    tag="${1:?legacy-backup needs the previous release tag}"
    state="${2:?legacy-backup needs the state file}"
    previous="${RUNNER_TEMP:?}/previous-release"
    host_workspace="${RUNNER_TEMP}/legacy-workspace"
    out="${RUNNER_TEMP}/legacy-backup"
    project="$(project_id_from "$state")"
    in_backend() { docker exec -u 0 "$(container_of backend)" "$@"; }
    # The project name compose gave the running stack, so the old script's
    # docker-compose calls from another directory reach the same containers.
    compose_project="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$(container_of postgres)")"
    git worktree add --detach "$previous" "v${tag}"
    printf 'WORKSPACE_HOST_PATH=%s\n' "$host_workspace" > "$previous/.env"
    if [ "$(printf '%s\n' 0.31.0 "$tag" | sort -V | head -1)" = 0.31.0 ]; then
      # From 0.31.0 backup.sh reads the workspace through the backend.
      in_backend sh -c 'mkdir -p /workspace/q106 && echo before > /workspace/q106/marker'
      member=workspace/q106/marker
    else
      # Before that it archived WORKSPACE_HOST_PATH on the host. A file there is
      # what a host-path install held.
      mkdir -p "$host_workspace/q106"
      echo before > "$host_workspace/q106/marker"
      member=legacy-workspace/q106/marker
    fi
    (cd "$previous" && COMPOSE_PROJECT_NAME="$compose_project" BACKUP_DIR="$out" \
      bash scripts/backup.sh --no-prune)
    ls -la "$out"
    tar -tzf "$out/workspace.tar.gz" | grep -qx "$member" \
      || die "the previous release's backup does not hold the workspace file"
    [ -s "$out/postgres.sql.gz" ] || die "the previous release's backup has no dump"
    name="$(psql_value "select name from projects where id = '${project}'")"
    [ -n "$name" ] || die "the seeded project has no name"
    python3 - "$state" "$name" "$member" <<'PYTHON'
import json, sys
with open(sys.argv[1], encoding="utf-8") as fh:
    state = json.load(fh)
state["legacy_backup_project_name"] = sys.argv[2]
state["legacy_backup_member"] = sys.argv[3]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(state, fh, indent=2)
PYTHON
    echo "previous release's backup written to ${out}"
    ;;

  legacy-restore)
    state="${1:?legacy-restore needs the state file}"
    backup="${RUNNER_TEMP:?}/legacy-backup"
    project="$(project_id_from "$state")"
    name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["legacy_backup_project_name"])' "$state")"
    in_backend() { docker exec -u 0 "$(container_of backend)" "$@"; }
    # The file the old release had in its workspace: the upgrade keeps it.
    if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1]))["legacy_backup_member"].startswith("workspace/") else 1)' "$state"; then
      [ "$(in_backend cat /workspace/q106/marker)" = before ] \
        || die "the upgrade did not keep the workspace file of the previous release"
    fi
    # Written after the backup: the restore has to undo both.
    docker exec "$(container_of postgres)" psql -U "${POSTGRES_USER:-trustedoss}" -d "${POSTGRES_DB:-trustedoss}" \
      -v ON_ERROR_STOP=1 -c "update projects set name = 'renamed after the backup' where id = '${project}'"
    in_backend sh -c 'rm -rf /workspace/q106 && echo after > /workspace/legacy-after-backup'
    # A dump from an older release cannot drop the tables newer ones depend
    # on, so the schema is emptied first, as the upgrade guide's Rollback does.
    compose rm -fs backend frontend worker-scan worker-build worker-default worker-security-check beat worker-engine
    docker exec "$(container_of postgres)" psql -U "${POSTGRES_USER:-trustedoss}" -d "${POSTGRES_DB:-trustedoss}" \
      -v ON_ERROR_STOP=1 -c 'DROP SCHEMA public CASCADE' -c 'CREATE SCHEMA public' \
      -c 'GRANT USAGE ON SCHEMA public TO PUBLIC'
    log="${RUNNER_TEMP}/legacy-restore.log"
    bash scripts/restore.sh --confirm "$backup" 2>&1 | tee "$log"
    if python3 -c 'import json,sys; sys.exit(0 if json.load(open(sys.argv[1])).get("checksums") else 1)' "$backup/manifest.json"; then
      grep -qF "artifacts match the checksums in manifest.json" "$log" \
        || die "restore.sh did not check the previous release's checksums"
    else
      grep -qF "this backup records no checksums" "$log" \
        || die "restore.sh did not warn that the previous release's manifest records no checksums"
    fi
    grep -qF "database restored" "$log" || die "restore.sh did not restore the database"
    grep -qF "workspace restored" "$log" || die "restore.sh did not restore the workspace"
    # The backend migrates the restored schema forward on start.
    for _ in $(seq 1 60); do
      if in_backend curl -fsS http://localhost:8000/health/ready >/dev/null 2>&1; then
        break
      fi
      sleep 5
    done
    in_backend curl -fsS http://localhost:8000/health/ready >/dev/null \
      || die "the backend did not become ready on the restored database"
    [ "$(in_backend cat /workspace/q106/marker)" = before ] \
      || die "the workspace file from the previous release's backup is not in the workspace volume"
    ! in_backend test -e /workspace/legacy-after-backup \
      || die "a file written after the previous release's backup survived the restore"
    [ "$(psql_value "select name from projects where id = '${project}'")" = "$name" ] \
      || die "the project does not have the name it had when the previous release took the backup"
    expected="$(python3 scripts/ci/alembic_head.py apps/backend/alembic/versions)"
    [ "$(psql_value 'select version_num from alembic_version')" = "$expected" ] \
      || die "the restored database was not migrated to this tree's head"
    [ "$(psql_value "select count(*) from audit_logs where action = 'backup.restored' and user_agent = 'scripts/restore.sh'")" = 1 ] \
      || die "restore.sh did not record the restore in the audit log"
    echo "the previous release's backup restored with this tree's restore.sh"
    ;;

  in-app)
    state="${1:?in-app needs the state file}"
    : "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}" "${DOMAIN:?}"
    project="$(project_id_from "$state")"
    work="${RUNNER_TEMP:?}/in-app"
    mkdir -p "$work"
    api=(curl -sS -f --insecure --resolve "${DOMAIN}:443:127.0.0.1")
    base="https://${DOMAIN}"
    body="$(python3 -c 'import json,sys; print(json.dumps({"email": sys.argv[1], "password": sys.argv[2]}))' \
      "$ADMIN_EMAIL" "$ADMIN_PASSWORD")"
    token="$("${api[@]}" -X POST "${base}/auth/login" -H "Content-Type: application/json" -d "$body" \
      | python3 -c 'import json,sys; print(json.load(sys.stdin)["access_token"])')"
    echo "::add-mask::${token}"
    auth=(-H "Authorization: Bearer ${token}")
    complete_backups() {
      "${api[@]}" "${auth[@]}" "${base}/v1/admin/backup" | python3 -c 'import json,sys
for item in json.load(sys.stdin)["items"]:
    if item["kind"] == "manual" and item["complete"]:
        print(item["name"])'
    }
    before="$(complete_backups)"
    "${api[@]}" "${auth[@]}" -X POST "${base}/v1/admin/backup" >/dev/null
    name=""
    for _ in $(seq 1 60); do
      name="$(comm -13 <(sort <<<"$before") <(complete_backups | sort) | head -1)"
      [ -n "$name" ] && break
      sleep 5
    done
    [ -n "$name" ] || die "the in-app backup did not complete"
    echo "in-app backup: ${name}"
    # As the guide's runbook has it: downloaded from /admin/backup.
    "${api[@]}" "${auth[@]}" -o "$work/backup.tar.gz" "${base}/v1/admin/backup/${name}/download"
    tar -xzf "$work/backup.tar.gz" -C backups
    # The case this covers: psql 17.2 in the postgres image stops at this line.
    gunzip -c "backups/${name}/postgres.sql.gz" \
      | awk 'NR <= 20 && /^\\restrict [A-Za-z0-9]+$/ { found = 1 } END { exit !found }' \
      || die "the in-app dump does not start with \\restrict, so this case would not test the replay"
    original="$(psql_value "select name from projects where id = '${project}'")"
    changed="$(docker exec "$(container_of postgres)" psql -U "${POSTGRES_USER:-trustedoss}" -d "${POSTGRES_DB:-trustedoss}" \
      -v ON_ERROR_STOP=1 -c "update projects set name = 'renamed after the in-app backup' where id = '${project}'")"
    # Exactly one row, or the check after the restore would pass without one.
    [ "$changed" = "UPDATE 1" ] || die "renaming project ${project} after the backup changed '${changed}', not one row"
    log="$work/restore.log"
    bash scripts/restore.sh --confirm "backups/${name}" 2>&1 | tee "$log"
    grep -qF "database restored" "$log" || die "restore.sh did not restore the in-app backup's database"
    [ "$(psql_value "select name from projects where id = '${project}'")" = "$original" ] \
      || die "a change made after the in-app backup survived the restore"
    healthy=0
    for _ in $(seq 1 60); do
      if docker exec "$(container_of backend)" curl -fsS http://localhost:8000/health >/dev/null 2>&1; then
        healthy=1
        break
      fi
      sleep 3
    done
    [ "$healthy" = 1 ] || die "the backend did not come back after restoring the in-app backup"
    check_ca "after restoring the in-app backup"
    echo "the in-app backup restored with restore.sh"
    ;;

  *)
    die "unknown command: ${COMMAND}"
    ;;
esac
