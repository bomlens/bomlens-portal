#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - the SCA verdict contract across the 0.30.1 required stop
# (stage 2b, units 2b-13 and 2b-17).
#
# Usage:
#   scripts/ci/sca-cutover-smoke.sh judge    <base-url> <state-file>
#   scripts/ci/sca-cutover-smoke.sh refused  <state-file>
#   scripts/ci/sca-cutover-smoke.sh finish   <base-url> <state-file>
#   scripts/ci/sca-cutover-smoke.sh contract <state-file>
#
# `judge`, `refused` and `finish` run against the PREVIOUS release, 0.30.x,
# whose schema is at 0116; `contract` runs on the upgraded stack.
#
# `judge`: the mock scan backend reports its one CVE against a package its
# mock SBOM does not list, so the seeded scan has no vulnerability finding.
# `judge` writes one with SQL on the seeded scan's component, then gives it a
# person's verdict (`analyzing`) through the API and adds its id to the state
# file. The verdict lives on the scan's row: nobody armed the cutover beat.
#
# `refused`: the old release's `--check` exits 1 and lists the seeded pair,
# and scripts/upgrade.sh from this checkout stops at its contract check with
# no backup, no pull, no new .env and every container as it was.
#
# `finish`: what the 0.30.1 notes tell an operator to do. A run of the
# cutover script moves what it can, `--finalize` takes what the move refuses,
# and `--check` exits 0. The verdict then reads from the finding layer.
#
# `contract`: the new `--check` exits 0 (the contract is applied) and the
# removed `--finalize` is a usage error; the columns migration 0117 drops are
# gone while what the scan observed stays; the identity row holds the
# person's verdict written before the upgrade, and the API reads it.
#
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD, POSTGRES_USER, POSTGRES_DB, and
# DOMAIN (contract). `refused` runs scripts/upgrade.sh with the caller's
# IMAGE_TAG and COMPOSE_FILE.
set -euo pipefail

COMMAND="${1:?usage: sca-cutover-smoke.sh <judge|refused|finish|contract> ...}"

: "${ADMIN_EMAIL:?ADMIN_EMAIL must be set}"
: "${ADMIN_PASSWORD:?ADMIN_PASSWORD must be set}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

json_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

container() {
  docker ps -q --filter "label=com.docker.compose.service=$1"
}

psql_value() {
  docker exec "$(container postgres)" psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" \
    -v ON_ERROR_STOP=1 -qtAc "$1" | tr -d '[:space:]'
}

# A state file value that goes into SQL: a UUID, or the script stops.
uuid_field() {
  local value
  value="$(json_field "$1" "$2")"
  if ! [[ "$value" =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
    echo "::error::$2 in the state file is not a UUID" >&2
    return 1
  fi
  printf '%s' "$value"
}

# The body is written by python from the environment, so a password with a
# quote or a backslash is sent as it is and never appears in curl's argv.
login_body() {
  python3 - "$WORK_DIR/login-body.json" <<'PY'
import json, os, sys

with open(sys.argv[1], "w") as body:
    json.dump({"email": os.environ["ADMIN_EMAIL"], "password": os.environ["ADMIN_PASSWORD"]}, body)
PY
}

judge() {
  local base_url="${1:?usage: sca-cutover-smoke.sh judge <base-url> <state-file>}"
  local state_file="${2:?usage: sca-cutover-smoke.sh judge <base-url> <state-file>}"
  : "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  local project scan status finding inserted
  project="$(uuid_field "$state_file" project_id)"
  scan="$(uuid_field "$state_file" scan_id)"

  # Columns as of 0.30.x (schema 0116): the rest have defaults. 0117 drops
  # status and first_detected_at, so this runs on the previous release only.
  inserted="$(psql_value "
    WITH cv AS (
      SELECT component_version_id FROM scan_components
      WHERE scan_id = '${scan}' ORDER BY component_version_id LIMIT 1
    ), v AS (
      INSERT INTO vulnerabilities (external_id, source, severity, summary)
      VALUES ('CVE-2024-UPGRADE-UAT-0001', 'trivy', 'high', 'Seeded by upgrade-uat')
      ON CONFLICT (external_id) DO UPDATE SET summary = EXCLUDED.summary
      RETURNING id
    )
    INSERT INTO vulnerability_findings
      (scan_id, component_version_id, vulnerability_id, status, fixed_version, first_detected_at)
    SELECT '${scan}', cv.component_version_id, v.id, 'new', '1.0.1', now() FROM cv, v
    RETURNING id")"
  if [ -z "$inserted" ]; then
    echo "::error::the seeded scan has no component to give a vulnerability finding"
    return 1
  fi
  echo "seeded vulnerability finding ${inserted}"

  login_body
  curl -fsS -o "$WORK_DIR/login.json" -X POST "${base_url}/auth/login" \
    -H "Content-Type: application/json" --data "@$WORK_DIR/login-body.json"
  TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
  echo "::add-mask::${TOKEN}"

  # The previous release's API lists it, so the verdict below goes through
  # the same path as a person's.
  curl -fsS -o "$WORK_DIR/vulns.json" \
    "${base_url}/v1/projects/${project}/vulnerabilities?status=new" \
    -H "Authorization: Bearer ${TOKEN}"
  finding="$(python3 - "$WORK_DIR/vulns.json" "$inserted" <<'PY'
import json, sys

ids = [item["id"] for item in json.load(open(sys.argv[1]))["items"]]
print(sys.argv[2] if sys.argv[2] in ids else "")
PY
)"
  if [ -z "$finding" ]; then
    echo "::error::the previous release does not list the seeded vulnerability finding"
    cat "$WORK_DIR/vulns.json"
    return 1
  fi

  status="$(curl -sS -o "$WORK_DIR/answer" -w '%{http_code}' -X PATCH \
    "${base_url}/v1/vulnerability_findings/${finding}/status" \
    -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
    -d '{"status":"analyzing","justification":"upgrade-uat: a verdict on the scan row before the move"}')"
  if [ "$status" != "200" ]; then
    echo "::error::the status change returned HTTP ${status}, expected 200"
    cat "$WORK_DIR/answer"
    return 1
  fi
  python3 - "$state_file" "$finding" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as fh:
    state = json.load(fh)
state["finding_id"] = sys.argv[2]
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(state, fh, indent=2)
print("finding with a person's verdict:", sys.argv[2])
PY
}



# The cutover script in whichever backend runs now (the previous release's
# before the upgrade, this checkout's after it); prints its output and
# returns its exit code.
script() {
  local code=0
  docker exec "$(container backend)" python -m scripts.sca_verdict_cutover "$@" \
    > "$WORK_DIR/script.out" 2>&1 || code=$?
  cat "$WORK_DIR/script.out"
  return "$code"
}

# How many backups upgrade.sh has taken. The directory exists only after the
# first one, and under pipefail a find over a missing directory would end
# the script, so a missing directory counts as none.
backup_count() {
  if [ -d backups ]; then
    find backups -mindepth 1 -maxdepth 1 | wc -l | tr -d ' '
  else
    echo 0
  fi
}

# Every container with its id, image and state: what `refused` compares.
container_snapshot() {
  docker ps -a --no-trunc \
    --format '{{.ID}} {{.Image}} {{.State}} {{.Label "com.docker.compose.service"}}' | sort
}

# Extra curl options for read_verdict (the TLS front door after the upgrade).
CURL_OPTS=()

# Logs in at <base-url> and reads the finding's detail; fails unless the
# person's verdict reads from the finding layer as `analyzing`.
read_verdict() {
  local base_url="$1" finding="$2" when="$3"
  login_body
  curl -fsS ${CURL_OPTS[@]+"${CURL_OPTS[@]}"} -o "$WORK_DIR/login.json" -X POST "${base_url}/auth/login" \
    -H "Content-Type: application/json" --data "@$WORK_DIR/login-body.json"
  TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
  echo "::add-mask::${TOKEN}"
  curl -fsS ${CURL_OPTS[@]+"${CURL_OPTS[@]}"} -o "$WORK_DIR/finding.json" \
    "${base_url}/v1/vulnerability_findings/${finding}" -H "Authorization: Bearer ${TOKEN}"
  python3 - "$WORK_DIR/finding.json" "$when" <<'PY'
import json, sys

detail = json.load(open(sys.argv[1]))
got = (detail.get("verdict_cut_over"), detail.get("verdict_status"))
if got != (True, "analyzing"):
    sys.exit(f"::error::{sys.argv[2]} the finding reads verdict_cut_over, verdict_status = {got}")
print(f"{sys.argv[2]} the person's verdict reads from the finding layer:", got)
PY
}

refused() {
  local state_file="${1:?usage: sca-cutover-smoke.sh refused <state-file>}"
  : "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  local project revision code before after backups_before backups_after
  project="$(uuid_field "$state_file" project_id)"
  revision="$(psql_value 'select version_num from alembic_version')"
  if [ "$revision" != "0116" ]; then
    echo "::error::the previous release left schema ${revision}; this check needs 0.30.x (0116)"
    return 1
  fi

  # 1. The previous release's own check refuses and names the seeded pair.
  # Nobody armed the beat, so it moved nothing.
  code=0
  script --check || code=$?
  if [ "$code" != "1" ]; then
    echo "::error::--check of the previous release exited ${code}, expected 1 while the pair is left"
    return 1
  fi
  grep -Eq "^left project_id=${project} check_type=sca reason=(pending|unlinked_rows)$" "$WORK_DIR/script.out" \
    || { echo "::error::--check does not list the seeded pair as left to move"; return 1; }

  # 2. upgrade.sh stops at its contract check, before the registry step, the
  # backup and the pull, and leaves every container, the schema, the backups
  # and the (absent) .env as they were.
  if [ -e .env ]; then
    echo "::error::.env exists before upgrade.sh runs, so its absence afterwards would prove nothing"
    return 1
  fi
  before="$(container_snapshot)"
  backups_before="$(backup_count)"
  code=0
  bash scripts/upgrade.sh > "$WORK_DIR/upgrade.log" 2>&1 || code=$?
  cat "$WORK_DIR/upgrade.log"
  if [ "$code" = "0" ]; then
    echo "::error::upgrade.sh succeeded over a database the contract refuses"
    return 1
  fi
  grep -Fq "the SCA verdict cutover is not finished on this installation" "$WORK_DIR/upgrade.log" \
    || { echo "::error::upgrade.sh failed, but not at its SCA verdict contract check"; return 1; }
  grep -Eq "^  left project_id=${project} check_type=sca reason=" "$WORK_DIR/upgrade.log" \
    || { echo "::error::upgrade.sh did not show the old release's --check naming the seeded pair"; return 1; }
  for later in "Image registry" "Pre-upgrade backup" "images pulled"; do
    if grep -Fq "$later" "$WORK_DIR/upgrade.log"; then
      echo "::error::upgrade.sh went on to '${later}' after the contract check refused"
      return 1
    fi
  done
  after="$(container_snapshot)"
  if [ "$before" != "$after" ]; then
    echo "::error::containers changed although upgrade.sh refused"
    diff <(printf '%s\n' "$before") <(printf '%s\n' "$after") || true
    return 1
  fi
  if [ "$(psql_value 'select version_num from alembic_version')" != "0116" ]; then
    echo "::error::the schema moved although upgrade.sh refused"
    return 1
  fi
  backups_after="$(backup_count)"
  if [ "$backups_after" != "$backups_before" ]; then
    echo "::error::upgrade.sh took a backup (${backups_before} -> ${backups_after}) although it refused"
    return 1
  fi
  if [ -e .env ]; then
    echo "::error::upgrade.sh wrote .env although it refused"
    return 1
  fi
  echo "upgrade.sh refused the unfinished database and changed nothing"
}

finish() {
  local base_url="${1:?usage: sca-cutover-smoke.sh finish <base-url> <state-file>}"
  local state_file="${2:?usage: sca-cutover-smoke.sh finish <base-url> <state-file>}"
  : "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  local project finding code cut_at
  project="$(uuid_field "$state_file" project_id)"
  finding="$(uuid_field "$state_file" finding_id)"

  # A run moves the pairs it can; --finalize takes the ones the move refuses.
  # Either may exit 1 while something is left, so only --check decides.
  code=0
  script || code=$?
  echo "the cutover run exited ${code}"
  code=0
  script --finalize || code=$?
  echo "--finalize exited ${code}"

  code=1
  for i in $(seq 1 12); do
    code=0
    script --check || code=$?
    [ "$code" = "0" ] && break
    echo "waiting for --check to pass (${i}/12)"
    sleep 5
  done
  if [ "$code" != "0" ]; then
    echo "::error::--check of the previous release still exits ${code} after the run and --finalize"
    return 1
  fi
  grep -Fxq "pairs_left: 0" "$WORK_DIR/script.out" \
    || { echo "::error::--check does not report pairs_left: 0"; return 1; }
  grep -Fxq "approvals_left_finding_id: 0" "$WORK_DIR/script.out" \
    || { echo "::error::--check does not report approvals_left_finding_id: 0"; return 1; }
  cut_at="$(psql_value "select count(*) from security_check_judgment_states
    where project_id = '${project}' and check_type = 'sca' and sca_verdict_cutover_at is not null")"
  if [ "$cut_at" != "1" ]; then
    echo "::error::the seeded pair has no cutover time although --check passed"
    return 1
  fi
  read_verdict "$base_url" "$finding" "before the upgrade,"
}

contract() {
  local state_file="${1:?usage: sca-cutover-smoke.sh contract <state-file>}"
  : "${DOMAIN:?}" "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  local finding code columns approvals archive verdict
  finding="$(uuid_field "$state_file" finding_id)"

  # 1. The new check passes by revision; the move's commands are gone.
  code=0
  script --check || code=$?
  if [ "$code" != "0" ]; then
    echo "::error::--check exited ${code} after the upgrade, expected 0"
    return 1
  fi
  grep -Fxq "contract: applied, nothing to check" "$WORK_DIR/script.out" \
    || { echo "::error::--check does not say the contract is applied"; return 1; }
  code=0
  script --finalize || code=$?
  if [ "$code" != "2" ]; then
    echo "::error::--finalize exited ${code} after the upgrade, expected the usage error 2"
    return 1
  fi

  # 2. The columns 0117 drops are gone; the columns it keeps are there, so
  # an empty or misread column list cannot pass.
  columns="$(psql_value "select string_agg(column_name, ',' order by column_name)
    from information_schema.columns
    where table_schema = 'public' and table_name = 'vulnerability_findings'")"
  approvals="$(psql_value "select string_agg(column_name, ',' order by column_name)
    from information_schema.columns
    where table_schema = 'public' and table_name = 'transition_approvals'")"
  archive="$(psql_value "select to_regclass('public.vulnerability_finding_verdict_archive') is not null")"
  python3 - apps/backend/alembic/versions/0117_sca_verdict_contract.py "$columns" "$approvals" "$archive" <<'PY'
import ast, sys

tree = ast.parse(open(sys.argv[1], encoding="utf-8").read())
dropped = next(
    ast.literal_eval(node.value)
    for node in ast.walk(tree)
    if isinstance(node, ast.AnnAssign)
    and isinstance(node.target, ast.Name)
    and node.target.id == "DROPPED_COLUMNS"
)
findings = set(filter(None, sys.argv[2].split(",")))
approvals = set(filter(None, sys.argv[3].split(",")))
problems = []
if len(dropped) < 10:
    problems.append(f"read only {len(dropped)} dropped column names from the migration")
if left := sorted(set(dropped) & findings):
    problems.append(f"vulnerability_findings still has {left}")
if missing := sorted({"security_finding_id", "fixed_version", "scan_id"} - findings):
    problems.append(f"vulnerability_findings lost {missing}")
if "finding_id" in approvals:
    problems.append("transition_approvals still has finding_id")
if "security_finding_id" not in approvals:
    problems.append("transition_approvals has no security_finding_id")
if sys.argv[4] != "t":
    problems.append("vulnerability_finding_verdict_archive does not exist")
if problems:
    sys.exit("::error::" + "; ".join(problems))
print(f"0117 dropped {len(dropped)} columns of vulnerability_findings and transition_approvals.finding_id")
PY

  # 3. The verdict given on the previous release is on the identity row the
  # scan row links to, and the API reads it from there.
  verdict="$(psql_value "select sf.status from vulnerability_findings vf
    join security_findings sf on sf.id = vf.security_finding_id
    where vf.id = '${finding}'")"
  if [ "$verdict" != "analyzing" ]; then
    echo "::error::the identity row of the seeded finding holds '${verdict}', expected analyzing"
    return 1
  fi
  CURL_OPTS=(--insecure --resolve "${DOMAIN}:443:127.0.0.1")
  read_verdict "https://${DOMAIN}" "$finding" "after the upgrade,"
}

case "$COMMAND" in
  judge) judge "${2:-}" "${3:-}" ;;
  refused) refused "${2:-}" ;;
  finish) finish "${2:-}" "${3:-}" ;;
  contract) contract "${2:-}" ;;
  *) echo "::error::unknown command '${COMMAND}' (expected judge, refused, finish or contract)"; exit 1 ;;
esac
