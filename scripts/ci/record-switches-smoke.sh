#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - the record switches on an upgraded stack (unit Q1-10):
# FINDING_HISTORY_ENABLED and POSTURE_SNAPSHOTS_ENABLED are on by default, and
# nothing in this job or the operator's .env sets them. After
# security-findings-smoke.sh has uploaded three findings, this script asserts
# that the stack wrote an episode per finding, closes one finding as a person
# and finds its deadline outcome, and runs the daily snapshot task and finds
# the snapshot row. With a default turned off, each of these fails.
#
# Usage: scripts/ci/record-switches-smoke.sh <state-file>
#   state-file: JSON with "project_id" (written by upgrade-smoke.sh seed).
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD, DOMAIN, POSTGRES_USER, POSTGRES_DB;
# SMOKE_BASE_URL to reach a plain-http backend instead of the proxy.
set -euo pipefail

STATE_FILE="${1:?usage: record-switches-smoke.sh <state-file>}"
: "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}" "${DOMAIN:?}" "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

# SMOKE_BASE_URL names a plain-http backend (install-uat); without it the stack
# is reached through the proxy.
if [ -n "${SMOKE_BASE_URL:-}" ]; then
  BASE_URL="${SMOKE_BASE_URL}"
  CURL=(curl -sS)
else
  BASE_URL="https://${DOMAIN}"
  # The runner has no certificate for the domain; Traefik serves its own.
  CURL=(curl -sS --insecure --resolve "${DOMAIN}:443:127.0.0.1")
fi

json_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

container() {
  docker ps -q --filter "label=com.docker.compose.service=$1"
}

sql() {
  docker exec "$(container postgres)" psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -tAc "$1"
}

project="$(json_field "$STATE_FILE" project_id)"

python3 - "$WORK_DIR/login-body.json" <<'PY'
import json, os, sys

with open(sys.argv[1], "w") as body:
    json.dump({"email": os.environ["ADMIN_EMAIL"], "password": os.environ["ADMIN_PASSWORD"]}, body)
PY
"${CURL[@]}" -f -o "$WORK_DIR/login.json" -X POST "${BASE_URL}/auth/login" \
  -H "Content-Type: application/json" \
  --data "@$WORK_DIR/login-body.json"
TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
echo "::add-mask::${TOKEN}"
AUTH=(-H "Authorization: Bearer ${TOKEN}")

# The three smoke findings opened with the baseline upload: one episode each,
# written in the same transaction as the finding. They are counted by their
# own ids, so rows of other findings cannot satisfy the check.
"${CURL[@]}" -f -o "$WORK_DIR/findings.json" -G "${BASE_URL}/v1/projects/${project}/findings" "${AUTH[@]}" \
  --data-urlencode "check_type=sast" --data-urlencode "pr_only=false" --data-urlencode "limit=50"
python3 - "$WORK_DIR/findings.json" "$WORK_DIR/ids" <<'PY'
import json, sys

items = json.load(open(sys.argv[1]))["items"]
smoke = sorted((i for i in items if i["rule_id"].startswith("smoke.rule.")), key=lambda i: i["rule_id"])
if len(smoke) != 3:
    sys.exit(f"::error::expected three smoke findings, got {len(smoke)}")
open(sys.argv[2], "w").write("\n".join(i["id"] for i in smoke))
PY
mapfile -t smoke_ids < "$WORK_DIR/ids"
id_list="$(printf "'%s'," "${smoke_ids[@]}")"
id_list="${id_list%,}"
finding="${smoke_ids[2]}"

episodes="$(sql "select count(distinct finding_id) from security_finding_episodes where finding_id in (${id_list})")"
if [ "${episodes}" != 3 ]; then
  echo "::error::finding history wrote episodes for ${episodes} of the three smoke findings, expected 3 (FINDING_HISTORY_ENABLED default)"
  exit 1
fi

# A person closes the last one, which has no exception request: its episode
# closes and its deadline outcome is written.
# A new finding moves to analyzing first, then a person closes it.
change_status() {
  local to="$1" body="$2" code
  code="$("${CURL[@]}" -o "$WORK_DIR/closed.json" -w '%{http_code}' -X PATCH \
    "${BASE_URL}/v1/projects/${project}/findings/${finding}/status" "${AUTH[@]}" \
    -H "Content-Type: application/json" -d "$body")"
  if [ "$code" != "200" ]; then
    echo "::error::moving the finding to ${to} returned HTTP ${code}, expected 200"
    cat "$WORK_DIR/closed.json"
    exit 1
  fi
}
change_status analyzing '{"status":"analyzing"}'
change_status false_positive '{"status":"false_positive","justification":"Upgrade smoke: a person closes this finding."}'
outcomes="$(sql "select count(*) from security_finding_deadline_outcomes o join security_finding_episodes e on e.id = o.episode_id where e.finding_id = '${finding}' and o.outcome = 'closed_by_person'")"
if [ "${outcomes}" != 1 ]; then
  echo "::error::expected one closed_by_person deadline outcome after a person closed a finding, found ${outcomes} (FINDING_HISTORY_ENABLED default)"
  exit 1
fi

# The snapshot beat runs hourly; run its task once here, as the beat would.
docker exec "$(container backend)" python -c \
  'from tasks.posture_snapshot import posture_snapshot_task; print(posture_snapshot_task())'
snapshots="$(sql "select count(*) from posture_daily_snapshots where project_id = '${project}' and state = 'measured'")"
if [ "${snapshots}" -lt 1 ]; then
  echo "::error::no measured daily snapshot row for the project (POSTURE_SNAPSHOTS_ENABLED default)"
  exit 1
fi
echo "record switches: ${episodes} episodes, ${outcomes} deadline outcomes, ${snapshots} snapshots, from the defaults"
