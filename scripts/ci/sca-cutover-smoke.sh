#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - the SCA verdict cutover on an upgraded production stack
# (stage 2b, unit 2b-13).
#
# Usage:
#   scripts/ci/sca-cutover-smoke.sh judge   <base-url> <state-file>
#   scripts/ci/sca-cutover-smoke.sh cutover <state-file>
#
# `judge` runs against the PREVIOUS release, after upgrade-smoke.sh seed: it
# gives one vulnerability finding of the seeded scan a person's verdict
# (`analyzing`) and adds its id to the state file. That verdict lives on the
# scan's row, as every verdict before the cutover does.
#
# `cutover` runs on the upgraded stack, which has the cutover beat on by its
# default (nothing in this job or the operator's .env sets
# SCA_VERDICT_CUTOVER_ENABLED). It checks, in the order an operator meets them:
#   1. the beat is on but not armed, so `--check` exits 1 and lists the pair;
#   2. a full `--dry-run` arms the beat, previews the verdict, and moves nothing;
#   3. the cutover task, sent to worker-security-check, moves the pair;
#   4. `--check` exits 0, and the person's verdict reads from the finding layer.
#
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD (judge); ADMIN_EMAIL,
# ADMIN_PASSWORD, DOMAIN, POSTGRES_USER, POSTGRES_DB (cutover).
set -euo pipefail

COMMAND="${1:?usage: sca-cutover-smoke.sh <judge|cutover> ...}"

: "${ADMIN_EMAIL:?ADMIN_EMAIL must be set}"
: "${ADMIN_PASSWORD:?ADMIN_PASSWORD must be set}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

json_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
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
  local project status finding
  project="$(json_field "$state_file" project_id)"
  login_body
  curl -fsS -o "$WORK_DIR/login.json" -X POST "${base_url}/auth/login" \
    -H "Content-Type: application/json" --data "@$WORK_DIR/login-body.json"
  TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
  echo "::add-mask::${TOKEN}"

  curl -fsS -o "$WORK_DIR/vulns.json" \
    "${base_url}/v1/projects/${project}/vulnerabilities?limit=1&status=new" \
    -H "Authorization: Bearer ${TOKEN}"
  finding="$(python3 - "$WORK_DIR/vulns.json" <<'PY'
import json, sys

items = json.load(open(sys.argv[1]))["items"]
print(items[0]["id"] if items else "")
PY
)"
  if [ -z "$finding" ]; then
    echo "::error::the seeded scan has no new vulnerability finding to give a verdict"
    cat "$WORK_DIR/vulns.json"
    return 1
  fi

  status="$(curl -sS -o "$WORK_DIR/answer" -w '%{http_code}' -X PATCH \
    "${base_url}/v1/vulnerability_findings/${finding}/status" \
    -H "Authorization: Bearer ${TOKEN}" -H "Content-Type: application/json" \
    -d '{"status":"analyzing","justification":"upgrade-uat: a verdict on the scan row before the cutover"}')"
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

container() {
  docker ps -q --filter "label=com.docker.compose.service=$1"
}

# The cutover script in the upgraded backend; prints its output and returns
# its exit code.
script() {
  local code=0
  docker exec "$(container backend)" python -m scripts.sca_verdict_cutover "$@" \
    > "$WORK_DIR/script.out" 2>&1 || code=$?
  cat "$WORK_DIR/script.out"
  return "$code"
}

psql_value() {
  docker exec "$(container postgres)" psql -U "${POSTGRES_USER}" -d "${POSTGRES_DB}" -tAc "$1" \
    | tr -d '[:space:]'
}

cutover() {
  local state_file="${1:?usage: sca-cutover-smoke.sh cutover <state-file>}"
  : "${DOMAIN:?}" "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  local project finding code flag cut_at
  project="$(json_field "$state_file" project_id)"
  finding="$(json_field "$state_file" finding_id)"
  local pair_line="project_id=${project} check_type=sca"

  # On by default: the workers get the value compose renders from an unset
  # variable.
  flag="$(docker exec "$(container worker-security-check)" printenv SCA_VERDICT_CUTOVER_ENABLED || true)"
  if [ "$flag" != "true" ]; then
    echo "::error::worker-security-check runs with SCA_VERDICT_CUTOVER_ENABLED='${flag}', expected the default true"
    return 1
  fi

  # 1. Not armed yet: whatever ticks the beat had, the pair is still left.
  code=0
  script --check || code=$?
  if [ "$code" != "1" ]; then
    echo "::error::--check exited ${code} before the cutover, expected 1 while the pair is left"
    return 1
  fi
  grep -Eq "^left ${pair_line} reason=(pending|unlinked_rows)$" "$WORK_DIR/script.out" \
    || { echo "::error::--check does not list the seeded pair as ready to move"; return 1; }
  if [ "$(psql_value 'select count(*) from sca_verdict_cutover_arming')" != "0" ]; then
    echo "::error::the beat is armed although nobody ran the preview"
    return 1
  fi

  # 2. The full preview arms the beat and writes no verdict.
  code=0
  script --dry-run --operator upgrade-uat || code=$?
  if [ "$code" != "0" ]; then
    echo "::error::the full --dry-run exited ${code}, expected 0"
    return 1
  fi
  grep -Fxq "armed: yes" <(sed 's/ armed_at=.*//' "$WORK_DIR/script.out") \
    || { echo "::error::the full --dry-run did not arm the beat"; return 1; }
  grep -Eq "^pair ${pair_line} outcome=cut_over .*verdicts_transferred=1 " "$WORK_DIR/script.out" \
    || { echo "::error::the preview does not move the person's verdict of the seeded pair"; return 1; }
  grep -Eq '^gate_read_changes: [0-9]+$' "$WORK_DIR/script.out" \
    || { echo "::error::the preview does not count gate_read_changes"; return 1; }
  if [ "$(psql_value 'select operator from sca_verdict_cutover_arming')" != "upgrade-uat" ]; then
    echo "::error::the arming marker does not name the operator"
    return 1
  fi
  code=0
  script --check --project "$project" || code=$?
  if [ "$code" != "1" ]; then
    echo "::error::--check exited ${code} after the preview, expected 1: a preview moves nothing"
    return 1
  fi

  # 3. The beat's task, on the worker the beat sends it to.
  docker exec "$(container backend)" python -c \
    'from tasks.celery_app import celery_app; print("sent", celery_app.send_task("trustedoss.sca_verdict_cutover").id)'
  code=1
  for i in $(seq 1 36); do
    code=0
    docker exec "$(container backend)" python -m scripts.sca_verdict_cutover --check \
      --project "$project" > "$WORK_DIR/poll.out" 2>&1 || code=$?
    if [ "$code" = "0" ]; then
      echo "the pair moved after ~$(( (i - 1) * 5 ))s"
      break
    fi
    echo "waiting for the cutover task (${i}/36)"
    sleep 5
  done
  if [ "$code" != "0" ]; then
    echo "::error::the cutover task did not move the seeded pair within three minutes"
    cat "$WORK_DIR/poll.out"
    docker logs --tail=200 "$(container worker-security-check)" || true
    return 1
  fi

  # 4. Nothing is left, and the verdict reads from the finding layer.
  code=0
  script --check || code=$?
  if [ "$code" != "0" ]; then
    echo "::error::--check exited ${code} after the cutover, expected 0"
    return 1
  fi
  grep -Fxq "pairs_left: 0" "$WORK_DIR/script.out" \
    || { echo "::error::--check does not report pairs_left: 0"; return 1; }
  cut_at="$(psql_value "select count(*) from security_check_judgment_states
    where project_id = '${project}' and check_type = 'sca' and sca_verdict_cutover_at is not null")"
  if [ "$cut_at" != "1" ]; then
    echo "::error::the seeded pair has no cutover time"
    return 1
  fi

  local curl_cmd=(curl -sS --insecure --resolve "${DOMAIN}:443:127.0.0.1")
  login_body
  "${curl_cmd[@]}" -f -o "$WORK_DIR/login.json" -X POST "https://${DOMAIN}/auth/login" \
    -H "Content-Type: application/json" --data "@$WORK_DIR/login-body.json"
  TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
  echo "::add-mask::${TOKEN}"
  "${curl_cmd[@]}" -f -o "$WORK_DIR/finding.json" \
    "https://${DOMAIN}/v1/vulnerability_findings/${finding}" -H "Authorization: Bearer ${TOKEN}"
  python3 - "$WORK_DIR/finding.json" <<'PY'
import json, sys

detail = json.load(open(sys.argv[1]))
got = (detail.get("verdict_cut_over"), detail.get("verdict_status"))
if got != (True, "analyzing"):
    sys.exit(f"::error::after the cutover the finding reads verdict_cut_over, verdict_status = {got}")
print("the person's verdict reads from the finding layer:", got)
PY
}

case "$COMMAND" in
  judge) judge "${2:-}" "${3:-}" ;;
  cutover) cutover "${2:-}" ;;
  *) echo "::error::unknown command '${COMMAND}' (expected judge or cutover)"; exit 1 ;;
esac
