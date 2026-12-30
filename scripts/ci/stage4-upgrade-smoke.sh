#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - stage 4 data over an upgrade (unit 4-21): a group's build
# gate policy, a not-applicable declaration, and the merge request comment the
# portal writes with the environment variable token.
#
# Usage:
#   scripts/ci/stage4-upgrade-smoke.sh seed     <base-url> <state-file> <note-log>
#   scripts/ci/stage4-upgrade-smoke.sh verify   <base-url> <state-file> <note-log>
#   scripts/ci/stage4-upgrade-smoke.sh pipeline <base-url> <state-file>
#   scripts/ci/stage4-upgrade-smoke.sh backend-url
#
# `seed` runs against the previous release: it writes the three shapes through
# that release's API, records what GET gate-result answers and posts a comment
# through GITLAB_TOKEN to the stand-in at GITLAB_API_BASE (see
# fake_gitlab_notes.py, which writes <note-log>). `verify` runs on the upgraded
# stack with default settings and reads all of it back. `pipeline` runs the
# default (exit_code) job of this checkout's GitLab template against the
# upgraded portal, with the API key created before the upgrade. `backend-url`
# prints the address of the backend container, which docker-compose.yml alone
# publishes no port for, once it answers /health.
#
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD, GITLAB_TOKEN (the portal's own);
# for `seed` also POSTGRES_USER and POSTGRES_DB.
set -euo pipefail

COMMAND="${1:?usage: stage4-upgrade-smoke.sh <seed|verify|pipeline|backend-url> ...}"

if [ "$COMMAND" = "backend-url" ]; then
  for _ in $(seq 1 60); do
    container="$(docker ps -q --filter label=com.docker.compose.service=backend)"
    if [ -n "$container" ]; then
      for ip in $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' "$container"); do
        if curl -fsS --max-time 3 "http://${ip}:8000/health" >/dev/null 2>&1; then
          echo "http://${ip}:8000"
          exit 0
        fi
      done
    fi
    sleep 5
  done
  echo "::error::the backend container never answered /health" >&2
  exit 1
fi
BASE_URL="${2:?usage: stage4-upgrade-smoke.sh ${COMMAND} <base-url> <state-file> [note-log]}"
STATE_FILE="${3:?usage: stage4-upgrade-smoke.sh ${COMMAND} <base-url> <state-file> [note-log]}"
NOTE_LOG="${4:-}"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

: "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}"

# Merge request the comment goes to; any number, the stand-in keeps one list
# per number.
MR_IID=7

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

json_field() {
  python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))[sys.argv[2]])' "$1" "$2"
}

state_set() {
  python3 - "$STATE_FILE" "$1" "$2" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as fh:
    state = json.load(fh)
with open(sys.argv[3], encoding="utf-8") as fh:
    state[sys.argv[2]] = json.load(fh)
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(state, fh, indent=2)
PY
}

# call <method> <path> <expected-status> <out-file> [json-body]
call() {
  local method="$1" path="$2" want="$3" out="$4" payload="${5:-}" status
  local args=(-sS -o "$out" -w '%{http_code}' -X "$method" "${BASE_URL}${path}"
    -H "Authorization: Bearer ${TOKEN}")
  if [ -n "$payload" ]; then
    args+=(-H "Content-Type: application/json" -d "$payload")
  fi
  status="$(curl "${args[@]}")"
  if [ "$status" != "$want" ]; then
    echo "::error::${method} ${path} returned HTTP ${status} (expected ${want})"
    cat "$out"
    return 1
  fi
}

login() {
  python3 - "$WORK_DIR/login-body.json" <<'PY'
import json, os, sys

with open(sys.argv[1], "w") as body:
    json.dump({"email": os.environ["ADMIN_EMAIL"], "password": os.environ["ADMIN_PASSWORD"]}, body)
PY
  # Login is limited to 5 a minute per address and the job's other scripts
  # log in too, so a refusal waits out the window once.
  local status
  status="$(curl -sS -o "$WORK_DIR/login.json" -w '%{http_code}' -X POST "${BASE_URL}/auth/login" \
    -H "Content-Type: application/json" --data "@$WORK_DIR/login-body.json")"
  if [ "$status" = "429" ]; then
    sleep 61
    status="$(curl -sS -o "$WORK_DIR/login.json" -w '%{http_code}' -X POST "${BASE_URL}/auth/login" \
      -H "Content-Type: application/json" --data "@$WORK_DIR/login-body.json")"
  fi
  if [ "$status" != "200" ]; then
    echo "::error::login returned HTTP ${status}"
    return 1
  fi
  TOKEN="$(json_field "$WORK_DIR/login.json" access_token)"
  echo "::add-mask::${TOKEN}"
}

# Posts the SCA comment the way a CI job does: the project key, dry_run off,
# the portal's GITLAB_TOKEN. $1 is the status the portal must report.
post_comment() {
  local want="$1" key scan status
  key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key"]["raw_key"])' "$STATE_FILE")"
  echo "::add-mask::${key}"
  scan="$(json_field "$STATE_FILE" scan_id)"
  status="$(curl -sS -o "$WORK_DIR/comment.json" -w '%{http_code}' \
    -X POST "${BASE_URL}/v1/scans/${scan}/post-pr-comment" \
    -H "Authorization: Bearer ${key}" -H "Content-Type: application/json" \
    -d "{\"provider\":\"gitlab\",\"repo_full_name\":\"trustedoss-e2e/install-uat-smoke\",\"pr_number\":${MR_IID},\"dry_run\":false}")"
  if [ "$status" != "200" ]; then
    echo "::error::post-pr-comment returned HTTP ${status}"
    cat "$WORK_DIR/comment.json"
    return 1
  fi
  if [ "$(json_field "$WORK_DIR/comment.json" status)" != "$want" ]; then
    echo "::error::the comment was not ${want}:"
    cat "$WORK_DIR/comment.json"
    return 1
  fi
}

# The last write the stand-in saw must carry the token and name the note.
assert_note_written() {
  local method="$1" note_id="$2"
  python3 - "$NOTE_LOG" "$method" "$note_id" <<'PY'
import json, os, sys

last = json.load(open(sys.argv[1]))[-1]
problems = []
if last["method"] != sys.argv[2]:
    problems.append(f"method {last['method']}, expected {sys.argv[2]}")
if last["token"] != os.environ["GITLAB_TOKEN"]:
    problems.append("the PRIVATE-TOKEN is not the portal's GITLAB_TOKEN")
if str(last["note_id"]) != sys.argv[3]:
    problems.append(f"note {last['note_id']}, expected {sys.argv[3]}")
if problems:
    sys.exit("::error::" + "; ".join(problems))
PY
}

# An organization made on 0.32.0 or later holds a loosening policy change for
# approval, and the policy seeded below is one. Give the first organization the
# `off` that one from an earlier release keeps; policy-approval-smoke.sh expects
# it after the upgrade too. Releases before the setting have no such column.
apply_policy_changes_at_once() {
  local container
  container="$(docker ps -q --filter label=com.docker.compose.service=postgres)"
  [ -n "$container" ] || { echo "::error::no running postgres container"; return 1; }
  docker exec -i "$container" psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -q <<'SQL'
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM information_schema.columns
             WHERE table_name = 'organizations' AND column_name = 'policy_change_approval') THEN
    UPDATE organizations SET policy_change_approval = 'off' WHERE NOT is_personal;
  END IF;
END
$$;
SQL
}

seed() {
  : "${GITLAB_TOKEN:?}" "${NOTE_LOG:?the note log of fake_gitlab_notes.py}"
  : "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"
  apply_policy_changes_at_once
  login
  local team project
  team="$(json_field "$STATE_FILE" team_id)"
  project="$(json_field "$STATE_FILE" project_id)"

  # 1. A group's own build gate policy (a gate_policies row).
  call PUT "/v1/gate-policies/teams/${team}" 200 "$WORK_DIR/policy.json" \
    '{"name":"Upgrade UAT policy","epss_threshold":0.9,"reachable_critical_only":true,"malicious_blocks":false,"approval_required_statuses":["not_affected"]}'
  call GET "/v1/gate-policies/teams/${team}" 200 "$WORK_DIR/policy.json"
  state_set policy "$WORK_DIR/policy.json"

  # 2. A check declared not applicable to the project.
  call PUT "/v1/projects/${project}/security-checks/iac/settings" 200 "$WORK_DIR/setting.json" \
    '{"not_applicable":true,"reason":"Upgrade UAT: no infrastructure code."}'
  call GET "/v1/projects/${project}/security-checks" 200 "$WORK_DIR/checks.json"
  state_set checks "$WORK_DIR/checks.json"

  # 3. A project API key (the pipeline's) and a comment posted with the
  # environment variable token.
  call POST "/v1/api-keys" 201 "$WORK_DIR/key.json" \
    "{\"name\":\"upgrade-uat-ci\",\"scope\":\"project\",\"project_id\":\"${project}\",\"permission_breadth\":\"read_write\"}"
  state_set key "$WORK_DIR/key.json"
  post_comment posted
  local note
  note="$(json_field "$WORK_DIR/comment.json" comment_id)"
  assert_note_written POST "$note"
  state_set comment "$WORK_DIR/comment.json"

  # 4. What the gate answers for CI, taken after every write above.
  call GET "/v1/projects/${project}/gate-result" 200 "$WORK_DIR/gate.json"
  state_set gate_result "$WORK_DIR/gate.json"
  echo "seeded the group policy, the declaration and the comment; gate=$(json_field "$WORK_DIR/gate.json" gate)"
}

verify() {
  : "${GITLAB_TOKEN:?}" "${NOTE_LOG:?the note log of fake_gitlab_notes.py}"
  login
  local team project
  team="$(json_field "$STATE_FILE" team_id)"
  project="$(json_field "$STATE_FILE" project_id)"

  call GET "/v1/gate-policies/teams/${team}" 200 "$WORK_DIR/policy.json"
  call GET "/v1/projects/${project}/security-checks" 200 "$WORK_DIR/checks.json"
  call GET "/v1/projects/${project}/gate-result" 200 "$WORK_DIR/gate.json"
  python3 - "$STATE_FILE" "$WORK_DIR/policy.json" "$WORK_DIR/checks.json" "$WORK_DIR/gate.json" <<'PY'
import json, sys

state = json.load(open(sys.argv[1]))
policy, checks, gate = (json.load(open(p)) for p in sys.argv[2:5])
problems = []

# Every field the old release returned reads the same. New ones may be added.
for name, old in state["policy"].items():
    if policy.get(name) != old:
        problems.append(f"team policy {name}: {old!r} -> {policy.get(name)!r}")


def declared(summary):
    return {
        c["check_type"]: c["not_applicable"]
        for c in summary["gates"]
        if c["not_applicable"] is not None
    }


before_declared, after_declared = declared(state["checks"]), declared(checks)
if not before_declared:
    problems.append("the seed recorded no not-applicable declaration")
if before_declared != after_declared:
    problems.append(f"declarations: {before_declared} -> {after_declared}")

# gate-result: every field the previous release answered has the same value
# under default settings, and the only new ones are the per-gate fields.
# evaluated_at is the time of the call.
PER_GATE = {"checks", "overall", "excepted_count"}
GATES = ["secret_detection", "sast", "sca", "container", "iac", "dast"]
before_gate, after_gate = dict(state["gate_result"]), dict(gate)
for answer in (before_gate, after_gate):
    answer.pop("evaluated_at", None)
if [c.get("check_type") for c in gate.get("checks") or []] != GATES:
    problems.append(f"gate-result checks: {gate.get('checks')!r}, expected {GATES}")
if gate.get("overall") not in ("pass", "fail", "pending"):
    problems.append(f"gate-result overall: {gate.get('overall')!r}")
if not isinstance(gate.get("excepted_count"), int):
    problems.append(f"gate-result excepted_count: {gate.get('excepted_count')!r}")
for name in sorted((set(before_gate) | set(after_gate)) - (PER_GATE - set(before_gate))):
    old = before_gate.get(name, "<absent>")
    new = after_gate.get(name, "<absent>")
    if json.dumps(old, sort_keys=True) != json.dumps(new, sort_keys=True):
        problems.append(f"gate-result {name}: {old!r} -> {new!r}")

if problems:
    sys.exit("::error::" + "; ".join(problems))
print(f"team policy, declarations {sorted(after_declared)} and gate-result read as before")
PY

  # The note written before the upgrade is found and updated with the same
  # token: the environment variable connection still works.
  local note
  note="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["comment"]["comment_id"])' "$STATE_FILE")"
  post_comment updated
  assert_note_written PUT "$note"
  echo "the environment variable token updated note ${note}"
}

pipeline() {
  command -v jq >/dev/null || { echo "::error::jq is required"; return 1; }
  local key project
  key="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["key"]["raw_key"])' "$STATE_FILE")"
  echo "::add-mask::${key}"
  project="$(json_field "$STATE_FILE" project_id)"

  # The job's script entries run in one shell, as GitLab runs them; its
  # `variables:` defaults are exported first.
  python3 - "$REPO_ROOT/templates/gitlab-ci.yml" "$WORK_DIR/job.sh" <<'PY'
import shlex, sys

import yaml

job = yaml.safe_load(open(sys.argv[1]))[".trustedoss-sca"]
with open(sys.argv[2], "w") as out:
    for name, value in job.get("variables", {}).items():
        out.write(f"export {name}={shlex.quote(str(value))}\n")
    out.write("\n".join(job["script"]) + "\n")
PY

  mkdir "$WORK_DIR/job"
  (
    cd "$WORK_DIR/job"
    TRUSTEDOSS_API_URL="$BASE_URL" TRUSTEDOSS_API_KEY="$key" TRUSTEDOSS_PROJECT_ID="$project" \
      CI_PIPELINE_SOURCE=push CI_COMMIT_REF_NAME=main CI_PROJECT_PATH=upgrade-uat/smoke \
      bash -eo pipefail -c '. "$1"' job "$WORK_DIR/job.sh"
  ) | tee "$WORK_DIR/job.log"
  grep -Fxq "TRUSTEDOSS_GATE=pass" "$WORK_DIR/job/trustedoss.env" \
    || { echo "::error::the exit_code job did not record a passing gate"; return 1; }
  echo "the default exit_code job passed against the upgraded portal"
}

case "$COMMAND" in
  seed) seed ;;
  verify) verify ;;
  pipeline) pipeline ;;
  *) echo "::error::unknown command '${COMMAND}' (expected seed, verify or pipeline)"; exit 1 ;;
esac
