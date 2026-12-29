#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - which policy changes wait for a second person, on a new
# installation and over an upgrade (migration 0146). A new organization holds
# a loosening for approval; one that existed before keeps the value it had.
#
# Usage:
#   scripts/ci/policy-approval-smoke.sh seed     <base-url> <state-file>
#   scripts/ci/policy-approval-smoke.sh upgraded <base-url> <state-file>
#   scripts/ci/policy-approval-smoke.sh fresh    <base-url>
#
# `seed` runs against the previous release: it signs a user up, which makes a
# second organization, and, where that release has the setting, stores `all` on
# it. `upgraded` runs on the upgraded stack: the first organization is `off`
# and a loosening applies at once, the second still has its value, and an
# organization made after the upgrade is `loosening_only`. The same holds for
# `gate_reflects_exceptions` (migration 0154): off, or as stored, before the
# upgrade and on after it. `fresh` runs on a new
# installation: the build gate reads approved exceptions, tightening applies, loosening opens a change request, and the
# person who asked cannot approve it. Neither sets CHANGE_REQUESTS_ENABLED or
# CHECK_POLICIES_WRITE_ENABLED: the defaults serve the routes used here.
#
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD, POSTGRES_USER, POSTGRES_DB.
set -euo pipefail

COMMAND="${1:?usage: policy-approval-smoke.sh <seed|upgraded|fresh> <base-url> [state-file]}"
BASE_URL="${2:?usage: policy-approval-smoke.sh ${COMMAND} <base-url> [state-file]}"
STATE_FILE="${3:-}"
: "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}" "${POSTGRES_USER:?}" "${POSTGRES_DB:?}"

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "$WORK_DIR"' EXIT

fail() {
  echo "::error::$*"
  exit 1
}

field() {
  python3 -c 'import json,sys
value = json.load(open(sys.argv[1]))
for name in sys.argv[2].split("."):
    value = value[name]
print(value)' "$1" "$2"
}

sql() {
  local container
  container="$(docker ps -q --filter label=com.docker.compose.service=postgres)"
  [ -n "$container" ] || fail "no running postgres container"
  docker exec -i "$container" psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -Atqc "$1"
}

approval_of() {
  sql "SELECT policy_change_approval FROM organizations WHERE $1"
}

# Whether the build gate leaves out what an approved exception released: t or f.
reflects_of() {
  sql "SELECT gate_reflects_exceptions FROM organizations WHERE $1"
}

has_column() {
  [ "$(sql "SELECT count(*) FROM information_schema.columns
             WHERE table_name = 'organizations' AND column_name = '$1'")" = "1" ]
}

# request <method> <path> <expected-status> <out-file> [json-body]
request() {
  local method="$1" path="$2" want="$3" out="$4" payload="${5:-}" status
  local args=(-sS -o "$out" -w '%{http_code}' -X "$method" "${BASE_URL}${path}")
  [ -z "${TOKEN:-}" ] || args+=(-H "Authorization: Bearer ${TOKEN}")
  [ -z "$payload" ] || args+=(-H "Content-Type: application/json" -d "$payload")
  status="$(curl "${args[@]}")"
  # Sign-in and sign-up are limited per minute and address, and the job's
  # other scripts sign in too, so a refusal waits out the window once.
  if [ "$status" = "429" ]; then
    sleep 61
    status="$(curl "${args[@]}")"
  fi
  if [ "$status" != "$want" ]; then
    cat "$out"
    fail "${method} ${path} returned HTTP ${status} (expected ${want})"
  fi
}

login() {
  TOKEN=""
  request POST /auth/login 200 "$WORK_DIR/login.json" \
    "$(python3 -c 'import json,os; print(json.dumps({"email": os.environ["ADMIN_EMAIL"], "password": os.environ["ADMIN_PASSWORD"]}))')"
  TOKEN="$(field "$WORK_DIR/login.json" access_token)"
  echo "::add-mask::${TOKEN}"
}

# sign_up <email>: a self-registered user gets an organization of their own.
sign_up() {
  TOKEN="" request POST /auth/register 201 "$WORK_DIR/user.json" \
    "{\"email\":\"$1\",\"password\":\"Policy-Approval-Smoke-1\",\"full_name\":\"Approval smoke\"}"
}

personal_org_of() {
  sql "SELECT o.id FROM organizations o JOIN groups g ON g.organization_id = o.id
       JOIN memberships m ON m.group_id = g.id JOIN users u ON u.id = m.user_id
       WHERE u.email = '$1' AND o.is_personal"
}

# A group of its own, so no project's gate changes.
new_group() {
  request POST /v1/admin/teams 201 "$WORK_DIR/team.json" \
    "{\"name\":\"Approval smoke $1\",\"slug\":\"approval-smoke-$1\"}"
  GROUP="$(field "$WORK_DIR/team.json" id)"
}

expect() {
  local got
  got="$(field "$1" "$2")"
  [ "$got" = "$3" ] || { cat "$1"; fail "$2 is ${got}, expected $3"; }
}

gate() {
  field "$1" "effective" >/dev/null
  python3 -c 'import json,sys
print(next(p["enforcement_mode"] for p in json.load(open(sys.argv[1]))["effective"] if p["check_type"] == "sast"))' "$1"
}

seed() {
  : "${STATE_FILE:?the state file}"
  local email="approval-smoke-before@uat.example.com" org value="" reflects="f f"
  sign_up "$email"
  org="$(personal_org_of "$email")"
  [ -n "$org" ] || fail "the sign-up on the previous release made no organization"
  if has_column policy_change_approval; then
    sql "UPDATE organizations SET policy_change_approval = 'all' WHERE id = '${org}'"
    value="all"
  fi
  # A release without the column counts excepted findings, which is off.
  if has_column gate_reflects_exceptions; then
    reflects="$(reflects_of "NOT is_personal") $(reflects_of "id = '${org}'")"
  fi
  python3 - "$STATE_FILE" "$org" "${value:-off}" "$reflects" <<'PY'
import json, sys

with open(sys.argv[1], encoding="utf-8") as fh:
    state = json.load(fh)
state["approval_smoke"] = {"organization_id": sys.argv[2], "expected": sys.argv[3],
                           "reflects": sys.argv[4]}
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    json.dump(state, fh, indent=2)
PY
  echo "organization ${org} recorded; after the upgrade it must be ${value:-off}"
}

upgraded() {
  : "${STATE_FILE:?the state file}"
  local org want got email="approval-smoke-after@uat.example.com"
  got="$(approval_of "NOT is_personal")"
  [ "$got" = "off" ] || fail "the organization from before the upgrade is '${got}', expected off"
  org="$(field "$STATE_FILE" approval_smoke.organization_id)"
  want="$(field "$STATE_FILE" approval_smoke.expected)"
  got="$(approval_of "id = '${org}'")"
  [ "$got" = "$want" ] || fail "organization ${org} is '${got}' after the upgrade, expected ${want}"
  want="$(field "$STATE_FILE" approval_smoke.reflects)"
  got="$(reflects_of "NOT is_personal") $(reflects_of "id = '${org}'")"
  [ "$got" = "$want" ] || fail "gate_reflects_exceptions is '${got}' after the upgrade, expected '${want}'"

  login
  new_group upgraded
  request PUT "/v1/check-policies/groups/${GROUP}/gates/sast" 200 "$WORK_DIR/tighten.json" \
    '{"enforcement_mode":"block"}'
  request PUT "/v1/check-policies/groups/${GROUP}/gates/sast" 200 "$WORK_DIR/loosen.json" \
    '{"enforcement_mode":"warn"}'
  expect "$WORK_DIR/loosen.json" outcome applied
  expect "$WORK_DIR/loosen.json" classification loosening
  request GET "/v1/check-policies/groups/${GROUP}" 200 "$WORK_DIR/group.json"
  [ "$(gate "$WORK_DIR/group.json")" = "warn" ] || fail "the loosening did not apply"

  sign_up "$email"
  got="$(approval_of "id = '$(personal_org_of "$email")'")"
  [ "$got" = "loosening_only" ] || fail "an organization made after the upgrade is '${got}', expected loosening_only"
  [ "$(reflects_of "id = '$(personal_org_of "$email")'")" = "t" ] \
    || fail "an organization made after the upgrade does not have gate_reflects_exceptions on"
  echo "existing organizations kept their settings; a loosening applied at once; a new organization is loosening_only"
}

fresh() {
  local got change
  got="$(approval_of "NOT is_personal")"
  [ "$got" = "loosening_only" ] || fail "the new installation's organization is '${got}', expected loosening_only"
  [ "$(reflects_of "NOT is_personal")" = "t" ] \
    || fail "the new installation's organization does not have gate_reflects_exceptions on"

  login
  new_group fresh
  request PUT "/v1/check-policies/groups/${GROUP}/gates/sast" 200 "$WORK_DIR/tighten.json" \
    '{"enforcement_mode":"block"}'
  expect "$WORK_DIR/tighten.json" outcome applied
  request PUT "/v1/check-policies/groups/${GROUP}/gates/sast" 202 "$WORK_DIR/loosen.json" \
    '{"enforcement_mode":"warn"}'
  expect "$WORK_DIR/loosen.json" outcome requested
  request GET "/v1/check-policies/groups/${GROUP}" 200 "$WORK_DIR/group.json"
  [ "$(gate "$WORK_DIR/group.json")" = "block" ] || fail "the held loosening changed the policy"

  change="$(field "$WORK_DIR/loosen.json" change_request_id)"
  request POST "/v1/change-requests/${change}/decision" 403 "$WORK_DIR/self.json" '{"approve":true}'
  expect "$WORK_DIR/self.json" reason self_decision
  request GET "/v1/change-requests/${change}" 200 "$WORK_DIR/change.json"
  expect "$WORK_DIR/change.json" state pending
  request POST "/v1/change-requests/${change}/cancel" 200 "$WORK_DIR/cancel.json"
  echo "tightening applied; loosening became change request ${change}, which its requester could not approve"
}

case "$COMMAND" in
  seed) seed ;;
  upgraded) upgraded ;;
  fresh) fresh ;;
  *) fail "unknown command '${COMMAND}' (expected seed, upgraded or fresh)" ;;
esac
