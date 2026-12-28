#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - the findings workflow on an upgraded production stack
# (stage 2a, R8): SECURITY_FINDING_STATES_ENABLED is on, a SARIF upload with a
# designated baseline key gives findings with a status, and the findings, a
# finding's detail and an exception request read back through the proxy.
#
# Usage: scripts/ci/security-findings-smoke.sh <state-file>
#   state-file: JSON with "project_id" (written by upgrade-smoke.sh seed).
# Environment: ADMIN_EMAIL, ADMIN_PASSWORD, DOMAIN; SMOKE_BASE_URL to reach a
# plain-http backend instead of the proxy.
set -euo pipefail

STATE_FILE="${1:?usage: security-findings-smoke.sh <state-file>}"
: "${ADMIN_EMAIL:?}" "${ADMIN_PASSWORD:?}" "${DOMAIN:?}"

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

project="$(json_field "$STATE_FILE" project_id)"

# The body is written by python from the environment, so a password with a
# quote or a backslash is sent as it is and never appears in curl's argv.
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

# The default turned the workflow on; nothing in .env sets it.
"${CURL[@]}" -f -o "$WORK_DIR/about.json" "${BASE_URL}/v1/about" "${AUTH[@]}"
python3 - "$WORK_DIR/about.json" <<'PY'
import json, sys

features = json.load(open(sys.argv[1])).get("features") or {}
if features.get("security_finding_states") is not True:
    sys.exit(f"::error::/v1/about reports the findings workflow off: {features}")
PY

# A project key, designated as the baseline key of the sast check.
"${CURL[@]}" -f -o "$WORK_DIR/key.json" -X POST "${BASE_URL}/v1/api-keys" "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"findings-smoke\",\"scope\":\"project\",\"project_id\":\"${project}\",\"permission_breadth\":\"read_write\"}"
KEY="$(json_field "$WORK_DIR/key.json" raw_key)"
echo "::add-mask::${KEY}"
key_id="$(json_field "$WORK_DIR/key.json" id)"
"${CURL[@]}" -f -o /dev/null -X POST \
  "${BASE_URL}/v1/projects/${project}/security-checks/sast/baseline-keys" "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"api_key_id\":\"${key_id}\",\"declared_default_branch\":true,\"declared_full_scope\":true,\"declared_unfiltered\":true}"

python3 - "$WORK_DIR/baseline.sarif" <<'PY'
import json, sys

rules = [{"id": f"smoke.rule.{n}"} for n in range(3)]
results = [
    {
        "ruleId": f"smoke.rule.{n}",
        "level": "error",
        "message": {"text": "Untrusted data reaches a sensitive call"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": f"src/app/handler{n}.py"},
                    "region": {"startLine": n + 1},
                }
            }
        ],
    }
    for n in range(3)
]
document = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "smoke", "rules": rules}}, "results": results}]}
open(sys.argv[1], "w").write(json.dumps(document))
PY

status="$("${CURL[@]}" -o "$WORK_DIR/answer" -w '%{http_code}' -X POST \
  "${BASE_URL}/v1/projects/${project}/security-checks/sarif" \
  -H "Authorization: Bearer ${KEY}" \
  -F "check_type=sast" -F "trigger=push" -F "ref=main" -F "run_key=findings-smoke" \
  -F "sarif=@$WORK_DIR/baseline.sarif;type=application/sarif+json")"
if [ "$status" != "202" ]; then
  echo "::error::the baseline upload returned HTTP ${status}, expected 202"
  cat "$WORK_DIR/answer"
  exit 1
fi
run="$(json_field "$WORK_DIR/answer" run_id)"

state=queued
for _ in $(seq 1 60); do
  "${CURL[@]}" -f -o "$WORK_DIR/run.json" "${BASE_URL}/v1/security-check-runs/${run}" "${AUTH[@]}"
  state="$(json_field "$WORK_DIR/run.json" processing_status)"
  case "$state" in
    completed|failed) break ;;
  esac
  sleep 5
done
if [ "$state" != "completed" ]; then
  echo "::error::the baseline run ended as ${state}, expected completed"
  cat "$WORK_DIR/run.json"
  exit 1
fi

# The run judged its findings in the same transaction: three open findings
# of the sast check, outside the pull request only section.
"${CURL[@]}" -f -o "$WORK_DIR/findings.json" -G "${BASE_URL}/v1/projects/${project}/findings" "${AUTH[@]}" \
  --data-urlencode "check_type=sast" --data-urlencode "pr_only=false" --data-urlencode "limit=50"
finding="$(python3 - "$WORK_DIR/findings.json" <<'PY'
import json, sys

items = json.load(open(sys.argv[1]))["items"]
smoke = [i for i in items if i["rule_id"].startswith("smoke.rule.")]
if len(smoke) != 3 or {i["status"] for i in smoke} != {"new"}:
    sys.exit(f"::error::expected three new smoke findings, got {[(i['rule_id'], i['status']) for i in smoke]}")
print(smoke[0]["id"])
PY
)"
"${CURL[@]}" -f -o "$WORK_DIR/finding.json" "${BASE_URL}/v1/projects/${project}/findings/${finding}" "${AUTH[@]}"
python3 - "$WORK_DIR/finding.json" "$run" <<'PY'
import json, sys

detail = json.load(open(sys.argv[1]))
if not detail["units"] or detail["last_seen_run_id"] != sys.argv[2]:
    sys.exit(f"::error::the finding detail does not name the baseline run: {detail.get('last_seen_run_id')}")
PY

# An exception of that finding opens its approval request.
expires="$(python3 -c 'import datetime; print(datetime.date.today() + datetime.timedelta(days=30))')"
"${CURL[@]}" -f -o "$WORK_DIR/exception.json" -X POST \
  "${BASE_URL}/v1/projects/${project}/finding-exceptions" "${AUTH[@]}" \
  -H "Content-Type: application/json" \
  -d "{\"scope_kind\":\"finding\",\"security_finding_id\":\"${finding}\",\"justification\":\"Upgrade smoke: an exception request reads back.\",\"decision_kind\":\"accept\",\"expires_on\":\"${expires}\",\"pauses_sla\":false}"
# The queue is paged, oldest first, so the new request is at its end.
"${CURL[@]}" -f -o "$WORK_DIR/queue.json" "${BASE_URL}/v1/transition-approvals?page_size=200" "${AUTH[@]}"
python3 - "$WORK_DIR/exception.json" "$WORK_DIR/queue.json" <<'PY'
import json, sys

exception = json.load(open(sys.argv[1]))
queue = json.load(open(sys.argv[2]))["items"]
if exception["status"] != "requested" or exception["pauses_sla"] is not False:
    sys.exit(f"::error::the exception reads back as {exception['status']}, pauses_sla={exception['pauses_sla']}")
if not any(i["exception_id"] == exception["id"] and i["subject_kind"] == "exception" for i in queue):
    sys.exit("::error::the exception's approval request is not in the queue")
print("findings workflow: 3 findings, detail, exception request and queue read back")
PY
