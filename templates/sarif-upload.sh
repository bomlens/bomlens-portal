# Uploads each $TRUSTEDOSS_SARIF_DIR/<check_type>.sarif to BomLens Portal. The GitHub
# Actions, GitLab CI and Jenkins templates carry a copy of this block, so change
# them together. It never fails the job, and the API key reaches curl on stdin,
# not on its command line.
(
  set +ex
  warn() { echo "WARNING: BomLens Portal upload: $*"; }
  # An answer goes to the job log on one line, without control characters or
  # backslashes (some shells expand them in echo), with the API key masked and
  # without the ##[ that a runner may read as a command inside a line.
  one_line() {
    tr '\000-\037\\' ' ' |
      SENT_KEY="$key" awk 'BEGIN { k = ENVIRON["SENT_KEY"] }
        { o = ""; while (k != "" && (i = index($0, k)) > 0) { o = o substr($0, 1, i - 1) "[masked]"; $0 = substr($0, i + length(k)) } $0 = o $0; gsub(/#+\[/, "#["); sub(/ +$/, ""); print }' |
      cut -c1-"$1"
  }
  # "problem": the title and detail of an error body. "run": the run id of an
  # accepted upload. Nothing of any other body. In awk, because the image of
  # the GitLab job has no jq. Escaped characters are decoded, so that the mask
  # sees a key written with them.
  answer_text() {
    head -c 16384 "$work/answer" | tr '\000-\037' ' ' |
      awk -v want="$1" '{ s = s $0 }
        END {
          if (s !~ /^ *[{]/) exit
          n = length(s)
          for (i = 1; i <= n; i++) {
            c = substr(s, i, 1)
            if (c == "\"") {
              v = ""
              for (i++; i <= n && (c = substr(s, i, 1)) != "\""; i++) {
                if (c == "\\") {
                  i++
                  c = substr(s, i, 1)
                  if (c == "u") {
                    u = 0
                    for (j = 1; j <= 4; j++) u = u * 16 + index("0123456789abcdef", tolower(substr(s, i + j, 1))) - 1
                    c = (u > 31 && u < 127) ? sprintf("%c", u) : "?"
                    i += 4
                  }
                  else if (c != "\"" && c != "/") c = " "
                }
                v = v c
              }
              if (i > n) break
              if (depth == 1 && value) found[name] = v
              else if (depth == 1) name = v
            }
            else if (c == "{" || c == "[") depth++
            else if (c == "}" || c == "]") depth--
            else if (depth == 1 && c == ":") value = 1
            else if (depth == 1 && c == ",") value = 0
          }
          if (want == "run") {
            if (depth == 0 && found["run_id"] ~ /^[A-Za-z0-9-]+$/) print found["run_id"]
            exit
          }
          t = found["title"]
          d = found["detail"]
          print t (t != "" && d != "" ? ": " : "") d
        }' | one_line 300
  }
  dir="${TRUSTEDOSS_SARIF_DIR:-trustedoss-sarif}"
  key="${TRUSTEDOSS_API_KEY:-}"
  baseline=false
  if [ "${TRUSTEDOSS_BASELINE_JOB:-}" = "true" ] && [ "${TRUSTEDOSS_TRIGGER:-}" != "pull_request" ]; then
    if [ -n "${TRUSTEDOSS_BASELINE_API_KEY:-}" ]; then
      key="$TRUSTEDOSS_BASELINE_API_KEY"
      baseline=true
    else
      warn "TRUSTEDOSS_BASELINE_API_KEY is not set, so these runs are not evidence"
    fi
  fi
  if [ -z "${TRUSTEDOSS_API_URL:-}" ] || [ -z "${TRUSTEDOSS_PROJECT_ID:-}" ] || [ -z "$key" ]; then
    echo "BomLens Portal upload skipped: set TRUSTEDOSS_API_URL, TRUSTEDOSS_PROJECT_ID and an API key"
    exit 0
  fi
  case "$key" in
    *[!A-Za-z0-9._-]*) warn "the API key has unexpected characters"; exit 0 ;;
  esac
  url="${TRUSTEDOSS_API_URL%/}/v1/projects/$TRUSTEDOSS_PROJECT_ID/security-checks/sarif"
  case "$TRUSTEDOSS_API_URL" in
    http://*) warn "TRUSTEDOSS_API_URL is http, so the API key travels unencrypted" ;;
  esac
  # The server refuses a run link that is not https.
  run_url="${TRUSTEDOSS_CI_RUN_URL:-}"
  case "$run_url" in https://*) ;; *) run_url="" ;; esac
  target="${TRUSTEDOSS_SCAN_TARGET:-}"
  work="$(mktemp -d)" || { warn "no temporary directory"; exit 0; }
  trap 'rm -rf "$work"' EXIT
  found=false
  # Requests and retry waits together, for all files, stay within this.
  deadline=$(($(date +%s) + ${TRUSTEDOSS_UPLOAD_TIME_LIMIT:-600}))
  # Reported values (contract 1, from 0.31.0): sent only when set, so an
  # older server is not asked about fields it does not know.
  set --
  [ -z "${TRUSTEDOSS_SERVICE:-}" ] || set -- "$@" --form-string "service=$TRUSTEDOSS_SERVICE"
  [ -z "${TRUSTEDOSS_ENVIRONMENT:-}" ] || set -- "$@" --form-string "environment=$TRUSTEDOSS_ENVIRONMENT"
  for check in secret_detection sast sca container iac dast; do
    [ -f "$dir/$check.sarif" ] || continue
    found=true
    if [ "$(date +%s)" -ge "$deadline" ]; then
      warn "time limit reached, $check was not sent"
      continue
    fi
    gzip -c "$dir/$check.sarif" > "$work/body.gz" || { warn "cannot compress $check"; continue; }
    outcome=unknown
    if [ -f "$dir/$check.exit" ]; then
      code=""
      read -r code < "$dir/$check.exit"
      case "$code" in 0) outcome=passed ;; ?*) outcome=failed ;; esac
    fi
    run_key=""
    if [ -n "${TRUSTEDOSS_UPLOAD_RUN:-}" ]; then
      run_key="$TRUSTEDOSS_UPLOAD_RUN-${target:-all}-$check"
    fi
    attempt=0
    while :; do
      attempt=$((attempt + 1))
      : > "$work/headers"
      : > "$work/answer"
      left=$((deadline - $(date +%s)))
      [ "$left" -le 180 ] || left=180
      [ "$left" -ge 1 ] || left=1
      status="$(printf 'header = "Authorization: Bearer %s"\n' "$key" |
        curl -q -K - -sS --connect-timeout 20 --max-time "$left" -X POST "$url" -D "$work/headers" -o "$work/answer" -w '%{http_code}' --form-string "check_type=$check" --form-string "scan_target=$target" --form-string "commit_sha=${TRUSTEDOSS_COMMIT_SHA:-}" --form-string "executed_at=${TRUSTEDOSS_EXECUTED_AT:-}" --form-string "trigger=${TRUSTEDOSS_TRIGGER:-other}" --form-string "run_key=$run_key" --form-string "ref=${TRUSTEDOSS_UPLOAD_REF:-}" --form-string "ci_run_url=$run_url" --form-string "reported_outcome=$outcome" "$@" -F "sarif=@$work/body.gz;type=application/gzip")"
      sent=$?
      case "$status" in
        408 | 429 | 503)
          delay="$(grep -i '^retry-after:' "$work/headers" | tail -n 1 | cut -d: -f2- | tr -d ' \t\r')"
          # Shell arithmetic reads 08 as a broken octal number.
          while :; do
            case "$delay" in 0?*) delay="${delay#0}" ;; *) break ;; esac
          done
          # Only seconds count, not a date, and at most 9999 of them.
          case "$delay" in
            '' | *[!0-9]*) delay=10 ;;
            ?????*) delay=9999 ;;
          esac
          if [ "$attempt" -le 3 ] && [ $(($(date +%s) + delay)) -lt "$deadline" ]; then
            echo "BomLens Portal upload: $check got HTTP $status, retrying in ${delay}s"
            sleep "$delay"
            continue
          fi
          ;;
      esac
      break
    done
    case "$status" in
      200 | 202)
        # A proxy can answer 200 with a page of its own, and an answer can
        # break off, which curl does not always see. Only a closed JSON object
        # with a run id is the portal's.
        run=""
        [ "$sent" -ne 0 ] || run="$(answer_text run)"
        if [ -z "$run" ]; then
          warn "$check was not accepted (HTTP $status): no complete answer with a run id came back"
          continue
        fi
        # The mask does not see a key written with unicode escapes.
        if grep -q '[\\]u' "$work/answer"; then
          shown="run $run"
        else
          shown="$(one_line 2000 < "$work/answer")"
        fi
        echo "BomLens Portal upload: $check accepted (HTTP $status) $shown"
        if [ "$baseline" = true ] && grep -q '"baseline_designated": *false' "$work/answer"; then
          warn "this key is not a baseline upload key for $check"
        fi
        ;;
      *)
        warn "$check was not accepted (HTTP $status) $(answer_text problem)"
        ;;
    esac
  done
  [ "$found" = true ] || warn "no <check_type>.sarif file in $dir"
  exit 0
)
