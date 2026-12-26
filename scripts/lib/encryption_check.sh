#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# What restore.sh says about scripts.reencrypt_secrets. Sourced, not executed.
#
# The command exits non-zero for four different reasons, and one of them is
# that it never ran. The wording must not turn that one into a finding about
# the data. The caller provides ok, warn and dc.

# report_encryption_check <exit code> <output of MODE=count>
report_encryption_check() {
  local code="$1" output="$2"
  if [[ "$code" -eq 0 ]]; then
    ok "encrypted values: nothing needs an older or missing key"
    return 0
  fi
  if grep -q "could not be opened by any configured key" <<<"$output"; then
    warn "some encrypted values cannot be read with the keys this deployment has."
    warn "This backup predates a key rotation. Add the key that was current when"
    warn "it was taken back to GITHUB_APP_ENCRYPTION_KEY, then re-run:"
    warn "  docker-compose exec backend env MODE=rewrite python -m scripts.reencrypt_secrets"
  elif grep -q "GITHUB_APP_ENCRYPTION_KEY is not set" <<<"$output"; then
    warn "the restored data has encrypted values, but GITHUB_APP_ENCRYPTION_KEY is not set."
    warn "Set it in .env to the key the backed-up deployment used, then recreate the containers."
  elif grep -q "still on an older key" <<<"$output"; then
    # A rotation left unfinished rather than a loss.
    warn "some values are still on an older encryption key:"
  else
    warn "could not check the encrypted values: the check did not run. This says nothing"
    warn "about the data. Fix the error below, then run it again:"
    warn "  docker-compose exec backend env MODE=count python -m scripts.reencrypt_secrets"
  fi
  printf '%s\n' "$output" | sed 's/^/    /'
}
