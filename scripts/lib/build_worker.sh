#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# BomLens Portal - what worker-build needs from the host.
#
# worker-build runs the build tools of in-process source scans on a network it
# shares with worker-scan alone, so the stack has one network more than before
# 0.31.2.
#
# Usage (from the directory holding .env):
#   source "$ROOT_DIR/scripts/lib/build_worker.sh"
#   check_build_network
#   check_build_override "${COMPOSE_ARGS[@]}"
#
# check_build_network returns 1, having said what to do, when Docker cannot
# make another network. Call it before anything is stopped or started.
# check_build_override only prints, and always returns 0.

_BUILD_NETWORK=trustedoss-scan-build

_build_worker_say() { printf '  %s\n' "$1" >&2; }

check_build_network() {
  local probe out
  if docker network inspect "$_BUILD_NETWORK" >/dev/null 2>&1; then
    return 0
  fi
  # Made and removed again: compose refuses a network it did not make itself.
  probe="${_BUILD_NETWORK}-check-$$"
  if out="$(docker network create "$probe" 2>&1)"; then
    docker network rm "$probe" >/dev/null 2>&1 || true
    return 0
  fi
  printf '%s\n' "$out" >&2
  _build_worker_say "Docker could not make the network ${_BUILD_NETWORK}, which worker-scan and worker-build share."
  _build_worker_say "When the message above is about address pools, every subnet Docker may use is taken: remove"
  _build_worker_say "networks no container uses (docker network ls), or give Docker more subnets with"
  _build_worker_say "default-address-pools in /etc/docker/daemon.json."
  return 1
}

# Settings for the package managers moved from worker-scan to worker-build. An
# override file that still names only worker-scan has no effect on builds.
check_build_override() {
  local file
  local -a files=()
  while [ $# -gt 0 ]; do
    if [ "$1" = -f ] && [ $# -gt 1 ]; then
      files+=("$2")
      shift
    fi
    shift
  done
  for file in ${files[@]+"${files[@]}"}; do
    [ -f "$file" ] || continue
    if grep -qE '^[[:space:]]+["'"'"']?worker-scan["'"'"']?[[:space:]]*:' "$file" \
      && ! grep -qE '^[[:space:]]+["'"'"']?worker-build["'"'"']?[[:space:]]*:' "$file"; then
      _build_worker_say "${file} changes worker-scan and not worker-build. Source builds run in worker-build now:"
      _build_worker_say "give it the proxy, certificate and package registry settings your builds need as well."
    fi
  done
  return 0
}
