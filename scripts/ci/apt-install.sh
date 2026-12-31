#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# Install Ubuntu packages on a CI runner, with a limit on each download.
#
# A mirror that stops answering in the middle of a download can hold apt until
# the job limit. Here an attempt gets APT_ATTEMPT_SECONDS (120) and is then
# started again, APT_ATTEMPTS (3) times in all. Only the download is limited:
# the unpacking after it needs no network, and cutting it off would leave dpkg
# half done.
#
# Usage: scripts/ci/apt-install.sh PACKAGE...
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: $0 PACKAGE..." >&2
  exit 2
fi

attempts="${APT_ATTEMPTS:-3}"
seconds="${APT_ATTEMPT_SECONDS:-120}"
pause="${APT_PAUSE_SECONDS:-5}"
options=(-o Acquire::Retries=2 -o Acquire::http::Timeout=20 -o Acquire::https::Timeout=20
  -o DPkg::Lock::Timeout=60)

download() {
  sudo timeout -k 10 "$seconds" apt-get "${options[@]}" update &&
    sudo timeout -k 10 "$seconds" apt-get "${options[@]}" install -y \
      --no-install-recommends --download-only "$@"
}

attempt=1
until download "$@"; do
  if [ "$attempt" -ge "$attempts" ]; then
    echo "::error::apt could not download $* in $attempts attempts" >&2
    exit 1
  fi
  echo "apt attempt $attempt of $attempts failed or ran past ${seconds}s, trying again" >&2
  attempt=$((attempt + 1))
  sleep "$pause"
done

sudo apt-get "${options[@]}" install -y --no-install-recommends "$@"
