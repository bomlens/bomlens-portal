#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# Install postgresql-client-17 on a CI runner from the PGDG repository.
#
# The backup round-trip tests run the real pg_dump and psql against the
# Postgres 17 service container. Ubuntu 22.04 ships pg_dump 14, which refuses
# a newer server. The repository key is pinned by its fingerprint, as in the
# worker and backend Dockerfiles.
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd)"
fingerprint="B97B0AFCAA1A47F044F244A07FCC7D46ACCC4CF8"

key="$(mktemp)"
trap 'rm -f "$key"' EXIT
curl -fsSL --connect-timeout 10 --max-time 30 --retry 3 --retry-all-errors \
  https://www.postgresql.org/media/keys/ACCC4CF8.asc -o "$key"
gpg --show-keys --with-fingerprint --with-colons "$key" \
  | grep '^fpr:' \
  | grep -q ":${fingerprint}:"
sudo gpg --yes --dearmor -o /usr/share/keyrings/postgresql.gpg "$key"
echo "deb [signed-by=/usr/share/keyrings/postgresql.gpg] https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" \
  | sudo tee /etc/apt/sources.list.d/pgdg.list

"$here/apt-install.sh" postgresql-client-17
pg_dump --version
