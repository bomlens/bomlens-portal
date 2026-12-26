#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
# The public URL install.sh accepts. Sourced, not executed.
#
# With APP_ENV=prod the backend refuses to start on an http:// CORS origin
# (core.config.validate_cors_origins), and docker restarts it forever. These
# apply the same rule before anything is pulled or started.
# tests/unit/test_public_url_script.py holds the two rules together.

# The APP_ENV the backend container gets: the shell, then .env, then the
# default in the compose files in use (COMPOSE_FILE, as compose_args.sh reads
# it), where the last file that sets one wins.
effective_app_env() {
  local value="${APP_ENV:-}" files="${COMPOSE_FILE:-}" file found
  local -a list
  if [[ -z "$value" && -f .env ]]; then
    value="$(sed -n 's/^APP_ENV=//p' .env | tail -1)"
  fi
  if [[ -z "$value" ]]; then
    if [[ -z "$files" && -f .env ]]; then
      files="$(sed -n 's/^COMPOSE_FILE=//p' .env | tail -1)"
    fi
    IFS=':' read -r -a list <<<"${files:-docker-compose.yml}"
    for file in "${list[@]}"; do
      [[ -f "$file" ]] || continue
      found="$(sed -nE 's/^[[:space:]]*APP_ENV: \$\{APP_ENV:-([A-Za-z]+)\}.*/\1/p' "$file" | head -1)"
      value="${found:-$value}"
    done
  fi
  printf '%s\n' "${value:-prod}" | tr '[:upper:]' '[:lower:]'
}

# default_public_url <CORS_ALLOWED_ORIGINS in .env> <app env>
# In production the development origin .env.example carries cannot work, so it
# is not offered. Any other value is the operator's own and stays.
default_public_url() {
  local current="$1" env="$2"
  if [[ "$env" == prod ]]; then
    case "$current" in
      ""|http://localhost|http://localhost:5173) current="https://localhost" ;;
    esac
  fi
  printf '%s\n' "${current:-http://localhost}"
}

# public_url_error <url[,url...]> <app env>
# Prints why the backend would refuse the value; prints nothing when it is fine.
public_url_error() {
  local value="$1" env="$2" origin
  local -a origins
  IFS=',' read -r -a origins <<<"$value"
  for origin in ${origins[@]+"${origins[@]}"}; do
    origin="${origin#"${origin%%[![:space:]]*}"}"
    origin="${origin%"${origin##*[![:space:]]}"}"
    if [[ "$origin" == "*" ]]; then
      printf '%s\n' "the public URL cannot be '*'"
      return 0
    fi
    if [[ "$env" == prod && "$origin" == http://* ]]; then
      printf '%s\n' "the public URL must start with https:// (got ${origin}). The backend does not start with an http:// address in production, and Traefik redirects http to https"
      return 0
    fi
  done
}
