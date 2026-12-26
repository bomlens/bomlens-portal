// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The repository address forms the backend accepts (`_GIT_URL_PATTERN` in
 * `apps/backend/schemas/scan.py`, which decides), and which of them are SSH.
 */
const ACCEPTED =
  /^(https?:\/\/|ssh:\/\/|git\+ssh:\/\/|git:\/\/|[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:).+/i;
const SSH = /^(ssh:\/\/|git\+ssh:\/\/|[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:)/i;

export function isRepositoryUrl(value: string): boolean {
  return ACCEPTED.test(value);
}

/** The portal stores an SSH address but cannot clone it. */
export function isSshRepositoryUrl(value: string): boolean {
  return SSH.test(value.trim());
}
