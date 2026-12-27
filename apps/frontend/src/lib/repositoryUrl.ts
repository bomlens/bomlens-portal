// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The repository address forms the backend accepts (`_GIT_URL_PATTERN` in
 * `apps/backend/schemas/scan.py`, which decides), and which of them are SSH.
 */
const ACCEPTED =
  /^(https?:\/\/|ssh:\/\/|git\+ssh:\/\/|git:\/\/|[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:)\S+\s*$/i;
const SSH = /^(ssh:\/\/|git\+ssh:\/\/|[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+:)/i;

export function isRepositoryUrl(value: string): boolean {
  return ACCEPTED.test(value);
}

/**
 * An SSH or git address with a password in it. The masked form the API answers with
 * (`ssh://user:***@host`) is not one: sending it back keeps the stored value.
 */
export function hasSshPassword(value: string): boolean {
  const match = /^(?:(?:git\+)?ssh|git):\/\/([^/?#]*)@/i.exec(value.trim());
  if (match === null) return false;
  const [, ...password] = match[1].split(":");
  return password.length > 0 && password.join(":") !== "***";
}

/** The portal stores an SSH address but cannot clone it. */
export function isSshRepositoryUrl(value: string): boolean {
  return SSH.test(value.trim());
}

const DEFAULT_PORTS: Record<string, string> = {
  http: "80",
  https: "443",
  ssh: "22",
  git: "9418",
};

/**
 * The server an address names, as `scheme://host:port`, or null for no address.
 * Mirrors `git_url_server` in `apps/backend/core/url_guard.py`, which decides.
 */
export function repositoryServer(value: string | null | undefined): string | null {
  const address = (value ?? "").trim();
  if (address === "") return null;
  const url = /^(?:git\+)?([a-z][a-z0-9.-]*):\/\/([^/?#]*)/i.exec(address);
  if (url === null) {
    const scp = /^[^@/]+@([^:/]+):/.exec(address);
    return scp === null ? address : `ssh://${scp[1].toLowerCase()}:22`;
  }
  const scheme = url[1].toLowerCase();
  const [, host, port] = /^(.*?)(?::(\d*))?$/.exec(
    url[2].slice(url[2].lastIndexOf("@") + 1).toLowerCase(),
  ) as RegExpExecArray;
  return `${scheme}://${host}:${port ? String(Number(port)) : (DEFAULT_PORTS[scheme] ?? "")}`;
}
