// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Code host connections (apps/backend/api/v1/admin/vcs_connections.py and
 * api/v1/status_publisher.py, units 4-07 and 4-18).
 *
 * The token is write-only: it goes out in `createConnection` and
 * `rotateToken` and comes back from nowhere. Those two are called directly,
 * never through `useMutation`, because a mutation keeps its variables in the
 * query client.
 */
import { api } from "@/lib/api";

export type HostKind = "github" | "gitlab";

export interface Binding {
  group_id: string;
  allowed_namespaces: string[];
}

export interface VcsConnection {
  id: string;
  host_kind: HostKind;
  name: string;
  base_url: string;
  api_base_url: string;
  token_user_id: string;
  token_username: string | null;
  token_rotated_at: string;
  group_ids: string[];
  bindings: Binding[];
  created_at: string;
  updated_at: string;
}

export interface AppCommitStatus {
  credential_id: string;
  app_id: string;
  app_slug: string | null;
  group_id: string;
  group_name: string;
  post_commit_statuses: boolean;
  commit_status_namespaces: string[];
}

export type PublisherReason =
  | "no_git_url"
  | "git_url_unsupported"
  | "no_binding"
  | "host_mismatch"
  | "namespace_not_allowed";

/** A viewer gets `would_post` and `reason` only; the rest is left out. */
export interface StatusPublisher {
  would_post: boolean;
  reason: PublisherReason | null;
  source?: "app_installation" | "connection" | null;
  repo_full_name?: string | null;
  host_kind?: HostKind | null;
  base_url?: string | null;
  name?: string | null;
  posting_account?: string | null;
  /**
   * Whether the pending webhook's deliveries arrive (unit 4-14). Present
   * while pending statuses are on and the project posts verdicts.
   */
  hook_deliveries?: "none" | "recent" | "stale" | null;
  /** When the last one arrived; developer and above only. */
  last_hook_delivery_at?: string | null;
}

export interface CreateConnectionInput {
  host_kind: HostKind;
  name: string;
  base_url: string;
  token: string;
  bindings: Binding[];
}

const BASE = "/v1/admin/vcs-connections";

export const connectionsKey = ["admin", "vcs-connections"] as const;
export const appStatusesKey = ["admin", "app-commit-statuses"] as const;
export const statusPublisherKey = (projectId: string) =>
  ["projects", projectId, "status-publisher"] as const;

export async function listConnections(): Promise<VcsConnection[]> {
  // Written out so the static demo's coverage check can read the path.
  const { data } = await api.get<{ items: VcsConnection[] }>("/v1/admin/vcs-connections");
  return data.items;
}

export async function createConnection(
  input: CreateConnectionInput,
): Promise<void> {
  await api.post(BASE, input);
}

export async function updateConnection(
  id: string,
  input: { name: string; bindings: Binding[] },
): Promise<void> {
  await api.patch(`${BASE}/${id}`, input);
}

export async function rotateToken(id: string, token: string): Promise<void> {
  await api.put(`${BASE}/${id}/token`, { token });
}

export async function deleteConnection(id: string): Promise<void> {
  await api.delete(`${BASE}/${id}`);
}

export async function listAppCommitStatuses(): Promise<AppCommitStatus[]> {
  const { data } = await api.get<{ items: AppCommitStatus[] }>(
    "/v1/admin/github-app-credentials/commit-statuses",
  );
  return data.items;
}

export async function setAppCommitStatuses(
  credentialId: string,
  input: { enabled: boolean; namespaces: string[] },
): Promise<void> {
  await api.put(
    `/v1/admin/github-app-credentials/${credentialId}/commit-statuses`,
    input,
  );
}

export async function getStatusPublisher(
  projectId: string,
): Promise<StatusPublisher> {
  const { data } = await api.get<StatusPublisher>(
    `/v1/projects/${projectId}/status-publisher`,
  );
  return data;
}

/** One namespace per line or comma, blanks dropped; the server validates. */
export function parseNamespaces(raw: string): string[] {
  return raw
    .split(/[\n,]/)
    .map((part) => part.trim())
    .filter((part) => part !== "");
}
