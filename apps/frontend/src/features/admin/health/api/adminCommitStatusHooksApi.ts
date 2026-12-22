// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Whether the pending webhooks still arrive, and check runs the host would
 * not list (unit 4-14).
 *
 *   GET /v1/admin/commit-status-hooks -> CommitStatusHooks
 *
 * Super admin only (404 for everyone else). `enabled` is false while
 * pending statuses are off; the static demo answers that.
 */
import { useQuery, type UseQueryResult } from "@tanstack/react-query";

import { api } from "@/lib/api";

export interface StaleHookProject {
  project_id: string;
  project_name: string;
  team_id: string;
  /** Null when no delivery ever arrived. */
  last_received_at: string | null;
}

export interface CheckRunsRefusedProject {
  project_id: string;
  project_name: string;
  seen_at: string;
}

export interface CommitStatusHooks {
  enabled: boolean;
  stale_total: number;
  stale: StaleHookProject[];
  truncated: boolean;
  check_runs_refused_total: number;
  check_runs_refused: CheckRunsRefusedProject[];
}

export async function getCommitStatusHooks(): Promise<CommitStatusHooks> {
  const { data } = await api.get<CommitStatusHooks>("/v1/admin/commit-status-hooks");
  return data;
}

export function commitStatusHooksQueryKey() {
  return ["admin", "commit-status-hooks"] as const;
}

export function useCommitStatusHooks(): UseQueryResult<CommitStatusHooks, Error> {
  return useQuery({
    queryKey: commitStatusHooksQueryKey(),
    queryFn: () => getCommitStatusHooks(),
    refetchInterval: 60_000,
  });
}
