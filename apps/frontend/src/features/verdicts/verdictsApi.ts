// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The stored gate verdicts of a project (apps/backend/api/v1/gate_verdicts.py,
 * unit 4-17). The routes answer only while `features.gate_verdicts` of
 * `GET /v1/about` is true.
 */
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";

import type { PriorityTier } from "@/features/priority/priorityVocabulary";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

export type VerdictOverall = "pass" | "fail" | "pending";
export type VerdictTargetState = "success" | "failure" | "pending" | "error";
export type DeliveryState = "none" | "unknown" | "posted" | "failed";

export interface VerdictCounts {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
  unknown: number;
}

export interface VerdictCheck {
  check_type: string;
  state:
    | "pass"
    | "violation"
    | "no_run"
    | "processing"
    | "not_applicable"
    | "baseline_sha_mismatch";
  verdict: VerdictOverall;
  decides_overall: boolean;
  counts: VerdictCounts;
  excepted_counts: VerdictCounts;
  excepted_count: number;
  blocking_count: number;
  /** The part of `blocking_count` that counts by stored priority alone.
   * Absent on a verdict judged without priority thresholds. */
  priority_blocking_count?: number;
  /** Findings the priority threshold could not judge: no priority is stored
   * for them. Absent like `priority_blocking_count`. */
  priority_unjudged_count?: number;
  policy: {
    block_severity: "critical" | "high" | "medium" | "low" | "info";
    /** The priority threshold; absent when the gate had none. */
    block_priority?: PriorityTier;
    enforcement_mode: "observe" | "warn" | "block";
    missing_run_mode: string;
    commit_status_enforcement_mode: string;
    commit_status_observe_reason: string | null;
  };
  scan_id: string | null;
  run_ids: string[];
  reason_codes: string[];
  /** SCA, with `scope_excluded`: components left out. Absent otherwise. */
  excluded_component_count?: number;
}

export interface VerdictSummary {
  id: string;
  project_id: string;
  commit_sha: string;
  status_name: string;
  is_head: boolean;
  overall: VerdictOverall;
  target_state: VerdictTargetState;
  posted: boolean;
  delivery_state: DeliveryState;
  reason: string | null;
  failed_checks: string[];
  excepted_count: number;
  created_at: string;
}

export interface VerdictRefResult {
  ref: string | null;
  /** Null in a verdict from before this was recorded. */
  state: VerdictTargetState | null;
  scan_id: string | null;
  /** False: the next verdict leaves the ref out unless it has a scan by then. */
  kept: boolean;
}

export interface VerdictDetail extends VerdictSummary {
  /** The ref the result is of. Null: a request without a full name. */
  ref?: string | null;
  /** Every ref the commit was asked for; null as in `ref`. */
  asked_refs?: (string | null)[];
  /** What the commit came to for each of `asked_refs`, in that order. */
  ref_results?: VerdictRefResult[];
  description: string | null;
  sha_source: string | null;
  evidence_scan_id: string | null;
  evidence_run_ids: string[];
  checks: VerdictCheck[];
  /** When a re-evaluation last looked without writing a new verdict. */
  evaluated_at?: string | null;
  /** Why that re-evaluation did not judge the verdict again (unit 4-22a). */
  reevaluation_note?: "scan_commit_changed" | "scan_appeared" | "status_name_moved" | null;
}

export interface VerdictPage {
  items: VerdictSummary[];
  total: number;
  page: number;
  page_size: number;
}

export interface VerdictListParams {
  page: number;
  page_size: number;
  heads_only?: boolean;
  commit_sha?: string;
}

export async function listGateVerdicts(
  projectId: string,
  params: VerdictListParams,
): Promise<VerdictPage> {
  const { data } = await api.get<VerdictPage>(
    `/v1/projects/${projectId}/gate-verdicts`,
    { params },
  );
  return data;
}

export async function getGateVerdict(
  projectId: string,
  verdictId: string,
): Promise<VerdictDetail> {
  const { data } = await api.get<VerdictDetail>(
    `/v1/projects/${projectId}/gate-verdicts/${verdictId}`,
  );
  return data;
}

/** Forgets the refs the commit was asked for and judges it again. */
export async function clearVerdictRefs(
  projectId: string,
  verdictId: string,
): Promise<{ id: string }> {
  const { data } = await api.post<{ id: string }>(
    `/v1/projects/${projectId}/gate-verdicts/${verdictId}/clear-refs`,
  );
  return data;
}

export function useGateVerdicts(
  projectId: string,
  params: VerdictListParams,
  enabled = true,
) {
  return useQuery({
    queryKey: ["gate-verdicts", projectId, params],
    queryFn: () => listGateVerdicts(projectId, params),
    placeholderData: keepPreviousData,
    enabled,
  });
}

/** A missing or hidden verdict (404), or an id that is not one (422). */
export function isVerdictNotFound(error: unknown): boolean {
  return error instanceof ProblemError && (error.status === 404 || error.status === 422);
}

export function useGateVerdict(projectId: string, verdictId: string, enabled: boolean) {
  const fallback = useQueryClient().getDefaultOptions().queries?.retry;
  return useQuery({
    queryKey: ["gate-verdicts", projectId, "detail", verdictId],
    queryFn: () => getGateVerdict(projectId, verdictId),
    enabled,
    // Not found is an answer, not a failure worth asking again. Anything
    // else keeps the client's own retry setting.
    retry: (count, error) => {
      if (isVerdictNotFound(error)) return false;
      if (typeof fallback === "number") return count < fallback;
      if (typeof fallback === "boolean") return fallback && count < 3;
      if (typeof fallback === "function") return fallback(count, error);
      return count < 3;
    },
  });
}
