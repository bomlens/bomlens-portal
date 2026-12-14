// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Held resolutions and scan target retirement (apps/backend/api/v1/security_findings.py,
 * unit 2a-10) and their query hooks, for the hold panel of unit 2a-14b.
 *
 * A hold is the batch of resolutions one baseline run would have made in one
 * scan target, kept for a Group Admin. Keys sit under the findings key, so a
 * decision also refreshes the findings list and the open drawer.
 */
import {
  useInfiniteQuery,
  useMutation,
  useQueryClient,
} from "@tanstack/react-query";

import { api } from "@/lib/api";
import type { TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

import { findingsKey } from "./findingsApi";
import type { HoldReason } from "./findingsVocabulary";
import type { CheckType } from "./vocabulary";

/** `HoldStatus` in apps/backend/schemas/security_finding_hold.py. */
export const HOLD_STATUSES = ["open", "released", "dismissed"] as const;
export type HoldStatus = (typeof HOLD_STATUSES)[number];

/**
 * Per-hold refusals of a release or dismissal (`SecurityFindingHoldResult.error`).
 * `tests/unit/contracts/securityFindingVocabulary.test.ts` holds this list
 * to the schema and to both locales.
 */
export const HOLD_OUTCOME_ERRORS = [
  "not_found",
  "designator_unknown",
  "baseline_key_holder",
  "target_retirer",
  "hold_closed",
  "secondary_source",
  "approval_required",
  "findings_have_open_requests",
] as const;
export type HoldOutcomeError = (typeof HOLD_OUTCOME_ERRORS)[number];

/** Most holds one decision names, and most targets one retirement names. */
export const HOLD_BATCH_MAX = 50;
/** Shortest justification or reason, counted after trimming. */
export const HOLD_REASON_MIN = 10;
export const HOLD_REASON_MAX = 4000;
export const RETIRE_REASON_MAX = 500;
export const HOLDS_PAGE_SIZE = 50;

/** The query parameter that keeps the hold panel open on one check. */
export const HOLDS_PARAM = "holds";

export interface HoldUnit {
  unit_id: string;
  tool_family: string | null;
  scan_target: string;
  retired_at: string | null;
}

export interface SecurityFindingHold {
  id: string;
  check_type: CheckType;
  unit: HoldUnit;
  run_id: string;
  run_received_at: string;
  reason: HoldReason;
  status: HoldStatus;
  finding_count: number;
  held_count: number;
  pending_approval_id: string | null;
  designator_known: boolean;
  decided_by_user_id: string | null;
  decided_at: string | null;
  created_at: string;
}

export interface SecurityFindingHoldPage {
  items: SecurityFindingHold[];
  next_cursor: string | null;
}

export type HoldAction = "release" | "dismiss";

export interface HoldResult {
  hold_id: string;
  success: boolean;
  status_code: number;
  error: string | null;
  detail: string | null;
  hold_status: HoldStatus | null;
  released_count: number;
  resolved_count: number;
  returned_count: number;
  skipped_finding_ids: string[];
}

export interface HoldDecisionResponse {
  action: HoldAction;
  total: number;
  succeeded: number;
  failed: number;
  results: HoldResult[];
}

export interface RetiredScanTarget {
  unit_id: string;
  tool_family: string | null;
  scan_target: string;
  retired_at: string;
}

export interface ScanTargetRetirementResult {
  units: RetiredScanTarget[];
  findings_held: number;
}

const checkRoot = (projectId: string, checkType: CheckType) =>
  `/v1/projects/${projectId}/security-checks/${checkType}`;

export const holdsKey = (projectId: string, ...rest: unknown[]) =>
  findingsKey(projectId, "holds", ...rest);

/** The `error` of a per-hold answer when the screen has a sentence for it. */
export function holdOutcomeError(row: HoldResult): HoldOutcomeError | "other" {
  return row.error !== null &&
    (HOLD_OUTCOME_ERRORS as readonly string[]).includes(row.error)
    ? (row.error as HoldOutcomeError)
    : "other";
}

export function useHolds(
  projectId: string,
  checkType: CheckType,
  statuses: HoldStatus[],
  enabled = true,
) {
  return useInfiniteQuery({
    queryKey: holdsKey(projectId, checkType, statuses),
    enabled,
    initialPageParam: null as string | null,
    getNextPageParam: (last: SecurityFindingHoldPage) =>
      last.next_cursor ?? null,
    queryFn: async ({ pageParam }) => {
      const params: Record<string, string | string[] | number> = {
        limit: HOLDS_PAGE_SIZE,
      };
      if (statuses.length > 0) params.status = statuses;
      if (pageParam) params.cursor = pageParam;
      return (
        await api.get<SecurityFindingHoldPage>(
          `/v1/projects/${projectId}/security-checks/${checkType}/holds`,
          { params, paramsSerializer: { indexes: null } },
        )
      ).data;
    },
  });
}

/** After any hold write: the holds, the findings list and the drawer. */
function useRefreshFindings(projectId: string) {
  const client = useQueryClient();
  return () =>
    client.invalidateQueries({ queryKey: findingsKey(projectId) });
}

export interface HoldDecision {
  action: HoldAction;
  hold_ids: string[];
  justification: string;
}

export function useDecideHolds(projectId: string, checkType: CheckType) {
  const refresh = useRefreshFindings(projectId);
  return useMutation<HoldDecisionResponse, unknown, HoldDecision>({
    mutationFn: async ({ action, ...body }) =>
      (
        await api.post<HoldDecisionResponse>(
          `${checkRoot(projectId, checkType)}/holds:${action}`,
          body,
        )
      ).data,
    onSuccess: () => void refresh(),
  });
}

/**
 * Ask a second Group Admin to release a hold, when the gate policy gives
 * `fixed` to two people (`approval_required`). The release is recorded when
 * the request is approved in the approval queue.
 */
export function useRequestHoldRelease(projectId: string) {
  const refresh = useRefreshFindings(projectId);
  return useMutation<
    TransitionApprovalOut,
    unknown,
    { hold_id: string; justification: string }
  >({
    mutationFn: async ({ hold_id, justification }) =>
      (
        await api.post<TransitionApprovalOut>("/v1/transition-approvals", {
          hold_id,
          target_status: "fixed",
          justification,
        })
      ).data,
    onSuccess: () => void refresh(),
  });
}

export function useRetireTargets(projectId: string, checkType: CheckType) {
  const client = useQueryClient();
  return useMutation<
    ScanTargetRetirementResult,
    unknown,
    { unit_ids: string[]; reason: string }
  >({
    mutationFn: async (body) =>
      (
        await api.post<ScanTargetRetirementResult>(
          `${checkRoot(projectId, checkType)}/targets/retire`,
          body,
        )
      ).data,
    // The status view counts the scan targets too.
    onSuccess: () =>
      void client.invalidateQueries({
        queryKey: ["security-checks", projectId],
      }),
  });
}

/** "semgrep / infra/": the tool family and the scan target, `root` for an empty target. */
export function scanTargetLabel(
  toolFamily: string | null,
  scanTarget: string,
  root: string,
): string {
  return [toolFamily, scanTarget || root].filter(Boolean).join(" / ");
}
