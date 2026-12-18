// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Where the SCA and container vulnerability verdicts live (stage 2b).
 *
 *   GET /v1/admin/sca-verdict-cutover -> ScaVerdictCutoverStatus
 *
 * Super admin only (404 for everyone else). Each project and package gate
 * (a "pair") moves its verdicts from the scan rows to the finding layer once;
 * the response counts the pairs by state, lists the ones waiting for a
 * default branch scan and the ones the cutover beat keeps rolling back for
 * running out of time, and carries the daily consistency check's last result.
 */
import { api } from "@/lib/api";

/** The pair states, in the order the panel lists them. */
export const SCA_VERDICT_PAIR_STATES = [
  "cut_over",
  "pending",
  "unlinked_rows",
  "no_baseline_scan",
  "stale_baseline_scan",
  "upload_only",
  "no_unit_target",
  "units_held",
  "states_disabled",
  "unit_already_judged",
] as const;
export type ScaVerdictPairState = (typeof SCA_VERDICT_PAIR_STATES)[number];

/** The defect kinds of the daily consistency check, in the panel's order. */
export const SCA_VERDICT_CONSISTENCY_KINDS = [
  "unlinked_rows",
  "identity_verdict_not_cut_over",
  "open_conflicts",
  "old_kind_pending_approvals",
  "unjudged_scans",
  "untargeted_rows",
] as const;
export type ScaVerdictConsistencyKind = (typeof SCA_VERDICT_CONSISTENCY_KINDS)[number];

/** Why a pair was finalized instead of cut over (stage 2b-16b). */
export const SCA_VERDICT_FINALIZE_REASONS = [
  "upload_only",
  "no_baseline_scan",
  "stale_baseline_scan",
  "no_unit_target",
  "units_held",
  "states_disabled",
  "unit_already_judged",
  "new_pair",
] as const;
export type ScaVerdictFinalizeReason = (typeof SCA_VERDICT_FINALIZE_REASONS)[number];

export type PackageGate = "sca" | "container";

export interface ScaVerdictDefaultBranchNeeded {
  project_id: string;
  project_name: string;
  team_id: string;
  check_type: PackageGate;
  /** The project's default branch as set now; null reads `main`. */
  default_branch: string | null;
  /** No default branch scan, or only stale ones (stage 2b-12b). */
  state: "no_baseline_scan" | "stale_baseline_scan";
}

/** The full preview that armed the cutover beat (stage 2b-12b). */
export interface ScaVerdictCutoverArming {
  armed_at: string;
  operator: string;
  pair_counts: Record<string, unknown>;
}

export interface ScaVerdictTimeBudgetPair {
  project_id: string;
  check_type: PackageGate;
  /** Cutover passes in a row that rolled the pair back for running out of time. */
  passes: number;
}

export interface ScaVerdictConsistencyPair {
  project_id: string;
  check_type: PackageGate;
  counts: Partial<Record<ScaVerdictConsistencyKind, number>>;
}

export interface ScaVerdictConsistency {
  checked_at: string;
  defects: Record<ScaVerdictConsistencyKind, number>;
  pairs: ScaVerdictConsistencyPair[];
  pairs_total: number;
}

export interface ScaVerdictCutoverStatus {
  states_enabled: boolean;
  pairs: Record<ScaVerdictPairState, number>;
  /** Of the `cut_over` pairs, the finalized ones, by reason (stage 2b-16b). */
  finalized: Record<ScaVerdictFinalizeReason, number>;
  /** Two-person requests still naming a scan's finding row (the next release drops it). */
  old_kind_approvals: number;
  default_branch_needed: ScaVerdictDefaultBranchNeeded[];
  default_branch_needed_total: number;
  /** Null until the check has run, or once its result is three days old. */
  consistency: ScaVerdictConsistency | null;
  /** Null when the count cannot be read. */
  time_budget_pairs: ScaVerdictTimeBudgetPair[] | null;
  time_budget_streak_limit: number;
  /** False until an operator's full `--dry-run` armed the beat. */
  armed: boolean;
  /** The preview that armed it; null while not armed. */
  arming: ScaVerdictCutoverArming | null;
}

export async function getScaVerdictCutoverStatus(): Promise<ScaVerdictCutoverStatus> {
  const { data } = await api.get<ScaVerdictCutoverStatus>("/v1/admin/sca-verdict-cutover");
  return data;
}
