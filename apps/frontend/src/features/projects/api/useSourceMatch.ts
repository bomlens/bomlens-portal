// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What the source match said about a project's scan
 * (`GET /v1/projects/{id}/source-match`). Only a project whose
 * `has_source_match` is true has anything to read.
 */
import { useQuery, type UseQueryResult } from "@tanstack/react-query";

import { api } from "@/lib/api";

export type SourceMatchReason =
  | "service_unavailable"
  | "merge_failed"
  | "no_result"
  | "precheck_failed"
  | "paused_after_failures"
  | "timed_out"
  | "carry_failed"
  | "evidence_too_large"
  | "no_time_left"
  | "project_disabled"
  | "registration_disabled"
  | "registration_deleted";

export interface SourceMatchLibrary {
  purl: string;
  name: string;
  version: string | null;
  licenses: string[];
  /** Set when a later match found it and did not count it. */
  hidden_by:
    | "name_declared"
    | "declared_otherwise"
    | "excluded_by_decision"
    | "decision_not_applied"
    | null;
  scan_id: string | null;
  scan_created_at: string | null;
}

export interface SourceMatchDiffers {
  purl: string;
  declared_purl: string;
  name: string;
  licenses: string[];
}

export interface SourceMatchScanResult {
  status: "verified" | "unverified" | "withdrawn";
  reason: SourceMatchReason | null;
  included_count: number | null;
  review_count: number | null;
  evidence_state: "active" | "release_pending" | "released" | null;
  evidence_ref: string | null;
  evidence_scan_id: string | null;
  evidence_scan_created_at: string | null;
  /** Each count is of all items; its list has the first ones. */
  library_count: number;
  libraries: SourceMatchLibrary[];
  left_out_count: number;
  left_out: { name: string; licenses: string[] }[];
  differs_count: number;
  differs: SourceMatchDiffers[];
  /** Present for a super admin only. */
  host?: string;
}

export interface SourceMatchBranchEvidence {
  ref: string | null;
  origin: "branch" | "other_ref" | "upload" | "fallback" | "unreadable";
  state: "active" | "release_pending";
  scan_id: string;
  scan_created_at: string;
  library_count: number;
}

export interface ProjectSourceMatch {
  scan_id: string | null;
  result: SourceMatchScanResult | null;
  release_pending: boolean;
  evidence_count: number;
  evidence: SourceMatchBranchEvidence[];
}

export function sourceMatchKey(projectId: string, scanId?: string) {
  return ["projects", projectId, "source-match", scanId ?? "latest"] as const;
}

export function useSourceMatch(
  projectId: string,
  scanId?: string,
): UseQueryResult<ProjectSourceMatch, Error> {
  return useQuery({
    queryKey: sourceMatchKey(projectId, scanId),
    queryFn: async () => {
      const { data } = await api.get<ProjectSourceMatch>(
        `/v1/projects/${projectId}/source-match`,
        // A person looking at an older release says so, as for the gate.
        { params: scanId ? { scan_id: scanId, view: "snapshot" } : {} },
      );
      return data;
    },
  });
}
