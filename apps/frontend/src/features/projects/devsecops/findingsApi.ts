// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The security findings API (apps/backend/api/v1/security_findings.py) and
 * its query hooks. Every key starts with `["security-checks", projectId]`
 * like the rest of the tab, so a write here also refreshes the status view.
 *
 * Whether the server turned findings on (`SECURITY_FINDING_STATES_ENABLED`)
 * comes from `/v1/about` (`features.security_finding_states`). With it off,
 * the API answers 404 with the problem type `security-findings-disabled`;
 * `isFindingsDisabled` still reads that answer for the case where `/v1/about`
 * could not be read.
 */
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import type {
  PriorityFields,
  PriorityReasonCode,
  PriorityTier,
  ServicePriority,
} from "@/features/priority/priorityVocabulary";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";
import type { TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

import type {
  DueSource,
  FindingSeverity,
  FindingSort,
  FindingStatus,
  FindingStatusFilter,
  FingerprintBasis,
  HoldReason,
  ObservedBy,
  ResolutionContext,
  TargetState,
} from "./findingsVocabulary";
import type { CheckType } from "./vocabulary";

export type BaselineSource = "sarif_upload" | "self_scan";

export interface SecurityFindingItem extends PriorityFields {
  /** Per service of the project the reader can see; absent when the switch is off. */
  service_priorities?: ServicePriority[] | null;
  id: string;
  check_type: CheckType;
  tool_family: string | null;
  rule_id: string;
  severity: FindingSeverity;
  fingerprint_basis: FingerprintBasis;
  secret: boolean;
  location_uri: string | null;
  start_line: number | null;
  resource_key: string | null;
  package_purl: string | null;
  package_ref: string | null;
  vulnerability_ref: string | null;
  status: FindingStatus | null;
  /**
   * What the finding reads as: `suppressed` while an approved exception
   * covers an open finding, otherwise `status` (which the exception leaves
   * as it was).
   */
  effective_status: FindingStatus | null;
  pr_only: boolean;
  assignee_user_id: string | null;
  assignee_display_name: string | null;
  due_on: string | null;
  ticket_key: string | null;
  ticket_url: string | null;
  ticket_status: string | null;
  ticket_resolved: boolean | null;
  first_seen_at: string;
  last_seen_at: string;
  first_detected_at: string | null;
  sla_started_at: string | null;
  resolved_at: string | null;
  resolution_context: ResolutionContext | null;
  reopened_count: number;
  seen_run_count: number;
  held: boolean;
  hold_reasons: HoldReason[];
  no_longer_detected: boolean | null;
  /** The approved exception that covers it today, the narrowest first. */
  active_exception_id: string | null;
  /** The last day (UTC) of that exception. */
  exception_expires_on: string | null;
  /** That exception stops the remediation clock. */
  sla_paused: boolean;
  revocation_confirmed_at: string | null;
  secondary_source: boolean;
  source_switched_at: string | null;
  /** Open, not paused, past `due_on` (UTC). */
  overdue?: boolean;
  /** Which sources reported it: uploads (`sarif`), the portal's own scans. */
  observed_by?: ObservedBy[];
  /**
   * SCA and container: the check's verdicts moved to the findings layer
   * (stage 2b). `status` is then the lifecycle and `verdict_status` the
   * person's verdict, which a status change starts from.
   */
  verdict_cut_over?: boolean;
  /** The person's verdict (`new` when nobody gave one); null unless cut over. */
  verdict_status?: FindingStatus | null;
  /** Which deadline `due_on` is: the policy's or one a person committed to. */
  due_source?: DueSource | null;
  /**
   * SCA and container: the day a person committed to while the finding has
   * no `due_on` (no status, the secondary source, or paused). A date a person
   * set, not an SLA: never overdue. `null` when `due_on` is set.
   */
  manual_due_on?: string | null;
}

export interface BaselineSourceSummary {
  check_type: "sca" | "container";
  baseline_source: BaselineSource;
  configured_source: BaselineSource | null;
  secondary_total: number;
}

export interface SecurityFindingPage {
  items: SecurityFindingItem[];
  next_cursor: string | null;
  baseline_key_missing_check_types: CheckType[];
  baseline_sources: BaselineSourceSummary[];
}

export interface FindingUnitState {
  unit_id: string;
  tool_family: string | null;
  scan_target: string;
  state: TargetState;
  hold_reason: HoldReason | null;
  hold_id: string | null;
  evidence_run_id: string | null;
  changed_at: string;
  unit_current_run_id: string | null;
  unit_retired_at: string | null;
}

export interface FindingOccurrence {
  run_id: string;
  received_at: string;
  executed_at: string | null;
  trigger: string;
  ref: string | null;
  commit_sha: string | null;
  scan_target: string;
  tool_name: string | null;
  tool_version: string | null;
  baseline_eligible: boolean | null;
  severity: FindingSeverity;
  location_uri: string | null;
  start_line: number | null;
  end_line: number | null;
  occurrence_count: number;
  tool_suppressed: boolean;
  message: string | null;
}

/** A portal scan that saw a package finding: its row on the Vulnerabilities tab. */
export interface FindingScanObservation {
  vulnerability_finding_id: string;
  scan_id: string;
  scan_kind: string;
  scan_status: string;
  ref: string | null;
  scanned_at: string;
  completed_at: string | null;
  /** The package and version that scan matched (purl). */
  package: string;
  installed_version?: string | null;
  fixed_version: string | null;
}

export interface SecurityFindingDetail extends SecurityFindingItem {
  gate_baseline_source: BaselineSource | null;
  first_seen_run_id: string | null;
  last_seen_run_id: string | null;
  first_seen_baseline_at: string | null;
  last_seen_baseline_at: string | null;
  last_seen_baseline_run_id: string | null;
  analysis_justification: string | null;
  analyst_user_id: string | null;
  analyzed_at: string | null;
  ticket_checked_at: string | null;
  ticket_check_error: string | null;
  revocation_confirmed_by_user_id: string | null;
  revocation_note: string | null;
  units: FindingUnitState[];
  occurrences: FindingOccurrence[];
  occurrence_total: number;
  /** SCA and container: the portal scans that saw it, newest first (50 at most). */
  observations?: FindingScanObservation[];
  observation_total?: number;
}

export interface FindingBulkResult {
  finding_id: string;
  success: boolean;
  status_code: number;
  error: string | null;
  detail: string | null;
  allowed_to: FindingStatus[] | null;
}

export interface FindingBulkResponse {
  target_status: FindingStatus;
  total: number;
  succeeded: number;
  failed: number;
  results: FindingBulkResult[];
}

export interface TicketRefreshResult {
  finding_id: string;
  ticket_status: string | null;
  ticket_resolved: boolean | null;
  ticket_checked_at: string | null;
  ticket_check_error: string | null;
}

/** The list filters the screen sends. Empty lists and nulls are left out. */
export interface FindingFilters {
  check_type: CheckType[];
  status: FindingStatusFilter[];
  severity: FindingSeverity[];
  /** Reported by any of these sources. */
  source: ObservedBy[];
  assignee: "me" | "none" | null;
  pr_only: boolean | null;
  include_secondary: boolean;
  /** Covered by an approved exception today (`true`), not covered (`false`), or either. */
  excepted: boolean | null;
  /** Sent only while the priority switch is on (the server ignores them off). */
  priority_tier: PriorityTier[];
  /** Findings holding any of these reason codes. */
  priority_reason: PriorityReasonCode[];
  sort: FindingSort;
}

/**
 * What `/v1/about` said about findings: on, off, not yet answered, or
 * unknown because it failed (the list is then asked and its answer decides).
 */
export type FindingsAvailability = "on" | "off" | "pending" | "unknown";

export const PAGE_SIZE = 50;

/** The query parameter that holds the finding open in the drawer. */
export const FINDING_PARAM = "finding";

/** What the view asks for first. */
export const DEFAULT_FILTERS: FindingFilters = {
  check_type: [],
  status: [],
  severity: [],
  source: [],
  assignee: null,
  pr_only: false,
  include_secondary: false,
  excepted: null,
  priority_tier: [],
  priority_reason: [],
  sort: "severity",
};

const root = (projectId: string) => `/v1/projects/${projectId}/findings`;

export const findingsKey = (projectId: string, ...rest: unknown[]) =>
  ["security-checks", projectId, "findings", ...rest] as const;

/** The query string of a filter set, without the parameters at their default. */
export function findingParams(
  filters: FindingFilters,
  cursor: string | null,
): Record<string, string | string[] | number> {
  const params: Record<string, string | string[] | number> = {
    sort: filters.sort,
    limit: PAGE_SIZE,
  };
  if (filters.check_type.length > 0) params.check_type = filters.check_type;
  if (filters.status.length > 0) params.status = filters.status;
  if (filters.severity.length > 0) params.severity = filters.severity;
  if (filters.source.length > 0) params.source = filters.source;
  if (filters.assignee) params.assignee = filters.assignee;
  if (filters.pr_only !== null) params.pr_only = String(filters.pr_only);
  if (filters.include_secondary) params.include_secondary = "true";
  if (filters.excepted !== null) params.excepted = String(filters.excepted);
  if (filters.priority_tier.length > 0) params.priority_tier = filters.priority_tier;
  if (filters.priority_reason.length > 0) {
    params.priority_reason = filters.priority_reason;
  }
  if (cursor) params.cursor = cursor;
  return params;
}

/** The API's answer while `SECURITY_FINDING_STATES_ENABLED` is off. */
export function isFindingsDisabled(error: unknown): boolean {
  return (
    error instanceof ProblemError &&
    error.status === 404 &&
    typeof error.problem?.type === "string" &&
    error.problem.type.endsWith("/security-findings-disabled")
  );
}

/** The `reason` extension a refusal carries, or null. */
export function problemReason(error: unknown): string | null {
  if (!(error instanceof ProblemError)) return null;
  const reason = error.problem?.reason;
  return typeof reason === "string" ? reason : null;
}

/** The last path segment of the problem type (`security-finding-busy`). */
export function problemSlug(error: unknown): string | null {
  if (!(error instanceof ProblemError)) return null;
  const type = error.problem?.type;
  if (typeof type !== "string") return null;
  return type.split("/").pop() ?? null;
}

export function useFindings(
  projectId: string,
  filters: FindingFilters,
  enabled = true,
) {
  const client = useQueryClient();
  const fallback = client.getDefaultOptions().queries?.retry;
  return useInfiniteQuery({
    queryKey: findingsKey(projectId, "list", filters),
    enabled,
    initialPageParam: null as string | null,
    getNextPageParam: (last: SecurityFindingPage) => last.next_cursor ?? null,
    queryFn: async ({ pageParam }) =>
      (
        await api.get<SecurityFindingPage>(root(projectId), {
          params: findingParams(filters, pageParam),
          paramsSerializer: { indexes: null },
        })
      ).data,
    // A disabled feature is an answer, not a failure worth asking again.
    // Anything else keeps the client's own retry setting.
    retry: (count, error) => {
      if (isFindingsDisabled(error)) return false;
      if (typeof fallback === "number") return count < fallback;
      if (typeof fallback === "boolean") return fallback && count < 3;
      if (typeof fallback === "function") return fallback(count, error);
      return count < 3;
    },
  });
}

export function useFindingDetail(projectId: string, findingId: string | null) {
  return useQuery({
    queryKey: findingsKey(projectId, "detail", findingId),
    enabled: findingId != null,
    queryFn: async () =>
      (await api.get<SecurityFindingDetail>(`${root(projectId)}/${findingId}`))
        .data,
  });
}

/** A single status change: the finding (200) or an approval request (202). */
export type StatusOutcome =
  | { kind: "changed"; detail: SecurityFindingDetail }
  | { kind: "approval_requested"; approval: TransitionApprovalOut };

export interface StatusChange {
  findingId: string;
  status: FindingStatus;
  justification?: string;
  expected_status: FindingStatus;
  revocation_confirmed?: boolean;
}

function useWriteDone(projectId: string) {
  const client = useQueryClient();
  return {
    client,
    invalidateLists: () =>
      client.invalidateQueries({ queryKey: findingsKey(projectId, "list") }),
    putDetail: (detail: SecurityFindingDetail) => {
      const queryKey = findingsKey(projectId, "detail", detail.id);
      // A read sent before the write must not answer over it.
      void client.cancelQueries({ queryKey, exact: true });
      client.setQueryData(queryKey, detail);
    },
  };
}

export function useChangeFindingStatus(projectId: string) {
  const done = useWriteDone(projectId);
  return useMutation<StatusOutcome, unknown, StatusChange>({
    mutationFn: async ({ findingId, ...body }) => {
      const response = await api.patch<
        SecurityFindingDetail | TransitionApprovalOut
      >(`${root(projectId)}/${findingId}/status`, body);
      return response.status === 202
        ? {
            kind: "approval_requested",
            approval: response.data as TransitionApprovalOut,
          }
        : { kind: "changed", detail: response.data as SecurityFindingDetail };
    },
    onSuccess: (outcome) => {
      if (outcome.kind === "changed") done.putDetail(outcome.detail);
      void done.invalidateLists();
    },
  });
}

export interface BulkChange {
  finding_ids: string[];
  target_status: FindingStatus;
  justification?: string;
  revocation_confirmed?: boolean;
}

export function useBulkChangeFindings(projectId: string) {
  const done = useWriteDone(projectId);
  return useMutation<FindingBulkResponse, unknown, BulkChange>({
    mutationFn: async (body) =>
      (
        await api.post<FindingBulkResponse>(
          `${root(projectId)}:bulk-transition`,
          body,
        )
      ).data,
    onSuccess: () => {
      void done.invalidateLists();
      void done.client.invalidateQueries({
        queryKey: findingsKey(projectId, "detail"),
      });
    },
  });
}

export interface AssignmentChange {
  findingId: string;
  /** Only the fields to change; `null` clears one. */
  body: {
    assignee_user_id?: string | null;
    ticket_url?: string | null;
    ticket_key?: string | null;
  };
}

export function useChangeFindingAssignment(projectId: string) {
  const done = useWriteDone(projectId);
  return useMutation<SecurityFindingDetail, unknown, AssignmentChange>({
    mutationFn: async ({ findingId, body }) =>
      (
        await api.patch<SecurityFindingDetail>(
          `${root(projectId)}/${findingId}/assignment`,
          body,
        )
      ).data,
    onSuccess: (detail) => {
      done.putDetail(detail);
      void done.invalidateLists();
    },
  });
}

export function useRefreshFindingTicket(projectId: string) {
  const done = useWriteDone(projectId);
  return useMutation<TicketRefreshResult, unknown, string>({
    mutationFn: async (findingId) =>
      (
        await api.post<TicketRefreshResult>(
          `${root(projectId)}/${findingId}/ticket-status/refresh`,
        )
      ).data,
    onSuccess: (result) => {
      const queryKey = findingsKey(projectId, "detail", result.finding_id);
      // A read sent before the check must not answer over its result. With no
      // detail yet there is nothing to patch, and the first load goes on.
      if (done.client.getQueryData(queryKey) !== undefined) {
        void done.client.cancelQueries({ queryKey, exact: true });
      }
      done.client.setQueryData<SecurityFindingDetail>(
        queryKey,
        (previous) =>
          previous === undefined
            ? previous
            : {
                ...previous,
                ticket_status: result.ticket_status,
                ticket_resolved: result.ticket_resolved,
                ticket_checked_at: result.ticket_checked_at,
                ticket_check_error: result.ticket_check_error,
              },
      );
    },
  });
}
