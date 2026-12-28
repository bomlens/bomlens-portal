// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Status changes an organization decided one person may not make alone.
 *
 * The flow is two calls on purpose. Asking does not move the finding, and
 * agreeing does; a single call that did both would put the requester's name on
 * a decision nobody else made. The API refuses a decision by the person who
 * asked, so the screen can offer the buttons and let the server be the rule.
 */
import type { AxiosRequestConfig } from "axios";

import { api } from "@/lib/api";

export type TransitionApprovalState = "pending" | "approved" | "rejected";

/**
 * Which subject a request names; exactly one of the three ids is set. A
 * request on a vulnerability names the finding's identity row
 * (`security_finding`) since 0.31.0.
 */
export type ApprovalSubjectKind = "security_finding" | "hold" | "exception";

export interface TransitionApprovalOut {
  id: string;
  subject_kind: ApprovalSubjectKind;
  /** A scan finding row; always null since 0.31.0 (see `security_finding_id`). */
  finding_id: null;
  security_finding_id: string | null;
  hold_id: string | null;
  exception_id: string | null;
  /** Null only for an exception that is a group rule. */
  project_id: string | null;
  /** The subject's group as it is now, not when the request was opened. */
  team_id: string;
  target_status: string;
  justification: string;
  /** Null once the requester's account is gone; the record outlives them. */
  requested_by_user_id: string | null;
  state: TransitionApprovalState;
  decided_by_user_id: string | null;
  decision_note: string | null;
  decided_at: string | null;
  created_at: string;
  /*
   * What the queue shows of the subject (unit 2b-15). Filled on the queue
   * only; the request and decision responses carry null.
   */
  /** The check the subject belongs to (sca, container, sast, ...). */
  check_type?: string | null;
  /**
   * The scan row the project's Vulnerabilities tab opens: the identity row's
   * row on the latest scan that saw it.
   */
  vulnerability_finding_id?: string | null;
  /** The advisory id of a package finding, the rule id of any other. */
  subject_ref?: string | null;
  subject_package_purl?: string | null;
  subject_location?: string | null;
  severity?: string | null;
}

export interface TransitionApprovalListOut {
  items: TransitionApprovalOut[];
  /** The whole queue, whatever the page. */
  total: number;
  page: number;
  page_size: number;
}

export interface RequestTransitionBody {
  finding_id: string;
  target_status: string;
  /** The approver has nothing else to judge, so the backend requires 10+ chars. */
  justification: string;
}

export async function requestTransition(
  body: RequestTransitionBody,
): Promise<TransitionApprovalOut> {
  const { data } = await api.post<TransitionApprovalOut>(
    "/v1/transition-approvals",
    body,
  );
  return data;
}

export async function decideTransition(
  approvalId: string,
  body: { approve: boolean; note?: string | null },
): Promise<TransitionApprovalOut> {
  const { data } = await api.post<TransitionApprovalOut>(
    `/v1/transition-approvals/${approvalId}/decision`,
    body,
  );
  return data;
}

/** One page of the requests waiting on a decision, scoped by the server to the caller's teams. */
export async function listPendingTransitions(
  params: { page: number; page_size: number },
  config?: AxiosRequestConfig,
): Promise<TransitionApprovalListOut> {
  const { data } = await api.get<TransitionApprovalListOut>(
    "/v1/transition-approvals",
    { ...config, params },
  );
  return data;
}

/**
 * The failure tokens the approval endpoints carry as a Problem extension.
 *
 * Read instead of `detail`, which the backend writes in English and always
 * will: rendering it puts English in front of a Korean reader on the screen
 * where the reason matters most. Two of these also share a status code, so the
 * token is the only way to tell "you asked for this" from "you lack the grade".
 */
export const APPROVAL_FAILURE_REASONS = [
  "self_decision",
  "not_team_admin",
  "approval_not_required",
  "already_open",
  "already_decided",
  "not_found",
  "baseline_key_holder",
  "subject_state",
  "note_required",
  "subject_busy",
  "apply_unavailable",
] as const;

export type ApprovalFailureReason = (typeof APPROVAL_FAILURE_REASONS)[number];

/** The token behind a failed approval call, or null when it carried none. */
export function approvalFailureReason(
  error: unknown,
): ApprovalFailureReason | null {
  const problem = (error as { problem?: Record<string, unknown> } | null)
    ?.problem;
  const reason = problem?.reason;
  return typeof reason === "string" &&
    (APPROVAL_FAILURE_REASONS as readonly string[]).includes(reason)
    ? (reason as ApprovalFailureReason)
    : null;
}

/**
 * Refusals the decision endpoint names with its problem type while reusing a
 * token (apps/backend/api/v1/transition_approvals.py `_VARIANTS`): the type
 * is read first, so "the check's baseline is the portal's own scan" is not
 * told as "the subject changed", nor "you retired the target" as "you asked
 * for it".
 */
export const APPROVAL_PROBLEM_VARIANTS = {
  "finding-exception-secondary-source": "exception_secondary_source",
  "security-finding-secondary-source": "secondary_source",
  "security-finding-hold-target-retirer": "target_retirer",
} as const;

/** What the screen names a refused decision by. */
export type ApprovalRefusal =
  | ApprovalFailureReason
  | (typeof APPROVAL_PROBLEM_VARIANTS)[keyof typeof APPROVAL_PROBLEM_VARIANTS]
  | "rate_limited"
  | "transition_refused";

/**
 * The refusal behind a failed decision: a problem type variant, then the
 * `reason` token, then the status (503 an upload being judged, 429 the
 * change limit, 422 a finding that moved to where the change is no longer
 * legal). Null when none applies.
 */
export function approvalRefusal(error: unknown): ApprovalRefusal | null {
  const failure = error as {
    status?: number;
    problem?: Record<string, unknown> | null;
  } | null;
  const type = failure?.problem?.type;
  if (typeof type === "string") {
    const slug = type.split("/").pop() ?? "";
    if (slug in APPROVAL_PROBLEM_VARIANTS) {
      return APPROVAL_PROBLEM_VARIANTS[slug as keyof typeof APPROVAL_PROBLEM_VARIANTS];
    }
  }
  const reason = approvalFailureReason(error);
  if (reason !== null) return reason;
  if (failure?.status === 503) return "subject_busy";
  if (failure?.status === 429) return "rate_limited";
  if (failure?.status === 422) return "transition_refused";
  return null;
}
