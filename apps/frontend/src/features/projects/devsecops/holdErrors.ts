// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Whole-request refusals of the hold calls in the reader's language: a
 * decision (`holds:release`, `holds:dismiss`), a release request on
 * `/v1/transition-approvals`, and a scan target retirement.
 *
 * The tokens come from `reason` and the problem type, never from the English
 * `detail` (docs-site reference/security-findings-api.md). What is not a hold
 * refusal (an upload being judged, the change limit, an archived project,
 * findings turned off, the role) falls through to the findings sentences,
 * which name the `Retry-After` wait.
 */
import type { TFunction } from "i18next";

import { ProblemError } from "@/lib/problem";

import {
  findingErrorMessage,
  findingErrorToken,
  type FindingErrorToken,
} from "./findingErrors";
import { isFindingsDisabled, problemReason, problemSlug } from "./findingsApi";

/** Tokens with a sentence of their own under `findings.holds.errors`. */
export const HOLD_ERROR_TOKENS = [
  "not_team_admin",
  "approval_not_required",
  "request_already_open",
  "hold_closed",
  "secondary_source",
  "target_retired",
  "target_not_found",
] as const;
export type HoldErrorToken = (typeof HOLD_ERROR_TOKENS)[number];

/** Which call failed: the same token means different things in each. */
export type HoldCall = "decide" | "request" | "retire";

export function holdErrorToken(
  error: unknown,
  call: HoldCall,
): HoldErrorToken | null {
  if (!(error instanceof ProblemError)) return null;
  // The lock and the limit first: the findings sentences carry the wait.
  if (error.status === 503 || error.status === 429) return null;
  const slug = problemSlug(error);
  const reason = problemReason(error);
  if (call === "request") {
    // The approval endpoint says "secondary source" with the problem type
    // and the shared token `subject_state`; check the type first.
    if (slug === "security-finding-secondary-source") return "secondary_source";
    if (reason === "not_team_admin") return "not_team_admin";
    if (reason === "approval_not_required") return "approval_not_required";
    if (reason === "already_open") return "request_already_open";
    if (reason === "subject_state") return "hold_closed";
    return null;
  }
  if (call === "retire") {
    if (slug === "security-check-target-retired" || reason === "unit_retired") {
      return "target_retired";
    }
    // Findings turned off is a 404 too; it keeps its own sentence.
    if (error.status === 404 && !isFindingsDisabled(error)) {
      return "target_not_found";
    }
  }
  return null;
}

/** The token a screen puts in `data-error`: the hold token, the findings one, or `other`. */
export function holdErrorKind(
  error: unknown,
  call: HoldCall,
): HoldErrorToken | FindingErrorToken | "other" {
  return holdErrorToken(error, call) ?? findingErrorToken(error) ?? "other";
}

/** Display text for a failed hold call. */
export function holdErrorMessage(
  error: unknown,
  t: TFunction,
  call: HoldCall,
): string {
  const token = holdErrorToken(error, call);
  if (token !== null) return t(`devsecops:findings.holds.errors.${token}`);
  return findingErrorMessage(error, t, `findings.holds.failed.${call}`);
}
