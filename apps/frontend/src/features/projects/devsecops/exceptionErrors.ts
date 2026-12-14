// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Refusals of the finding exception calls in the reader's language: a
 * request (`POST .../finding-exceptions`) and a revocation.
 *
 * The tokens come from `reason` and the problem type
 * (apps/backend/services/finding_exception_errors.py), never from the
 * English `detail`. What is not an exception refusal (an upload being judged,
 * the change limit, an archived project, findings turned off) falls through
 * to the findings sentences, which name the `Retry-After` wait.
 */
import type { TFunction } from "i18next";

import { ProblemError } from "@/lib/problem";

import { PATH_PATTERN_REASONS } from "./exceptionRules";
import {
  findingErrorMessage,
  findingErrorToken,
  type FindingErrorToken,
} from "./findingErrors";
import { problemReason, problemSlug } from "./findingsApi";

/** Tokens with a sentence of their own under `findings.exceptions.errors`. */
export const EXCEPTION_ERROR_TOKENS = [
  "wide_scope_needs_group_admin",
  "exception_exists",
  "expiry_not_after_today",
  "expiry_beyond_cap",
  "approval_target_is_requester",
  "approval_target_ineligible",
  "scope_fields",
  ...PATH_PATTERN_REASONS,
  "secondary_source",
  "not_approved",
  "revoke_forbidden",
  "not_found",
] as const;
export type ExceptionErrorToken = (typeof EXCEPTION_ERROR_TOKENS)[number];

/** The `reason` values that are their own token. */
const SAME_NAME: ReadonlySet<string> = new Set([
  "wide_scope_needs_group_admin",
  "exception_exists",
  "expiry_not_after_today",
  "expiry_beyond_cap",
  "approval_target_is_requester",
  "approval_target_ineligible",
  "scope_fields",
  ...PATH_PATTERN_REASONS,
  "not_approved",
]);

export type ExceptionCall = "request" | "revoke";

export function exceptionErrorToken(
  error: unknown,
  call: ExceptionCall,
): ExceptionErrorToken | null {
  if (!(error instanceof ProblemError)) return null;
  // The lock and the limit first: the findings sentences carry the wait.
  if (error.status === 503 || error.status === 429) return null;
  const slug = problemSlug(error);
  const reason = problemReason(error);
  if (slug === "finding-exception-secondary-source") return "secondary_source";
  if (reason !== null && SAME_NAME.has(reason)) {
    return reason as ExceptionErrorToken;
  }
  // Revoking: neither the requester nor a Group Admin.
  if (call === "revoke" && error.status === 403 && reason === "forbidden") {
    return "revoke_forbidden";
  }
  // Any other 404 of these routes: the exception, or the project or group
  // it was read through, is not there for this caller (one answer for both).
  // Findings turned off is a 404 too and keeps its own sentence.
  if (error.status === 404 && slug !== "security-findings-disabled") {
    return "not_found";
  }
  return null;
}

/** The token a screen puts in `data-error`. */
export function exceptionErrorKind(
  error: unknown,
  call: ExceptionCall,
): ExceptionErrorToken | FindingErrorToken | "other" {
  return exceptionErrorToken(error, call) ?? findingErrorToken(error) ?? "other";
}

/** The last day the server allows, when it said so (`latest_allowed`). */
export function latestAllowed(error: unknown): string | null {
  if (!(error instanceof ProblemError)) return null;
  const value = error.problem?.latest_allowed;
  return typeof value === "string" ? value : null;
}

/** Display text for a failed exception call. */
export function exceptionErrorMessage(
  error: unknown,
  t: TFunction,
  call: ExceptionCall,
): string {
  const token = exceptionErrorToken(error, call);
  if (token !== null) {
    return t(`devsecops:findings.exceptions.errors.${token}`, {
      date: latestAllowed(error) ?? "",
    });
  }
  return findingErrorMessage(error, t, `findings.exceptions.failed.${call}`);
}
