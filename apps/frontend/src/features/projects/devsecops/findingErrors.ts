// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Refusals of the security findings API in the reader's language.
 *
 * The API names each refusal with a `reason` extension or the problem type
 * (docs-site reference/security-findings-api.md). Its `detail` is English,
 * so a refusal the screen knows is translated from the token, and only the
 * rest falls back to `problemMessage`.
 */
import type { TFunction } from "i18next";

import { isDemoReadOnlyError } from "@/lib/demoReadOnly";
import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";

import { isFindingsDisabled, problemReason, problemSlug } from "./findingsApi";

/** Tokens with a sentence of their own under `findings.errors`. */
export const FINDING_ERROR_TOKENS = [
  "disabled",
  "busy",
  "rate_limited",
  "secondary_source",
  "status_changed",
  "no_status",
  "approval_required",
  "already_open",
  "revocation_required",
  "justification_required",
  "invalid_transition",
  "assignee_not_assignable",
  "invalid_ticket_url",
  "invalid_ticket_key",
  "no_ticket",
  "ticket_changed",
  "archived",
  "forbidden",
] as const;
export type FindingErrorToken = (typeof FINDING_ERROR_TOKENS)[number];

const KNOWN_REASONS: ReadonlySet<string> = new Set([
  "status_changed",
  "no_status",
  "approval_required",
  "already_open",
  "revocation_required",
  "justification_required",
  "invalid_transition",
  "assignee_not_assignable",
  "invalid_ticket_url",
  "invalid_ticket_key",
  "no_ticket",
  "ticket_changed",
]);

/** The token of a findings refusal, or null for one the screen cannot name. */
export function findingErrorToken(error: unknown): FindingErrorToken | null {
  if (isDemoReadOnlyError(error)) return null;
  if (!(error instanceof ProblemError)) return null;
  if (isFindingsDisabled(error)) return "disabled";
  const slug = problemSlug(error);
  const reason = problemReason(error);
  if (error.status === 503 || reason === "subject_busy") return "busy";
  if (error.status === 429) return "rate_limited";
  // Before the reason: the approval endpoint answers this case with the
  // reason `subject_state`, the finding endpoints with `secondary_source`.
  if (slug === "security-finding-secondary-source") return "secondary_source";
  if (reason !== null && KNOWN_REASONS.has(reason)) {
    return reason as FindingErrorToken;
  }
  if (slug === "security-check-project-archived") return "archived";
  if (error.status === 403) return "forbidden";
  return null;
}

/**
 * Tokens whose sentence names the wait when the server sent `Retry-After`
 * (`findings.errors.<token>_after`, with the seconds as `count`).
 */
export const RETRY_AFTER_TOKENS = ["busy", "rate_limited"] as const;

/** Display text for a failed findings call. */
export function findingErrorMessage(
  error: unknown,
  t: TFunction,
  action: string,
): string {
  const token = findingErrorToken(error);
  if (
    (token === "busy" || token === "rate_limited") &&
    error instanceof ProblemError &&
    error.retryAfterSeconds !== null
  ) {
    return t(`devsecops:findings.errors.${token}_after`, {
      count: Math.max(1, error.retryAfterSeconds),
    });
  }
  if (token !== null) return t(`devsecops:findings.errors.${token}`);
  return problemMessage(error, t, { action });
}
