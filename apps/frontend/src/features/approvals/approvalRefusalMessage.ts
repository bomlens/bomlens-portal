// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { TFunction } from "i18next";

import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";
import {
  approvalRefusal,
  type ApprovalRefusal,
} from "@/lib/transitionApprovalsApi";

/**
 * The sentence of a refused decision, with the wait when the server named one.
 *
 * Approving a group rule is answered with the same status and token when a
 * lock is held and when the rule reaches too much to apply at once. Only the
 * first says how long to wait; without a wait the sentence says to ask for the
 * exception on a lower group.
 */
export function refusalMessage(
  error: unknown,
  t: TFunction,
  { approvesGroupRule = false }: { approvesGroupRule?: boolean } = {},
): { token: ApprovalRefusal | "failed"; text: string } {
  const token = approvalRefusal(error);
  if (token === null) {
    return {
      token: "failed",
      text: problemMessage(error, t, { action: "transitions.toast.failed" }),
    };
  }
  if (
    (token === "subject_busy" || token === "rate_limited") &&
    error instanceof ProblemError &&
    error.retryAfterSeconds !== null
  ) {
    return {
      token,
      text: t(`transitions.toast.failed_${token}_after`, {
        count: Math.max(1, error.retryAfterSeconds),
      }),
    };
  }
  const key =
    token === "subject_busy" && approvesGroupRule ? "group_rule_busy" : token;
  return { token, text: t(`transitions.toast.failed_${key}`) };
}
