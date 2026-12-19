// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The sentence of a refused decision or cancellation, from the server's
 * `reason` token (`services.change_request_service`), never its `detail`.
 */
import type { TFunction } from "i18next";

import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";

export const CHANGE_REFUSALS = [
  "not_group_admin",
  "self_decision",
  "not_requester",
  "already_closed",
  "expired",
  "requester_gone",
  "requester_not_authorized",
  "revision_conflict",
  "apply_unavailable",
  "busy",
] as const;

export function changeRefusal(
  error: unknown,
  t: TFunction,
  action: "decide" | "cancel",
): { token: string; text: string } {
  const reason =
    error instanceof ProblemError ? String(error.problem?.reason ?? "") : "";
  if ((CHANGE_REFUSALS as readonly string[]).includes(reason)) {
    return { token: reason, text: t(`changes.refusal.${reason}`) };
  }
  return {
    token: "failed",
    text: problemMessage(error, t, { action: `changes.failed.${action}` }),
  };
}
