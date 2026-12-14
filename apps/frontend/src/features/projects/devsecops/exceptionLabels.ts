// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** How the exception screens label an exception (unit 2a-14c). */
import type { ExceptionStatus } from "./exceptionRules";
import type { FindingException } from "./exceptionsApi";

export const EXCEPTION_STATUS_TONE: Record<
  ExceptionStatus,
  "progress" | "success" | "danger" | "neutral"
> = {
  requested: "progress",
  approved: "success",
  rejected: "danger",
  expired: "neutral",
  revoked: "neutral",
};

/** What an exception covers, in one line: a rule, a pattern or a finding. */
export function exceptionSubject(
  exception: Pick<
    FindingException,
    "scope_kind" | "rule_id" | "path_pattern" | "security_finding_id"
  >,
  t: (key: string, options?: Record<string, unknown>) => string,
): string {
  if (exception.scope_kind === "finding") {
    return t("devsecops:findings.exceptions.subject.finding", {
      id: (exception.security_finding_id ?? "").slice(0, 8),
    });
  }
  if (exception.scope_kind === "path_pattern") {
    return [exception.path_pattern, exception.rule_id].filter(Boolean).join(" · ");
  }
  return exception.rule_id ?? "";
}
