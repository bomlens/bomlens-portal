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

/** `pkg:npm/lodash@4.17.20` as `lodash@4.17.20`: the ecosystem prefix is noise here. */
export function packageLabel(purl: string): string {
  const match = /^pkg:[^/]+\/(.+)$/.exec(purl);
  return match ? match[1] : purl;
}

/**
 * What an exception covers, in one line. A finding names its check, its
 * advisory or rule and its package; a rule or a pattern names itself. A
 * server that does not send the finding's name still gets the id prefix.
 */
export function exceptionSubject(
  exception: Pick<
    FindingException,
    "scope_kind" | "rule_id" | "path_pattern" | "security_finding_id"
  > &
    Partial<
      Pick<
        FindingException,
        "check_type" | "subject_ref" | "subject_package_purl" | "subject_location"
      >
    >,
  t: (key: string, options?: Record<string, unknown>) => string,
): string {
  if (exception.scope_kind === "finding") {
    const place = exception.subject_package_purl
      ? packageLabel(exception.subject_package_purl)
      : (exception.subject_location ?? null);
    if (exception.subject_ref) {
      const check = exception.check_type
        ? t(`devsecops:check.${exception.check_type}`)
        : null;
      return [check, exception.subject_ref, place].filter(Boolean).join(" · ");
    }
    return t("devsecops:findings.exceptions.subject.finding", {
      id: (exception.security_finding_id ?? "").slice(0, 8),
    });
  }
  if (exception.scope_kind === "path_pattern") {
    return [exception.path_pattern, exception.rule_id].filter(Boolean).join(" · ");
  }
  return exception.rule_id ?? "";
}
