// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * How the approval queue names a request's subject (unit 2b-15).
 *
 * After the SCA verdict cutover a request on a package finding names the
 * finding's identity row (`security_finding`, `finding_id` null) where it
 * named the scan row (`sca_finding`) before. Both are a finding's status, so
 * the queue shows them as one kind and tells them apart by their check
 * instead. A request asked before the cutover keeps its old kind and still
 * reads the same.
 */
import type { TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

/** What the queue calls a request: a finding's status, a hold, an exception. */
export type QueueKind = "finding" | "hold" | "exception";

export function queueKind(item: TransitionApprovalOut): QueueKind {
  return item.subject_kind === "sca_finding" || item.subject_kind === "security_finding"
    ? "finding"
    : item.subject_kind;
}

/**
 * The check the subject belongs to. A response without it (a single request
 * rather than the queue) still names the old SCA kind's check.
 */
export function approvalCheckType(item: TransitionApprovalOut): string | null {
  if (item.check_type) return item.check_type;
  return item.subject_kind === "sca_finding" ? "sca" : null;
}

export interface SubjectLink {
  to: string;
  /** Key under `approvals:transitions`. */
  labelKey: "open_vulnerability" | "open_finding" | "open_findings" | "open_exception";
}

/**
 * Where the subject is. A package finding opens the project's
 * Vulnerabilities tab on its scan row; any other finding opens the findings
 * view on its identity row; a hold the findings view; an exception its
 * drawer, on the project or the group.
 */
export function subjectLink(item: TransitionApprovalOut): SubjectLink | null {
  const project = item.project_id ? `/projects/${item.project_id}` : null;
  const findings = project ? `${project}?tab=devsecops&view=findings` : null;
  switch (queueKind(item)) {
    case "finding": {
      if (project === null) return null;
      const scanRow =
        item.vulnerability_finding_id ??
        (item.subject_kind === "sca_finding" ? item.finding_id : null);
      if (scanRow) {
        return {
          to: `${project}?tab=vulnerabilities&vuln=${encodeURIComponent(scanRow)}`,
          labelKey: "open_vulnerability",
        };
      }
      if (item.security_finding_id) {
        return {
          to: `${findings}&finding=${encodeURIComponent(item.security_finding_id)}`,
          labelKey: "open_finding",
        };
      }
      return null;
    }
    case "hold":
      return findings ? { to: findings, labelKey: "open_findings" } : null;
    case "exception":
      if (!item.exception_id) return null;
      return {
        to: findings
          ? `${findings}&exception=${encodeURIComponent(item.exception_id)}`
          : `/groups/${item.team_id}?dtab=exceptions&exception=${encodeURIComponent(item.exception_id)}`,
        labelKey: "open_exception",
      };
  }
}
