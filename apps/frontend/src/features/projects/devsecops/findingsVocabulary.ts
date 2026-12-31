// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Vocabulary of the security findings view (stage 2a, unit 2a-14a).
 *
 * Mirrors of `apps/backend/schemas/security_finding_read.py` (the query
 * parameter literals) and `apps/backend/services/security_finding_transition.py`
 * (which targets a person may choose). The status workflow itself is the SCA
 * one (`features/projects/lib/vulnerabilityTransitions.ts`), reused as the
 * backend reuses it. `tests/unit/contracts/securityFindingVocabulary.test.ts`
 * holds every list here to its backend source and to both locales.
 */
import {
  STATUS_TRANSITIONS,
  type VulnerabilityStatus,
} from "@/features/projects/lib/vulnerabilityTransitions";

import type { CheckType } from "./vocabulary";

export type FindingStatus = VulnerabilityStatus;

export const FINDING_SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
] as const;
export type FindingSeverity = (typeof FINDING_SEVERITIES)[number];

export const FINGERPRINT_BASES = [
  "tool",
  "resource",
  "line",
  "package",
] as const;
export type FingerprintBasis = (typeof FINGERPRINT_BASES)[number];

export const HOLD_REASONS = [
  "rules_listing",
  "tool_version_changed",
  "drop",
  "unit_retired",
  "initial_calc",
] as const;
export type HoldReason = (typeof HOLD_REASONS)[number];

/**
 * Which sources reported a finding (`observed_by`) and the list's `source`
 * filter: `sarif` for uploads, `portal` for the portal's own scans.
 */
export const OBSERVED_BY_VALUES = ["sarif", "portal"] as const;
export type ObservedBy = (typeof OBSERVED_BY_VALUES)[number];

/** Which deadline `due_on` is (`due_source`): the policy's or a person's. */
export const DUE_SOURCES = ["sla", "manual"] as const;
export type DueSource = (typeof DUE_SOURCES)[number];

/**
 * Every `sort` value the backend accepts. `priority` answers only while
 * PRIORITY_STORAGE_ENABLED is on, so the view offers it only then.
 */
export const FINDING_SORTS = [
  "severity",
  "last_seen",
  "first_seen",
  "priority",
] as const;
export type FindingSort = (typeof FINDING_SORTS)[number];

/**
 * What the view filters on when the reader sorts by priority and has chosen no
 * status: the backend's `AUTO_RESOLVABLE_STATUSES`, the findings that still
 * need work. The partial index of the priority order covers them (and
 * unresolved suppressed ones), so this filter can walk it. A contract test
 * holds the two lists together.
 */
export const PRIORITY_SORT_STATUSES = [
  "new",
  "analyzing",
  "exploitable",
] as const;

/** The status filter: the seven statuses and `none` (outside the workflow). */
export const STATUS_FILTER_VALUES = [
  "new",
  "analyzing",
  "exploitable",
  "not_affected",
  "false_positive",
  "suppressed",
  "fixed",
  "none",
] as const;
export type FindingStatusFilter = (typeof STATUS_FILTER_VALUES)[number];

export const RESOLUTION_CONTEXTS = [
  "general",
  "tool_version_changed",
  "rules_listing_hold",
  "drop_hold",
  "unit_retired_hold",
  "initial_calc",
  "superseded",
  "advisory_withdrawn",
  "identification_review",
] as const;
export type ResolutionContext = (typeof RESOLUTION_CONTEXTS)[number];

export const TARGET_STATES = ["present", "absent", "held"] as const;
export type TargetState = (typeof TARGET_STATES)[number];

/**
 * Targets a person may not choose, per check (`GATE_FORBIDDEN_TARGETS`). On
 * the findings layer an accepted risk is an exception with an expiry date
 * (unit 2a-14c), not a suppression.
 */
export const GATE_FORBIDDEN_TARGETS: Record<
  CheckType,
  readonly FindingStatus[]
> = {
  secret_detection: ["suppressed"],
  sast: ["suppressed"],
  sca: ["suppressed"],
  container: ["suppressed"],
  iac: ["suppressed"],
  dast: ["suppressed"],
};

/** Targets that need a justification of at least 10 characters. */
export const STATUS_REQUIRES_JUSTIFICATION: ReadonlySet<FindingStatus> =
  new Set<FindingStatus>(["exploitable", "not_affected", "false_positive"]);

export const MIN_JUSTIFICATION_LENGTH = 10;

/** Most findings one bulk call changes (`BULK_MAX`). */
export const BULK_MAX = 200;

/** Where a person may move a finding of this check from `current`. */
export function allowedTargets(
  checkType: CheckType,
  current: FindingStatus,
): FindingStatus[] {
  const banned = GATE_FORBIDDEN_TARGETS[checkType] ?? [];
  return (STATUS_TRANSITIONS[current] ?? []).filter(
    (target) => !banned.includes(target),
  );
}

/** Every target any check allows from some status: the bulk bar's choices. */
export function bulkTargets(): FindingStatus[] {
  const all = new Set<FindingStatus>();
  for (const targets of Object.values(STATUS_TRANSITIONS)) {
    for (const target of targets) all.add(target);
  }
  return [...all].filter(
    (target) =>
      !Object.values(GATE_FORBIDDEN_TARGETS).every((banned) =>
        banned.includes(target),
      ),
  );
}

/** What a move needs besides the status: a reason, a revocation. */
export function transitionNeeds(
  target: FindingStatus,
  secret: boolean,
): { justification: boolean; revocation: boolean } {
  const revocation = secret && target === "fixed";
  return {
    justification: STATUS_REQUIRES_JUSTIFICATION.has(target) || revocation,
    revocation,
  };
}
