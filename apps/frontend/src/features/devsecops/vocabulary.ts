// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Vocabulary of the company-wide DevSecOps view and the ISO/IEC 18974
 * evidence views. Each list mirrors a backend source, and
 * `tests/unit/contracts/devsecopsEvidenceVocabulary.test.ts` holds them
 * together and against both locales:
 *
 * - `APPLICABILITY_STATES`: `services/coverage_service.py`
 * - `FAILURE_REASONS`: `schemas/devsecops_dashboard.py`
 * - `EVIDENCE_STATES`, `EVIDENCE_ITEM_IDS`, `OTHER_CHECK_CATEGORIES` (from
 *   the check lists): `services/iso18974_evidence.json`
 * - `EVIDENCE_LINK_KINDS`: `schemas/iso18974_evidence.py`
 */
import type { MarkerShape } from "@/components/primer/Marker";
import type { CheckType } from "@/features/projects/devsecops/vocabulary";

import type { DashboardProject } from "./api";

export const APPLICABILITY_STATES = [
  "covered",
  "stale",
  "failed",
  "never",
  "not_applicable",
] as const;
export type ApplicabilityState = (typeof APPLICABILITY_STATES)[number];

/** `covered` and `stale` count as applied (the maturity rule). */
export const APPLIED_STATES: readonly ApplicabilityState[] = ["covered", "stale"];

export const FAILURE_REASONS = [
  "processing_failed",
  "tool_execution_failed",
  "reported_failed",
] as const;
export type FailureReason = (typeof FAILURE_REASONS)[number];

export const EVIDENCE_STATES = [
  "recorded",
  "partial",
  "none",
  "out_of_scope",
] as const;
export type EvidenceState = (typeof EVIDENCE_STATES)[number];

/** Catalog items in the catalog's order. */
export const EVIDENCE_ITEM_IDS = [
  "4.1.1",
  "4.1.2",
  "4.1.3",
  "4.1.4.2",
  "4.1.5.1",
  "4.2.1",
  "4.2.2",
  "4.3.1.1",
  "4.3.1.2",
  "4.3.2.1",
  "4.3.2.2",
] as const;

/** i18n keys cannot hold a dot inside a segment, so `4.3.2.1` is `4_3_2_1`. */
export function evidenceItemKey(id: string): string {
  return id.replaceAll(".", "_");
}

export const OTHER_CHECK_CATEGORIES = ["beyond_standard", "no_linked_item"] as const;
export type OtherCheckCategory = (typeof OTHER_CHECK_CATEGORIES)[number];

/**
 * Which checks fall in each category. SAST, IaC and DAST are hardening
 * beyond the standard; secret detection has no linked item in the Trusted
 * OSS mapping (D1-18).
 */
export const OTHER_CHECKS: Record<OtherCheckCategory, readonly CheckType[]> = {
  beyond_standard: ["sast", "iac", "dast"],
  no_linked_item: ["secret_detection"],
};

export const EVIDENCE_LINK_KINDS = [
  "security_check_runs",
  "scan_schedule",
  "release_snapshots",
  "sbom_export",
  "vulnerabilities",
  "vex_export",
] as const;
export type EvidenceLinkKind = (typeof EVIDENCE_LINK_KINDS)[number];

/**
 * Where a link's records are on the project page. The API links name API
 * paths; the screen sends the reader to the tab that shows those records.
 * A scan schedule has no screen of its own, so it is named without a link.
 */
export const EVIDENCE_LINK_TAB: Record<EvidenceLinkKind, string | null> = {
  security_check_runs: "devsecops",
  scan_schedule: null,
  release_snapshots: "releases",
  sbom_export: "reports",
  vulnerabilities: "vulnerabilities",
  vex_export: "reports",
};

/** The `days` the failure list offers; the API accepts 1 to 30. */
export const FAILURE_WINDOWS = [7, 30] as const;
export type FailureWindow = (typeof FAILURE_WINDOWS)[number];

/**
 * The maturity buckets the distribution counts, and the level filter's
 * values: level 3 is split by whether a check in it was declared not
 * applicable, the same split the API makes.
 */
export const MATURITY_BUCKETS = ["level_1", "level_2", "level_3", "level_3_na"] as const;
export type MaturityBucketKey = (typeof MATURITY_BUCKETS)[number];
export type MaturityFilter = "all" | MaturityBucketKey;

/**
 * Fill and shape per bucket, shared by the maturity distribution bar and the
 * maturity meter. Maturity is not a risk grade and not an action, so the fills
 * are the neutral and success status tokens, never the accent (design-system
 * principle 6). The shape and the word tell the two level 3 buckets apart, not
 * the shade. `--muted-foreground` is HSL channels, so it sits inside hsl();
 * the status tokens are complete colours.
 */
export const MATURITY_BUCKET_STYLE: Record<
  MaturityBucketKey,
  { color: string; shape: MarkerShape }
> = {
  level_1: { color: "hsl(var(--muted-foreground))", shape: "dash" },
  level_2: { color: "var(--status-success-border)", shape: "ring" },
  level_3: { color: "var(--status-success)", shape: "circle" },
  level_3_na: { color: "var(--status-success-foreground)", shape: "square" },
};

export function projectBucket(
  maturity: Pick<DashboardProject["maturity"], "level"> & {
    not_applicable_in_level: readonly unknown[];
  },
): MaturityBucketKey {
  if (maturity.level < 3) return maturity.level === 1 ? "level_1" : "level_2";
  return maturity.not_applicable_in_level.length > 0 ? "level_3_na" : "level_3";
}
