// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Vocabulary of the finding priority, model p1 (stage 3, unit 3-11). Mirrors
 * of `apps/backend/models/security_finding_vocab.py`;
 * `tests/unit/contracts/priorityVocabulary.test.ts` holds both to their source
 * and to both locales.
 */

/** Tiers, most urgent first. */
export const PRIORITY_TIERS = ["urgent", "high", "medium", "low"] as const;
export type PriorityTier = (typeof PRIORITY_TIERS)[number];

/** Reason codes, in the order a result lists them (the rule table order). */
export const PRIORITY_REASON_CODES = [
  "kev",
  "secret",
  "epss_high",
  "reachable",
  "internet_exposed",
  "exposure_unknown",
  "production",
  "environment_unknown",
  "unreachable",
  "severity_unknown",
  "kev_unknown",
  "epss_unknown",
  "reachability_unknown",
  "fix_available",
  "fix_unknown",
] as const;
export type PriorityReasonCode = (typeof PRIORITY_REASON_CODES)[number];

export const EXPOSURES = ["internet", "internal", "unknown"] as const;
export const ENVIRONMENTS = ["production", "non_production", "unknown"] as const;

export interface ServicePriority {
  service_id: string;
  service_name: string;
  exposure: (typeof EXPOSURES)[number];
  environment: (typeof ENVIRONMENTS)[number];
  priority_tier: PriorityTier;
  priority_reasons: string[];
}

/**
 * The priority fields of a list item. Absent while
 * PRIORITY_STORAGE_ENABLED is off, null until the portal computes them.
 */
export interface PriorityFields {
  priority_tier?: PriorityTier | null;
  priority_reasons?: string[] | null;
  priority_model?: string | null;
  priority_computed_at?: string | null;
}

export function isReasonCode(code: string): code is PriorityReasonCode {
  return (PRIORITY_REASON_CODES as readonly string[]).includes(code);
}
