// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Mirrors `apps/backend/schemas/service.py`. */
export const EXPOSURES = ["internet", "internal", "unknown"] as const;
export type Exposure = (typeof EXPOSURES)[number];

export const ENVIRONMENTS = ["production", "non_production", "unknown"] as const;
export type Environment = (typeof ENVIRONMENTS)[number];

export const DATA_CLASSIFICATIONS = [
  "public",
  "internal",
  "confidential",
  "restricted",
  "unknown",
] as const;
export type DataClassification = (typeof DATA_CLASSIFICATIONS)[number];

/** Most urgent first, as `PRIORITY_TIER_VALUES` orders them. */
export const PRIORITY_TIERS = ["urgent", "high", "medium", "low"] as const;
export type PriorityTier = (typeof PRIORITY_TIERS)[number];
