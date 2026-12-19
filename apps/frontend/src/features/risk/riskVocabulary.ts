// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Mirrors `apps/backend/schemas/risk.py` (`risk_v2`); a backend test holds
 * the three lists to the backend's.
 */
export const RISK_AXES = [
  "dependency",
  "container",
  "code",
  "secret",
  "configuration",
  "runtime",
  "license",
] as const;
export type RiskAxisName = (typeof RISK_AXES)[number];

export const RISK_STATES = ["covered", "stale", "failed", "never"] as const;
export type RiskAxisState = (typeof RISK_STATES)[number];

export const RISK_REASONS = ["never", "failed", "not_judged"] as const;
export type RiskAxisReason = (typeof RISK_REASONS)[number];

export interface RiskAxis {
  axis: RiskAxisName;
  state: RiskAxisState;
  /** 0 to 100; null means unknown, never zero, and `reason` says why. */
  score: number | null;
  reason: RiskAxisReason | null;
}

export interface RiskV2 {
  model: "v2";
  /** The worst known axis; null when no axis is known. */
  overall: number | null;
  axes: RiskAxis[];
  unknown_axes: number;
}
