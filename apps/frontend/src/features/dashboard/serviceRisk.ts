// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** One service's v2 risk from the `risk_v2` of its linked projects. */
import type { RiskV2 } from "@/features/risk/riskVocabulary";

export type ServiceRiskNote =
  | "complete"
  | "unknown"
  | "capped"
  | "unavailable"
  | "failed"
  | "none";

/** One project's read: its `risk_v2`, or why there is none. */
export type ServiceRiskRead = RiskV2 | "failed" | "unavailable";

export interface ServiceRiskSummary {
  /** The highest known score; null when no project has one. Never zero for unknown. */
  score: number | null;
  /** The most important reason the score may understate the risk. */
  note: ServiceRiskNote;
}

/**
 * `reads` holds one entry per project read: `failed` when the request did,
 * `unavailable` when the answer had no `risk_v2`. `total` is the number of
 * linked projects.
 */
export function summarizeServiceRisk(
  reads: readonly ServiceRiskRead[],
  total: number,
): ServiceRiskSummary {
  const risks = reads.filter((r): r is RiskV2 => typeof r !== "string");
  const known = risks.flatMap((r) => (r.overall !== null ? [r.overall] : []));
  const score = known.length > 0 ? Math.max(...known) : null;
  let note: ServiceRiskNote = "complete";
  if (total === 0) note = "none";
  else if (reads.includes("failed")) note = "failed";
  else if (reads.includes("unavailable")) note = "unavailable";
  else if (total > reads.length) note = "capped";
  else if (risks.some((r) => r.overall === null || r.unknown_axes > 0)) note = "unknown";
  return { score, note };
}
