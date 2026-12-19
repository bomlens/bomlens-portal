// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `risk_v2` in the static demo (stage 3, unit 3-12). The capture runs with
 * `RISK_V2_ENABLED` off, so this derives it from the captured overview of the
 * same project: the dependency and licence axes from its distributions, with
 * the backend's bands (`services/risk_score.py`), and every other check as
 * never run.
 */
import { RISK_AXES, type RiskAxis, type RiskV2 } from "@/features/risk/riskVocabulary";

export interface DemoOverview {
  severity_distribution?: Record<string, number>;
  license_distribution?: Record<string, number>;
}

const K = 4;
const SECURITY_BANDS = [
  ["critical", 75, 100],
  ["high", 50, 74],
  ["medium", 25, 49],
  ["low", 1, 24],
] as const;
const LICENSE_BANDS = [
  ["forbidden", 75, 100],
  ["conditional", 25, 49],
  ["unknown", 1, 24],
] as const;

function score(
  counts: Record<string, number>,
  bands: readonly (readonly [string, number, number])[],
): number {
  for (const [key, floor, ceiling] of bands) {
    const count = counts[key] ?? 0;
    if (count > 0) {
      return Math.round((floor + (ceiling - floor) * (count / (count + K))) * 10) / 10;
    }
  }
  return 0;
}

/** `overview` is null for a project the capture never scanned. */
export function demoRiskV2(overview: DemoOverview | null): RiskV2 {
  const severity = { ...overview?.severity_distribution };
  // The v2 axes count unknown severity as medium: unknown is not zero.
  severity.medium = (severity.medium ?? 0) + (severity.unknown ?? 0);
  const axes: RiskAxis[] = RISK_AXES.map((axis) => {
    if (overview && axis === "dependency") {
      return { axis, state: "covered", score: score(severity, SECURITY_BANDS), reason: null };
    }
    if (overview && axis === "license") {
      return {
        axis,
        state: "covered",
        score: score(overview.license_distribution ?? {}, LICENSE_BANDS),
        reason: null,
      };
    }
    return { axis, state: "never", score: null, reason: "never" };
  });
  const known = axes.flatMap((a) => (a.score === null ? [] : [a.score]));
  return {
    model: "v2",
    overall: known.length > 0 ? Math.max(...known) : null,
    axes,
    unknown_axes: axes.length - known.length,
  };
}
