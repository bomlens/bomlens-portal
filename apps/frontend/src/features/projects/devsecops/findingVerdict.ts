// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * How the DevSecOps findings view reads an SCA or container finding's two
 * states (stage 2b, unit 2b-16).
 *
 * Once a package check's verdicts moved to the findings layer
 * (`verdict_cut_over`), `status` is the finding's lifecycle (the baseline
 * resolved it, it came back) and `verdict_status` the verdict a person gave,
 * which a status change starts from (D2b-23). Before the move, and on the
 * other checks, `status` is the only state. The Vulnerabilities tab reads the
 * same two values through `lib/verdictView`, which this reuses so both
 * screens call the same pair different in the same cases.
 */
import { differingVerdict } from "@/features/projects/lib/verdictView";

import type { SecurityFindingItem } from "./findingsApi";
import type { FindingStatus } from "./findingsVocabulary";

type Finding = Pick<
  SecurityFindingItem,
  | "check_type"
  | "status"
  | "verdict_cut_over"
  | "verdict_status"
  | "secondary_source"
  | "package_purl"
  | "vulnerability_ref"
>;

/** An SCA or container finding about a package: its row expands. */
export function isPackageFinding(finding: Finding): boolean {
  return (
    (finding.check_type === "sca" || finding.check_type === "container") &&
    (finding.package_purl != null || finding.vulnerability_ref != null)
  );
}

/**
 * The status a person's change is checked from and sent as
 * `expected_status`: the person's verdict on a cut-over check, else the
 * status. On a cut-over check the server takes a verdict even when the
 * lifecycle has no status (a row only pull requests saw), as it checks
 * from `coalesce(verdict_status, 'new')`. Null when no change is possible:
 * outside the workflow, or a finding of the secondary source.
 */
export function changeStartsFrom(finding: Finding): FindingStatus | null {
  if (finding.secondary_source) return null;
  if (finding.verdict_cut_over) return finding.verdict_status ?? "new";
  return finding.status;
}

/**
 * The person's verdict to show beside the status, when it says something
 * the status does not; null otherwise. A finding of the secondary source has
 * no state here, so it has none to compare.
 */
export function verdictBesideStatus(finding: Finding): FindingStatus | null {
  if (finding.status === null || finding.secondary_source) return null;
  return differingVerdict({
    status: finding.status,
    verdict_status: finding.verdict_status ?? null,
    verdict_cut_over: finding.verdict_cut_over === true,
  });
}

/** The Vulnerabilities tab with one scan's row open in its drawer. */
export function vulnerabilityDrawerPath(
  projectId: string,
  vulnerabilityFindingId: string,
): string {
  const query = new URLSearchParams({
    tab: "vulnerabilities",
    vuln: vulnerabilityFindingId,
  });
  return `/projects/${encodeURIComponent(projectId)}?${query.toString()}`;
}
