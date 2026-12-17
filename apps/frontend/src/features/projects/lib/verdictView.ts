// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * How the Vulnerabilities tab reads a finding's two states (stage 2b).
 *
 * On a gate whose verdicts moved to the finding layer the API returns two
 * values: `status`, the finding's lifecycle on the project's current scan
 * (the default branch resolved it, it came back), and `verdict_status`, the
 * verdict a person gave. They differ when the default branch resolved a
 * finding that a person had called, say, exploitable. A past scan shows the
 * person's verdict only: the lifecycle belongs to the current view.
 *
 * Kept in one place so the list row, the drawer and the full page agree.
 */
import type { VulnFindingStatus } from "@/features/projects/api/vulnerabilitiesApi";
import type { ProjectPublic } from "@/lib/projectsApi";

interface TwoStates {
  status: VulnFindingStatus;
  verdict_status?: VulnFindingStatus | null;
  verdict_cut_over?: boolean;
  pinned_status?: VulnFindingStatus | null;
}

/**
 * The person's verdict when it says something the status does not, else
 * null. Only on the current view of a cut-over gate: elsewhere the two are
 * the same value by construction.
 */
export function differingVerdict(finding: TwoStates): VulnFindingStatus | null {
  if (!finding.verdict_cut_over) return null;
  const verdict = finding.verdict_status;
  if (verdict == null || verdict === finding.status) return null;
  return verdict;
}

/**
 * The status a surface shows. A past scan shows what that scan's build gate
 * reads (`pinned_status`), never the automatic resolution; the current view
 * shows the lifecycle.
 */
export function shownStatus(
  finding: TwoStates,
  pastScan: boolean,
): VulnFindingStatus {
  if (pastScan && finding.pinned_status != null) return finding.pinned_status;
  return finding.status;
}

/**
 * The package gates whose verdicts cannot move to the finding layer because
 * no scan of the default branch exists (`verdict_cutover` of the project
 * API), in a fixed order. The "set the default branch" hint shows for these.
 */
/**
 * The gates of {@link gatesNeedingDefaultBranch} whose default branch scans
 * exist but are stale (stage 2b-12b, `stale_baseline_scan`): the hint asks
 * for a new scan there rather than for the setting.
 */
export function gatesWithStaleDefaultBranchScan(
  project: Pick<ProjectPublic, "verdict_cutover"> | null | undefined,
): Array<"sca" | "container"> {
  const entries = project?.verdict_cutover ?? [];
  return gatesNeedingDefaultBranch(project).filter((gate) =>
    entries.some((entry) => entry.check_type === gate && entry.state === "stale_baseline_scan"),
  );
}

export function gatesNeedingDefaultBranch(
  project: Pick<ProjectPublic, "verdict_cutover"> | null | undefined,
): Array<"sca" | "container"> {
  const entries = project?.verdict_cutover ?? [];
  return (["sca", "container"] as const).filter((gate) =>
    entries.some((entry) => entry.check_type === gate && entry.needs_default_branch),
  );
}
