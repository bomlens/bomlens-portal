// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Where to look at the findings a failing gate counted. The verdict stored
 * counts, not finding ids, so a link filters the project's current findings
 * of that gate at or above the gate's block severity (at every severity when
 * some counted by their priority), leaving out the ones a person closed or an exception released.
 */
import type { VerdictCheck } from "./verdictsApi";

/** Ranked most severe first; `unknown` counts as medium, as the gate does. */
const AT_OR_ABOVE: Record<VerdictCheck["policy"]["block_severity"], string[]> = {
  critical: ["critical"],
  high: ["critical", "high"],
  medium: ["critical", "high", "medium", "unknown"],
  low: ["critical", "high", "medium", "unknown", "low"],
  info: ["critical", "high", "medium", "unknown", "low", "info"],
};

export function severitiesAtOrAbove(
  block: VerdictCheck["policy"]["block_severity"],
): string[] {
  return AT_OR_ABOVE[block] ?? AT_OR_ABOVE.critical;
}

export interface FindingLink {
  kind: "vulnerabilities" | "findings" | "licenses" | "exceptions";
  to: string;
}

/**
 * The links of one gate. The SCA gate reads the Vulnerabilities tab (and the
 * licence view when a forbidden licence blocks); upload gates read the
 * Findings view, offered only while the server answers it.
 */
export function findingLinks(
  projectId: string,
  check: VerdictCheck,
  findingsOn: boolean,
): FindingLink[] {
  const links: FindingLink[] = [];
  const base = `/projects/${projectId}`;
  // A finding that counts by its priority can have any severity.
  const byPriority = (check.priority_blocking_count ?? 0) > 0;
  const severities = severitiesAtOrAbove(
    byPriority ? "info" : check.policy.block_severity,
  ).join(",");
  if (check.state === "violation" && check.blocking_count > 0) {
    if (check.check_type === "sca") {
      links.push({
        kind: "vulnerabilities",
        to: `${base}?tab=vulnerabilities&severity=${severities}&status=new,analyzing,exploitable`,
      });
    } else if (findingsOn) {
      links.push({
        kind: "findings",
        to: `${base}?tab=devsecops&view=findings&gate_check=${check.check_type}&gate_severity=${severities}`,
      });
    }
  }
  if (check.reason_codes.includes("forbidden_license")) {
    links.push({
      kind: "licenses",
      to: `${base}?tab=compliance&compliance_category=forbidden`,
    });
  }
  if (check.excepted_count > 0 && findingsOn) {
    links.push({
      kind: "exceptions",
      to: `${base}?tab=devsecops&view=findings&exceptions=1`,
    });
  }
  return links;
}
