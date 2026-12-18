// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Ordering a service's findings by the tier they have for that service.
 *
 * The findings API orders one project's list by the stored priority and adds
 * each item's tier for every visible service (`service_priorities`). The
 * service screen merges its projects' lists and orders them by the tier for
 * this service: tier, then known exploitation, then severity, then each
 * item's position in its project's list. Inside one project that position
 * carries the server's EPSS order; between projects it does not compare EPSS
 * scores, which the list does not send.
 */
import type { SecurityFindingItem } from "@/features/projects/devsecops/findingsApi";

import { PRIORITY_TIERS, type PriorityTier } from "./vocabulary";

export interface ServicePriorityEntry {
  service_id: string;
  priority_tier: PriorityTier;
  priority_reasons: string[];
}

/** A list item with the priority fields `PRIORITY_STORAGE_ENABLED` adds. */
export type PrioritizedItem = SecurityFindingItem & {
  priority_tier?: PriorityTier | null;
  service_priorities?: ServicePriorityEntry[] | null;
};

export interface ServiceFinding {
  item: PrioritizedItem;
  projectId: string;
  projectName: string;
  tier: PriorityTier;
  reasons: string[];
  /** Position in the project's list as the server ordered it. */
  position: number;
}

export interface ProjectFindings {
  findings: ServiceFinding[];
  /** The page cap was reached before the top could be settled. */
  partial: boolean;
}

/** Mirrors `PRIORITY_SEVERITY_ORDER`: unknown ranks above medium. */
export const SEVERITY_ORDER = ["critical", "high", "unknown", "medium", "low", "info"];

function tierRank(tier: PriorityTier): number {
  return PRIORITY_TIERS.indexOf(tier);
}

export function compareServiceFindings(a: ServiceFinding, b: ServiceFinding): number {
  return (
    tierRank(a.tier) - tierRank(b.tier) ||
    Number(!a.reasons.includes("kev")) - Number(!b.reasons.includes("kev")) ||
    SEVERITY_ORDER.indexOf(a.item.severity) - SEVERITY_ORDER.indexOf(b.item.severity) ||
    a.position - b.position ||
    a.item.id.localeCompare(b.item.id)
  );
}

export async function collectServiceFindings(
  project: { id: string; name: string },
  serviceId: string,
  fetchPage: (
    cursor: string | null,
  ) => Promise<{ items: PrioritizedItem[]; next_cursor: string | null }>,
  { limit, maxPages }: { limit: number; maxPages: number },
): Promise<ProjectFindings> {
  const findings: ServiceFinding[] = [];
  let cursor: string | null = null;
  let position = 0;
  for (let page = 0; page < maxPages; page += 1) {
    const result: { items: PrioritizedItem[]; next_cursor: string | null } =
      await fetchPage(cursor);
    let lastStored: PriorityTier | null = null;
    for (const item of result.items) {
      const entry = item.service_priorities?.find((s) => s.service_id === serviceId);
      // No stored priority yet (or the service no longer holds the project).
      // Such rows sort last on the server, so they end the settling too.
      lastStored = item.priority_tier ?? null;
      if (entry) {
        findings.push({
          item,
          projectId: project.id,
          projectName: project.name,
          tier: entry.priority_tier,
          reasons: entry.priority_reasons,
          position,
        });
      }
      position += 1;
    }
    cursor = result.next_cursor;
    if (cursor === null || lastStored === null) return { findings, partial: false };
    // Nothing further down can have a tier more urgent than `lastStored`. An
    // item counts only if no unread one can outrank it: it is more urgent
    // than that bound, or it sits at the bound and the server already ordered
    // it there. An item lowered to the bound from a more urgent stored tier
    // can still be outranked within the tier.
    const bound = tierRank(lastStored);
    const settled = findings.filter((f) => {
      const rank = tierRank(f.tier);
      return rank < bound || (rank === bound && f.item.priority_tier === lastStored);
    });
    if (settled.length >= limit) return { findings, partial: false };
  }
  return { findings, partial: true };
}

export function topFindings(
  lists: readonly ProjectFindings[],
  limit: number,
): ServiceFinding[] {
  return lists
    .flatMap((list) => list.findings)
    .sort(compareServiceFindings)
    .slice(0, limit);
}
