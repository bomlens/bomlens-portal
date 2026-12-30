// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

/**
 * `GET /v1/dashboard/action-queue` — the work waiting on a person.
 *
 * Mirrors `schemas/action_queue.py`. The counts are computed live rather than
 * read from a stored verdict, so this is one of the few dashboard reads worth
 * refetching when the tab regains focus: a colleague triaging a finding or an
 * admin editing a licence policy changes the answer without anything on this
 * page having happened.
 */

/** What fails the gate, in the order the row names them. */
export const GATE_BLOCKERS = [
  "critical",
  "forbidden_license",
  "malicious",
  "kev",
  "epss",
  "eol",
  "incomplete_scan",
  "source_match_unverified",
] as const;

export type GateBlocker = (typeof GATE_BLOCKERS)[number];

export interface GateBlockedProject {
  project_id: string;
  project_name: string;
  scan_id: string;
  critical_cve_count: number;
  forbidden_license_count: number;
  epss_gate_count: number;
  malicious_component_count: number;
  kev_gate_count: number;
  eol_gate_count: number;
  /** Libraries of an earlier source match that still block. */
  source_match_blocking_count?: number;
  blocked_by: GateBlocker[];
  /** The gate's English sentence. For other clients: screens build their own. */
  reason: string | null;
}

/** Projects, not findings: the rows `/projects?kev_due=1` opens. */
export interface KevSlaBucket {
  project_count: number;
  /** Projects with a KEV finding past its due date. */
  overdue: number;
  /** Projects with KEV findings due within a week and none overdue. */
  due_soon: number;
}

export interface StaleProject {
  project_id: string;
  project_name: string;
  last_succeeded_at: string | null;
}

export interface ActionQueue {
  pending_approvals: number;
  kev_sla: KevSlaBucket;
  /** The first ten; the count is `gate_blocked_count`. */
  gate_blocked: GateBlockedProject[];
  gate_blocked_count: number;
  /** Of all of those, how many each blocker fails; one project can be in two. */
  gate_blocked_by?: Partial<Record<GateBlocker, number>>;
  /** Projects that pass only because of an approved exception. Absent while
   *  the gate counts excepted findings. */
  gate_released_count?: number;
  /** The first ten; the count is `stale_project_count`. */
  stale_projects: StaleProject[];
  stale_project_count: number;
}

export async function getActionQueue(): Promise<ActionQueue> {
  const { data } = await api.get<ActionQueue>("/v1/dashboard/action-queue");
  return data;
}

export const ACTION_QUEUE_QUERY_KEY = ["dashboard", "action-queue"] as const;

export function useActionQueue() {
  return useQuery({
    queryKey: ACTION_QUEUE_QUERY_KEY,
    queryFn: getActionQueue,
    // The endpoint is rate limited per actor and its aggregates read every
    // open finding in scope, so this deliberately does not poll. A minute of
    // staleness on a work queue is not worth holding the connection pool.
    staleTime: 60_000,
    // The paragraph above said this was worth refetching on focus and the
    // query never asked for it, so the global `refetchOnWindowFocus: false`
    // applied and the count sat still. It matters more since C1 put this
    // number in the sidebar of every screen, where it is read all day.
    refetchOnWindowFocus: true,
  });
}
