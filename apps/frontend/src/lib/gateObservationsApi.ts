// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Observation period counts (`/v1/gate-verdicts`, stage 4). The route answers
 * only while `features.gate_checks` of `GET /v1/about` is true.
 */
import { api } from "@/lib/api";

export interface GateObservationCounts {
  check_type: string;
  observed_commits: number;
  would_block_commits: number;
  observed_projects: number;
  would_block_projects: number;
}

export interface GateObservations {
  window_days: number;
  since: string;
  totals: GateObservationCounts[];
}

export type GateObservationScope = { group_id: string } | { organization_id: string };

export async function getGateObservations(
  scope: GateObservationScope,
): Promise<GateObservations> {
  const { data } = await api.get<GateObservations>("/v1/gate-verdicts/observation-counts", {
    params: scope,
  });
  return data;
}
