// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * TanStack Query hook for the SCA verdict cutover panel (stage 2b).
 *
 * Polls every 60s like the other health panels: the cutover beat runs every
 * 15 minutes and the consistency check daily, so a faster poll would only
 * re-read unchanged state.
 */
import { useQuery, type UseQueryResult } from "@tanstack/react-query";

import {
  getScaVerdictCutoverStatus,
  type ScaVerdictCutoverStatus,
} from "@/features/admin/health/api/adminScaVerdictCutoverApi";

export function scaVerdictCutoverQueryKey() {
  return ["admin", "sca-verdict-cutover"] as const;
}

export function useScaVerdictCutover(options?: {
  refetchIntervalMs?: number | false;
}): UseQueryResult<ScaVerdictCutoverStatus, Error> {
  return useQuery({
    queryKey: scaVerdictCutoverQueryKey(),
    queryFn: () => getScaVerdictCutoverStatus(),
    refetchInterval: options?.refetchIntervalMs ?? 60_000,
  });
}
