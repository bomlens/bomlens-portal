// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";

/**
 * PRIORITY_STORAGE_ENABLED, as `/v1/about` reports it
 * (`features.finding_priority`). False while that is
 * loading or unreadable, so nothing priority related shows on a guess.
 */
export function usePriorityEnabled(): boolean {
  return useDeploymentFeatures().finding_priority === true;
}
