// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";

/**
 * True while the deployment reports the per-axis risk model
 * (`features.risk_v2`, `RISK_V2_ENABLED`). False until `/v1/about` answers.
 */
export function useRiskV2Enabled(): boolean {
  return useDeploymentFeatures().risk_v2 === true;
}
