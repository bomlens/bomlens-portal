// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useQuery } from "@tanstack/react-query";

import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import { adminSourceMatchKey, getSourceMatchAdmin } from "@/features/admin/source-match/api";

/**
 * Whether the audit filters offer the names of source matching: only once a
 * service was registered. The tag outlives a deleted registration, whose rows
 * are still in the log.
 */
export function useSourceMatchAudited(): boolean {
  const supported = useDeploymentFeatures().source_match === true;
  const { data } = useQuery({
    queryKey: adminSourceMatchKey,
    queryFn: getSourceMatchAdmin,
    enabled: supported,
  });
  return supported && data !== undefined && data.etag !== "none";
}
