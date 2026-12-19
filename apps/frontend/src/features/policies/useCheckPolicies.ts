// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Queries and the write for the per-gate check policies. */
import { useMutation, useQueries, useQuery, useQueryClient } from "@tanstack/react-query";

import {
  getGroupCheckPolicies,
  getOrganizationCheckPolicies,
  writeCheckPolicy,
} from "@/lib/checkPoliciesApi";

export function useGroupCheckPolicies(groupId: string | null) {
  return useQuery({
    queryKey: ["check-policies", "group", groupId],
    enabled: groupId !== null,
    retry: false,
    queryFn: () => getGroupCheckPolicies(groupId as string),
  });
}

/**
 * The rows of the groups above one. A reader without access to an ancestor
 * gets an error for it, which `inheritedFrom` allows for.
 */
export function useAncestorCheckPolicies(groupIds: string[]) {
  return useQueries({
    queries: groupIds.map((groupId) => ({
      queryKey: ["check-policies", "group", groupId],
      retry: false,
      queryFn: () => getGroupCheckPolicies(groupId),
    })),
  });
}

export function useOrganizationCheckPolicies(organizationId: string | null) {
  return useQuery({
    queryKey: ["check-policies", "organization", organizationId],
    enabled: organizationId !== null,
    retry: false,
    queryFn: () => getOrganizationCheckPolicies(organizationId as string),
  });
}

export function useWriteCheckPolicy() {
  const client = useQueryClient();
  return useMutation({
    mutationFn: writeCheckPolicy,
    onSuccess: (result) => {
      // A request leaves every policy as it was.
      void client.invalidateQueries({
        queryKey: [result.outcome === "requested" ? "change-requests" : "check-policies"],
      });
    },
  });
}
