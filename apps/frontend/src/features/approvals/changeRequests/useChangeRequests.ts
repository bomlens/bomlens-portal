// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Queries and mutations for change requests.
 */
import {
  keepPreviousData,
  useIsMutating,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import { useAbout } from "@/features/about/api/useAbout";
import { QUEUE_PAGE_SIZE } from "@/features/approvals/useQueuePage";
import { api } from "@/lib/api";
import {
  cancelChangeRequest,
  decideChangeRequest,
  getChangeRequest,
  listPendingChangeRequests,
  type ChangeRequest,
} from "@/lib/changeRequestsApi";
import { getOrganizationCheckPolicies } from "@/lib/checkPoliciesApi";

const KEY = ["change-requests"] as const;
const DECIDE_KEY = [...KEY, "decide"] as const;

/** Whether this deployment serves change requests (false until known). */
export function useChangeRequestsEnabled(): boolean {
  return useAbout().data?.features?.change_requests === true;
}

export function usePendingChangeRequests(enabled: boolean, page: number) {
  return useQuery({
    queryKey: [...KEY, "pending", page],
    enabled,
    queryFn: () => listPendingChangeRequests({ page, page_size: QUEUE_PAGE_SIZE }),
    placeholderData: keepPreviousData,
  });
}

/** Whether a decision or a withdrawal is on its way. */
export function useDecidingChangeRequest(): boolean {
  return useIsMutating({ mutationKey: DECIDE_KEY }) > 0;
}

/** One request, for the drawer: a closed one opened from a link still reads. */
export function useChangeRequest(id: string | null) {
  return useQuery({
    queryKey: [...KEY, "one", id],
    enabled: id !== null,
    retry: false,
    queryFn: () => getChangeRequest(id as string),
  });
}

function useRefresh() {
  const client = useQueryClient();
  return () => {
    void client.invalidateQueries({ queryKey: KEY });
    // An approval applies the change, so every screen that reads it is stale.
    void client.invalidateQueries({ queryKey: ["check-policies"] });
    void client.invalidateQueries({ queryKey: ["gate-policies"] });
    void client.invalidateQueries({ queryKey: ["services"] });
    // The preview of a source match, in the drawer and in the project.
    void client.invalidateQueries({ queryKey: ["projects"] });
    void client.invalidateQueries({ queryKey: ["security-checks"] });
  };
}

export function useDecideChangeRequest(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationKey: DECIDE_KEY,
    mutationFn: (body: { approve: boolean; note: string | null }) =>
      decideChangeRequest(id, body),
    // Refetch after a refusal too: the request or the revision may have moved.
    onSettled: refresh,
  });
}

export function useCancelChangeRequest(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationKey: DECIDE_KEY,
    mutationFn: () => cancelChangeRequest(id),
    onSettled: refresh,
  });
}

/** `id` cut to what a reader can compare when no name is available. */
export function shortId(id: string): string {
  return id.slice(0, 8);
}

/** A project's name; its short id while loading or when it cannot be read. */
export function useProjectName(id: string): string {
  const query = useQuery({
    queryKey: [...KEY, "name", "project", id, ""],
    retry: false,
    staleTime: 60_000,
    queryFn: async (): Promise<string> =>
      (await api.get<{ name: string }>(`/v1/projects/${id}`)).data.name,
  });
  return query.data ?? shortId(id);
}

export type BaseRevisionState = "current" | "outdated" | "unknown";

/**
 * Whether the policy moved since the request was computed; an approval of an
 * outdated one is refused (`revision_conflict`). The revision is read from the
 * organization's check policies, so without them it is "unknown".
 */
export function useBaseRevisionState(request: ChangeRequest): BaseRevisionState {
  const enabled = useAbout().data?.features?.check_policies === true;
  const organization = useQuery({
    queryKey: ["check-policies", "organization", request.organization_id],
    enabled,
    retry: false,
    queryFn: () => getOrganizationCheckPolicies(request.organization_id),
  });
  const revision = organization.data?.policy_revision;
  if (revision === undefined) return "unknown";
  return revision === request.base_revision ? "current" : "outdated";
}
