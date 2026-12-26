// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Queries and mutations for change requests, and the names behind their ids.
 */
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { useAbout } from "@/features/about/api/useAbout";
import { getGroup, getGroupMembers } from "@/features/groups/api/groupsApi";
import { api } from "@/lib/api";
import {
  cancelChangeRequest,
  decideChangeRequest,
  getChangeRequest,
  listPendingChangeRequests,
  type ChangeRequest,
} from "@/lib/changeRequestsApi";
import { getOrganizationCheckPolicies } from "@/lib/checkPoliciesApi";
import { useAuthStore } from "@/stores/authStore";

const KEY = ["change-requests"] as const;

/** Whether this deployment serves change requests (false until known). */
export function useChangeRequestsEnabled(): boolean {
  return useAbout().data?.features?.change_requests === true;
}

export function usePendingChangeRequests(enabled: boolean) {
  return useQuery({
    queryKey: [...KEY, "pending"],
    enabled,
    queryFn: () => listPendingChangeRequests(),
  });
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
    void client.invalidateQueries({ queryKey: ["security-checks"] });
  };
}

export function useDecideChangeRequest(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: (body: { approve: boolean; note: string | null }) =>
      decideChangeRequest(id, body),
    // Refetch after a refusal too: the request or the revision may have moved.
    onSettled: refresh,
  });
}

export function useCancelChangeRequest(id: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: () => cancelChangeRequest(id),
    onSettled: refresh,
  });
}

/** `id` cut to what a reader can compare when no name is available. */
export function shortId(id: string): string {
  return id.slice(0, 8);
}

/**
 * What the request is about, by name: the group, project or service it
 * targets. Null while loading; a short id when the name cannot be read.
 */
export function useTargetName(request: ChangeRequest): string | null {
  const { target_kind: kind, target_id: id, payload } = request;
  const source =
    kind === "service_attribute" || kind === "service_link"
      ? "service"
      : kind === "not_applicable" || kind === "baseline_key"
        ? "project"
        : kind === "org_setting" || request.group_id === null
          ? "organization"
          : "group";
  const projectId = kind === "service_link" ? String(payload.project_id ?? "") : "";
  const query = useQuery({
    queryKey: [...KEY, "name", source, id, projectId],
    enabled: source !== "organization",
    retry: false,
    staleTime: 60_000,
    queryFn: async (): Promise<string> => {
      if (source === "group") return (await getGroup(id)).name;
      if (source === "project") {
        return (await api.get<{ name: string }>(`/v1/projects/${id}`)).data.name;
      }
      const service = (await api.get<{ name: string }>(`/v1/services/${id}`)).data.name;
      if (!projectId) return service;
      const project = (await api.get<{ name: string }>(`/v1/projects/${projectId}`)).data
        .name;
      return `${service} / ${project}`;
    },
  });
  if (source === "organization") return "";
  if (query.isError) return shortId(id);
  return query.data ?? null;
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

/**
 * The person who asked. The API names them by id only, so the name comes from
 * the deciding group's member list; "you" for the reader, else a short id.
 */
export function useRequesterName(
  request: ChangeRequest,
): { kind: "you" } | { kind: "name"; name: string } | { kind: "unknown"; id: string | null } {
  const me = useAuthStore((s) => s.user?.id ?? null);
  const userId = request.requested_by_user_id;
  const groupId = request.group_id;
  const members = useQuery({
    queryKey: ["group-members", groupId],
    enabled: groupId !== null && userId !== null && userId !== me,
    retry: false,
    staleTime: 60_000,
    queryFn: () => getGroupMembers(groupId as string),
  });
  if (userId !== null && userId === me) return { kind: "you" };
  const all = [...(members.data?.direct ?? []), ...(members.data?.inherited ?? [])];
  const found = all.find((member) => member.user_id === userId);
  if (found) return { kind: "name", name: found.full_name || found.email };
  return { kind: "unknown", id: userId };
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
