// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The services API (apps/backend/api/v1/services.py, unit 3-05) and its query
 * hooks. Every key starts with `["services"]`, so one invalidation after a
 * write refreshes the list, the detail and the history.
 *
 * Whether the server turned services on (`SERVICES_ENABLED`) comes from
 * `/v1/about` (`features.services`). With it off the routes answer 404.
 */
import {
  keepPreviousData,
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";

import { getGroup } from "@/features/groups/api/groupsApi";
import type { SecuritySummary } from "@/features/projects/devsecops/api";
import type { SecurityFindingPage } from "@/features/projects/devsecops/findingsApi";
import { api } from "@/lib/api";
import { listProjects } from "@/lib/projectsApi";

import { collectServiceFindings, type ProjectFindings } from "./priority";
import type { DataClassification, Environment, Exposure } from "./vocabulary";

export interface Service {
  id: string;
  organization_id: string;
  owner_group_id: string;
  owner_group_name: string;
  name: string;
  owner_team: string | null;
  exposure: Exposure;
  environment: Environment;
  data_classification: DataClassification;
  /** Only the linked projects the caller can see. */
  linked_project_count: number;
  created_at: string;
  updated_at: string;
}

export interface LinkedProject {
  id: string;
  name: string;
  slug: string;
  group_id: string;
  linked_at: string;
}

export interface ServiceDetail extends Service {
  projects: LinkedProject[];
}

export interface ServiceHistoryEntry {
  at: string;
  action: "create" | "update";
  /** Null unless the caller is a Team Admin of the owner group or super admin. */
  actor_user_id: string | null;
  exposure: Exposure | null;
  previous_exposure: Exposure | null;
  exposure_lowered: boolean;
  environment: Environment | null;
  previous_environment: Environment | null;
  environment_lowered: boolean;
  lowered: boolean;
}

export interface Page<T> {
  items: T[];
  total: number;
  page: number;
  page_size: number;
}

export interface ServiceInput {
  name: string;
  owner_team: string | null;
  exposure: Exposure;
  environment: Environment;
  data_classification: DataClassification;
}

export const SERVICES_PAGE_SIZE = 50;
const HISTORY_PAGE_SIZE = 50;

/**
 * A deployment as a person or CI reported it (unit 3-14). The portal keeps
 * what was reported and does not check that the scan is what runs.
 */
export interface DeploymentRecord {
  id: string;
  service_id: string;
  service_name: string;
  project_id: string;
  project_name: string;
  environment: "production" | "non_production";
  scan_id: string | null;
  release_label: string | null;
  /** The project's scans the record names now, newest first. */
  resolved_scan_ids: string[];
  source: "human" | "ci";
  reported_by_user_id: string | null;
  reported_by_api_key_prefix: string | null;
  reported_at: string;
  current: boolean;
}

const DEPLOYMENT_PAGE_SIZE = 20;

/** The current record of each linked project and environment the caller sees. */
export function useServiceDeployments(serviceId: string, page: number, enabled: boolean) {
  return useQuery({
    queryKey: [...KEY, "deployments", serviceId, page],
    queryFn: async () =>
      (
        await api.get<Page<DeploymentRecord>>(`/v1/services/${serviceId}/deployments`, {
          params: { page, page_size: DEPLOYMENT_PAGE_SIZE },
        })
      ).data,
    enabled,
    placeholderData: keepWhilePaging(serviceId),
  });
}
const KEY = ["services"] as const;

/**
 * Keep the rows while another page of the same service's list loads, so that
 * the pager under them stays and keeps the focus. The keys here are
 * `[...KEY, list, serviceId, page]`.
 */
function keepWhilePaging(serviceId: string) {
  return <T>(
    previous: T | undefined,
    previousQuery: { queryKey: readonly unknown[] } | undefined,
  ): T | undefined => (previousQuery?.queryKey[2] === serviceId ? previous : undefined);
}

/** How a panel that reads many services at once asks for them. */
export interface PanelQueryOptions {
  staleTime?: number;
  refetchInterval?: false;
  refetchOnWindowFocus?: false;
  retry?: false;
}

export function useServices(page: number, options?: PanelQueryOptions) {
  return useQuery({
    ...options,
    queryKey: [...KEY, "list", page],
    queryFn: async () =>
      (
        await api.get<Page<Service>>("/v1/services", {
          params: { page, page_size: SERVICES_PAGE_SIZE },
        })
      ).data,
    placeholderData: keepPreviousData,
  });
}

export function useService(serviceId: string) {
  return useQuery({
    queryKey: [...KEY, "detail", serviceId],
    queryFn: async () =>
      (await api.get<ServiceDetail>(`/v1/services/${serviceId}`)).data,
    retry: false,
  });
}

/** The details of several services, each under the same key as `useService`. */
export function useServiceDetails(ids: readonly string[], options?: PanelQueryOptions) {
  return useQueries({
    queries: ids.map((id) => ({
      ...options,
      queryKey: [...KEY, "detail", id],
      queryFn: async () => (await api.get<ServiceDetail>(`/v1/services/${id}`)).data,
      retry: false,
    })),
  });
}

export function useServiceHistory(serviceId: string, page: number) {
  return useQuery({
    queryKey: [...KEY, "history", serviceId, page],
    queryFn: async () =>
      (
        await api.get<Page<ServiceHistoryEntry>>(
          `/v1/services/${serviceId}/history`,
          { params: { page, page_size: HISTORY_PAGE_SIZE } },
        )
      ).data,
    placeholderData: keepWhilePaging(serviceId),
  });
}

function useRefresh() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: KEY });
}

export function useCreateService() {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: async (input: ServiceInput & { owner_group_id: string }) =>
      (await api.post<Service>("/v1/services", input)).data,
    onSuccess: refresh,
  });
}

/**
 * What a PATCH did. When the organization asks for approval of policy
 * changes, lowering exposure or environment changes nothing and answers 202
 * with the change request it opened (D3-9); another Team Admin decides it.
 */
export type ServiceUpdateResult =
  | { outcome: "saved"; service: Service }
  | { outcome: "requested"; changeRequestId: string };

/**
 * Whether the organization asks for approval of policy changes
 * (`policy_change_approval` other than `off`). False while loading and when
 * the setting cannot be read: the form then simply offers no reason field.
 */
export function useApprovalOn(organizationId: string | undefined) {
  return useQuery({
    queryKey: ["policy-change-approval", organizationId],
    enabled: Boolean(organizationId),
    retry: false,
    queryFn: async () => {
      const { data } = await api.get<{ settings?: { policy_change_approval?: string } }>(
        `/v1/check-policies/organizations/${organizationId}`,
      );
      const mode = data?.settings?.policy_change_approval;
      return mode === "loosening_only" || mode === "all";
    },
  });
}

export function useUpdateService(serviceId: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: async (
      input: Partial<ServiceInput> & { justification?: string },
    ): Promise<ServiceUpdateResult> => {
      const response = await api.patch<Service | { change_request_id: string }>(
        `/v1/services/${serviceId}`,
        input,
      );
      if (response.status === 202) {
        const body = response.data as { change_request_id: string };
        return { outcome: "requested", changeRequestId: body.change_request_id };
      }
      return { outcome: "saved", service: response.data as Service };
    },
    // Refetch either way: a request leaves the service as it was, and the
    // page shows the stored values, not the form's.
    onSuccess: refresh,
  });
}

/**
 * What a link or unlink did. When the organization asks for approval and the
 * change lowers the project's service tier, nothing changes and the server
 * answers 202 with the `service_link` change request it opened (D3-9).
 */
export type LinkChangeResult =
  | { outcome: "applied" }
  | { outcome: "requested"; changeRequestId: string };

function linkChangeResult(response: { status: number; data: unknown }): LinkChangeResult {
  if (response.status === 202) {
    const body = response.data as { change_request_id: string };
    return { outcome: "requested", changeRequestId: body.change_request_id };
  }
  return { outcome: "applied" };
}

export function useLinkProject(serviceId: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: async (projectId: string): Promise<LinkChangeResult> =>
      linkChangeResult(
        await api.post<LinkedProject | { change_request_id: string }>(
          `/v1/services/${serviceId}/projects`,
          { project_id: projectId },
        ),
      ),
    // Refetch either way: a request leaves the links as they were.
    onSuccess: refresh,
  });
}

export function useUnlinkProject(serviceId: string) {
  const refresh = useRefresh();
  return useMutation({
    mutationFn: async (projectId: string): Promise<LinkChangeResult> =>
      linkChangeResult(await api.delete(`/v1/services/${serviceId}/projects/${projectId}`)),
    onSuccess: refresh,
  });
}

/** Projects whose name matches, for the link dialog. */
export function useProjectSearch(q: string, enabled: boolean) {
  return useQuery({
    queryKey: [...KEY, "project-search", q],
    queryFn: () => listProjects({ q: q || undefined, size: 20 }),
    enabled,
  });
}

/** The ancestors of the owner group, to tell a Team Admin from a parent group. */
export function useOwnerAncestors(groupId: string | undefined, enabled: boolean) {
  return useQuery({
    queryKey: ["groups", "detail", groupId],
    queryFn: () => getGroup(groupId as string),
    enabled: enabled && !!groupId,
    retry: false,
  });
}

/** The check status of each linked project (the DevSecOps tab's own read). */
export function useProjectChecks(projects: readonly LinkedProject[]) {
  return useQueries({
    queries: projects.map((project) => ({
      queryKey: ["security-checks", project.id, "summary"],
      queryFn: async () =>
        (
          await api.get<SecuritySummary>(
            `/v1/projects/${project.id}/security-checks`,
          )
        ).data,
    })),
  });
}

/** Statuses that count as open (the ones a person still has to act on). */
export const OPEN_STATUSES = ["new", "analyzing", "exploitable"] as const;
export const TOP_FINDINGS_LIMIT = 10;
/** Pages of one project's list read before the result is marked partial. */
const MAX_PAGES = 3;
const PAGE_LIMIT = 100;

/**
 * The open findings of each linked project that can be among the service's
 * most urgent. The server orders by the stored priority, which assumes the
 * worst exposure and environment; a service can only lower a tier, so pages
 * are read until the service's top ten cannot change any more.
 */
export function useServiceFindings(
  serviceId: string,
  projects: readonly LinkedProject[],
  enabled: boolean,
) {
  return useQueries({
    queries: projects.map((project) => ({
      // Under the project's security checks so a write on the tab refreshes it.
      queryKey: ["security-checks", project.id, "service-priority", serviceId],
      enabled,
      queryFn: (): Promise<ProjectFindings> =>
        collectServiceFindings(
          project,
          serviceId,
          async (cursor) =>
            (
              await api.get<SecurityFindingPage>(
                `/v1/projects/${project.id}/findings`,
                {
                  params: {
                    status: OPEN_STATUSES,
                    sort: "priority",
                    limit: PAGE_LIMIT,
                    cursor: cursor ?? undefined,
                  },
                  // Repeated keys, not `status[]=`.
                  paramsSerializer: { indexes: null },
                },
              )
            ).data,
          { limit: TOP_FINDINGS_LIMIT, maxPages: MAX_PAGES },
        ),
    })),
  });
}
