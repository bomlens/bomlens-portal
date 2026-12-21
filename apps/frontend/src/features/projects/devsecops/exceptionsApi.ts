// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The finding exceptions API (apps/backend/api/v1/finding_exceptions.py,
 * unit 2a-11) and its query hooks, for the exception screens of unit 2a-14c.
 *
 * Asking for an exception opens its approval request; a Group Admin other
 * than the requester decides it in `/approvals`. Project keys sit under the
 * findings key, so a revocation also refreshes the findings list (its
 * `effective_status`) and the open drawers. Group keys sit under the group.
 */
import {
  useInfiniteQuery,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { useMemo } from "react";

import { getGroupMembers } from "@/features/groups/api/groupsApi";
import { api } from "@/lib/api";

import type {
  ExceptionDecisionKind,
  ExceptionScope,
  ExceptionStatus,
  ProjectExceptionScope,
} from "./exceptionRules";
import { findingsKey } from "./findingsApi";
import type { CheckType } from "./vocabulary";

export interface FindingException {
  id: string;
  scope_kind: ExceptionScope;
  project_id: string | null;
  /** The group whose admins decide: the project's group, or the rule's. */
  group_id: string;
  security_finding_id: string | null;
  check_type: CheckType | null;
  rule_id: string | null;
  path_pattern: string | null;
  justification: string;
  decision_kind: ExceptionDecisionKind;
  requested_by_user_id: string | null;
  approval_target_user_id: string | null;
  approver_user_id: string | null;
  requested_at: string;
  approved_at: string | null;
  expires_on: string;
  status: ExceptionStatus;
  reject_reason: string | null;
  revoke_reason: string | null;
  closed_at: string | null;
  closed_by_user_id: string | null;
  pauses_sla: boolean;
  approval_id: string | null;
  /** Findings that record it now (in this project, on a project list). */
  covered_finding_count: number;
  /** A group rule of the project's group or one above it, read via the project. */
  inherited: boolean;
  /**
   * What a finding scope exception names: the advisory id of a package
   * finding, the rule id of any other. Absent from an older server.
   */
  subject_ref?: string | null;
  subject_package_purl?: string | null;
  subject_location?: string | null;
}

export interface FindingExceptionPage {
  items: FindingException[];
  next_cursor: string | null;
}

interface RequestBase {
  justification: string;
  decision_kind: ExceptionDecisionKind;
  expires_on: string;
  pauses_sla: boolean;
  approval_target_user_id?: string;
}

export interface ProjectExceptionRequest extends RequestBase {
  scope_kind: ProjectExceptionScope;
  security_finding_id?: string;
  check_type?: CheckType;
  rule_id?: string;
  path_pattern?: string;
}

export interface GroupExceptionRequest extends RequestBase {
  check_type: CheckType;
  rule_id: string;
}

/** Where the exceptions live: a project, or a group (its rules). */
export type ExceptionOwner =
  | { kind: "project"; id: string }
  | { kind: "group"; id: string };

export const EXCEPTIONS_PAGE_SIZE = 50;
/** The query parameter that keeps the exception panel open. */
export const EXCEPTIONS_PARAM = "exceptions";
/** The query parameter that holds the exception open in its drawer. */
export const EXCEPTION_PARAM = "exception";
/** The statuses the list asks for first: those that may still apply. */
export const DEFAULT_EXCEPTION_STATUSES: ExceptionStatus[] = [
  "requested",
  "approved",
];

const root = (owner: ExceptionOwner) =>
  `/v1/${owner.kind === "project" ? "projects" : "groups"}/${owner.id}/finding-exceptions`;

export function exceptionsKey(owner: ExceptionOwner, ...rest: unknown[]) {
  return owner.kind === "project"
    ? findingsKey(owner.id, "exceptions", ...rest)
    : (["groups", owner.id, "finding-exceptions", ...rest] as const);
}

export function useExceptions(
  owner: ExceptionOwner,
  statuses: ExceptionStatus[],
  enabled = true,
) {
  return useInfiniteQuery({
    queryKey: exceptionsKey(owner, "list", statuses),
    enabled,
    initialPageParam: null as string | null,
    getNextPageParam: (last: FindingExceptionPage) => last.next_cursor ?? null,
    queryFn: async ({ pageParam }) => {
      const params: Record<string, string | string[] | number> = {
        limit: EXCEPTIONS_PAGE_SIZE,
      };
      if (statuses.length > 0) params.status = statuses;
      if (pageParam) params.cursor = pageParam;
      const config = { params, paramsSerializer: { indexes: null } };
      // Spelled out per owner: the static demo's capture plan reads the
      // paths the app calls from these literals.
      return owner.kind === "project"
        ? (
            await api.get<FindingExceptionPage>(
              `/v1/projects/${owner.id}/finding-exceptions`,
              config,
            )
          ).data
        : (
            await api.get<FindingExceptionPage>(
              `/v1/groups/${owner.id}/finding-exceptions`,
              config,
            )
          ).data;
    },
  });
}

/**
 * The exception of this one finding that still waits for a decision, if any.
 * One read, filtered by the server to the finding (`security_finding_id`) and
 * to the `requested` status, so a long queue of other requests neither hides
 * it nor costs a page per fifty. A failed read is an answer, not a reason to
 * ask again: `isError` is set and nothing refetches until the reader retries.
 */
export function usePendingFindingException(
  projectId: string,
  findingId: string | null,
  enabled = true,
) {
  const query = useQuery({
    queryKey: exceptionsKey(
      { kind: "project", id: projectId },
      "finding",
      findingId,
      "requested",
    ),
    enabled: enabled && findingId != null,
    queryFn: async () =>
      (
        await api.get<FindingExceptionPage>(
          `/v1/projects/${projectId}/finding-exceptions`,
          {
            params: {
              status: "requested",
              security_finding_id: findingId,
              limit: EXCEPTIONS_PAGE_SIZE,
            },
          },
        )
      ).data,
  });
  const pending = useMemo(
    () =>
      query.data?.items.find(
        (row) =>
          row.status === "requested" &&
          row.scope_kind === "finding" &&
          row.security_finding_id === findingId,
      ) ?? null,
    [query.data, findingId],
  );
  return {
    pending,
    isLoading: query.isLoading,
    isError: query.isError,
    refetch: query.refetch,
  };
}

export function useException(owner: ExceptionOwner, exceptionId: string | null) {
  return useQuery({
    queryKey: exceptionsKey(owner, "detail", exceptionId),
    enabled: exceptionId != null,
    queryFn: () =>
      getExceptionFor(
        owner.kind === "project" ? owner.id : null,
        owner.id,
        exceptionId as string,
      ),
  });
}

/**
 * Read one exception for a row of the approval queue: on its project, or on
 * its group when it is a group rule.
 */
export async function getExceptionFor(
  projectId: string | null,
  groupId: string,
  exceptionId: string,
): Promise<FindingException> {
  return projectId
    ? (
        await api.get<FindingException>(
          `/v1/projects/${projectId}/finding-exceptions/${exceptionId}`,
        )
      ).data
    : (
        await api.get<FindingException>(
          `/v1/groups/${groupId}/finding-exceptions/${exceptionId}`,
        )
      ).data;
}

/** After a write: the list, and on a project the findings it may cover. */
function useRefresh(owner: ExceptionOwner) {
  const client = useQueryClient();
  return () =>
    client.invalidateQueries({
      queryKey:
        owner.kind === "project"
          ? findingsKey(owner.id)
          : exceptionsKey(owner),
    });
}

export function useRequestException(owner: ExceptionOwner) {
  const refresh = useRefresh(owner);
  return useMutation<
    FindingException,
    unknown,
    ProjectExceptionRequest | GroupExceptionRequest
  >({
    mutationFn: async (body) =>
      (await api.post<FindingException>(root(owner), body)).data,
    onSuccess: () => void refresh(),
  });
}

export function useRevokeException(owner: ExceptionOwner) {
  const client = useQueryClient();
  const refresh = useRefresh(owner);
  return useMutation<
    FindingException,
    unknown,
    { exceptionId: string; reason: string }
  >({
    mutationFn: async ({ exceptionId, reason }) =>
      (
        await api.post<FindingException>(
          `${root(owner)}/${exceptionId}/revoke`,
          { reason },
        )
      ).data,
    onSuccess: (exception) => {
      client.setQueryData(exceptionsKey(owner, "detail", exception.id), exception);
      void refresh();
    },
  });
}

export interface ApproverOption {
  user_id: string;
  label: string;
}

/**
 * The people a requester may name to decide: the group's own Group Admins
 * (not inherited ones, not service accounts), other than the requester.
 * The backend applies the same bar (`approval_target_ineligible`).
 */
export function useApprovers(
  groupId: string | null,
  selfId: string | null,
  enabled: boolean,
) {
  return useQuery({
    queryKey: ["groups", groupId, "members"],
    enabled: enabled && groupId != null,
    staleTime: 30_000,
    queryFn: () => getGroupMembers(groupId as string),
    select: (members): ApproverOption[] =>
      members.direct
        .filter(
          (member) =>
            member.role === "group_admin" &&
            !member.is_service_account &&
            member.user_id !== selfId,
        )
        .map((member) => ({
          user_id: member.user_id,
          label: member.full_name
            ? `${member.full_name} (${member.email})`
            : member.email,
        })),
  });
}
