// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Policy change requests (`/v1/change-requests`, stage 4). The routes answer
 * only while `features.change_requests` of `GET /v1/about` is true.
 */
import { api } from "@/lib/api";

export const CHANGE_REQUEST_KINDS = [
  "check_policy",
  "gate_policy",
  "not_applicable",
  "baseline_key",
  "org_setting",
  "service_attribute",
  "service_link",
  "source_match",
] as const;

export type ChangeRequestKind = (typeof CHANGE_REQUEST_KINDS)[number];

export interface ChangeRequest {
  id: string;
  organization_id: string;
  group_id: string | null;
  target_kind: ChangeRequestKind;
  target_id: string;
  target_key: string;
  payload: Record<string, unknown>;
  base_revision: number;
  classification: "loosening" | "other";
  state: "pending" | "applied" | "rejected" | "cancelled" | "expired";
  justification: string | null;
  requested_by_user_id: string | null;
  decided_by_user_id: string | null;
  decision_note: string | null;
  closed_at: string | null;
  expires_at: string;
  created_at: string;
  /** The names behind the ids; null where the reader may not see them. */
  target_name: string | null;
  target_project_name: string | null;
  requested_by_name: string | null;
}

export interface ChangeRequestList {
  items: ChangeRequest[];
  /** Every request that matches, whatever the page. */
  total: number;
  page: number;
  page_size: number;
}

export async function listPendingChangeRequests(params: {
  page: number;
  page_size: number;
}): Promise<ChangeRequestList> {
  const { data } = await api.get<ChangeRequestList>("/v1/change-requests", {
    params: { state: "pending", ...params },
  });
  return data;
}

export async function getChangeRequest(id: string): Promise<ChangeRequest> {
  const { data } = await api.get<ChangeRequest>(`/v1/change-requests/${id}`);
  return data;
}

export async function decideChangeRequest(
  id: string,
  body: { approve: boolean; note: string | null },
): Promise<ChangeRequest> {
  const { data } = await api.post<ChangeRequest>(
    `/v1/change-requests/${id}/decision`,
    body,
  );
  return data;
}

export async function cancelChangeRequest(id: string): Promise<ChangeRequest> {
  const { data } = await api.post<ChangeRequest>(`/v1/change-requests/${id}/cancel`);
  return data;
}
