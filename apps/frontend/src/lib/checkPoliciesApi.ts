// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Per-gate check policies (`/v1/check-policies`, stage 4). The routes answer
 * only while `features.check_policies` of `GET /v1/about` is true.
 */
import { api } from "@/lib/api";
import { type PolicyWriteOut } from "@/lib/policyWrite";

export const CHECK_POLICY_FIELDS = [
  "enforcement_mode",
  "block_severity",
  "missing_run_mode",
] as const;

export type CheckPolicyField = (typeof CHECK_POLICY_FIELDS)[number];

export interface CheckPolicyValues {
  enforcement_mode: string | null;
  block_severity: string | null;
  missing_run_mode: string | null;
  /** The priority threshold; answered and accepted only while
   * BLOCK_PRIORITY_ENABLED is on. */
  block_priority?: string | null;
}

export interface CheckPolicyRow extends CheckPolicyValues {
  id: string;
  organization_id: string;
  group_id: string | null;
  check_type: string;
}

export interface CheckFieldSource {
  origin: "group" | "organization" | "default";
  group_id: string | null;
  floored_group_id: string | null;
}

export interface EffectiveCheckPolicy {
  check_type: string;
  block_severity: string;
  enforcement_mode: string;
  missing_run_mode: string;
  commit_status_enforcement_mode: string;
  commit_status_observe_reason: string | null;
  sources: Partial<Record<CheckPolicyField, CheckFieldSource>>;
}

export interface GroupCheckPolicies {
  group_id: string;
  organization_id: string;
  chain: string[];
  rows: CheckPolicyRow[];
  effective: EffectiveCheckPolicy[];
}

export interface OrganizationCheckPolicies {
  organization_id: string;
  rows: CheckPolicyRow[];
  floors: EffectiveCheckPolicy[];
  settings: {
    policy_change_approval: "off" | "loosening_only" | "all";
    gate_policy_floor: boolean;
    gate_reflects_exceptions: boolean;
    gate_reflects_exceptions_in_force: boolean;
    gate_reflects_exceptions_decided_by: "organization" | "deployment";
  };
  policy_revision: number;
}

export type CheckPolicyScope = "groups" | "organizations";

export async function getGroupCheckPolicies(
  groupId: string,
): Promise<GroupCheckPolicies> {
  const { data } = await api.get<GroupCheckPolicies>(
    `/v1/check-policies/groups/${groupId}`,
  );
  return data;
}

export async function getOrganizationCheckPolicies(
  organizationId: string,
): Promise<OrganizationCheckPolicies> {
  const { data } = await api.get<OrganizationCheckPolicies>(
    `/v1/check-policies/organizations/${organizationId}`,
  );
  return data;
}

export async function writeCheckPolicy(input: {
  scope: CheckPolicyScope;
  scopeId: string;
  checkType: string;
  /** Null removes the scope's row, so it inherits again. */
  values: CheckPolicyValues | null;
  justification?: string;
}): Promise<PolicyWriteOut> {
  const url = `/v1/check-policies/${input.scope}/${input.scopeId}/gates/${input.checkType}`;
  const reason = input.justification ? { justification: input.justification } : {};
  const response =
    input.values === null
      ? await api.delete<PolicyWriteOut>(url, { data: reason })
      : await api.put<PolicyWriteOut>(url, { ...input.values, ...reason });
  return response.data;
}
