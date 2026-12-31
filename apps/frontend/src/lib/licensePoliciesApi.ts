// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * License policy REST surface — v2.2 Track C (c3, UI for the c1 API).
 *
 * Thin typed wrapper around the shared `api` axios instance, free of TanStack
 * Query so it can be used in mutations, tests, and imperative code paths.
 *
 * Backend contracts come from:
 *   - apps/backend/api/v1/license_policies.py
 *   - apps/backend/schemas/license_policy.py
 *
 * All wire fields stay snake_case so the OpenAPI contract is the single source
 * of truth. Every 4xx/5xx is `application/problem+json` and surfaces as a
 * {@link ProblemError} via the shared `api` interceptor — the editor maps
 * 422 validation problems to inline / toast copy.
 */
import type { AxiosRequestConfig } from "axios";

import { api } from "@/lib/api";

// ---------------------------------------------------------------------------
// Types — mirror backend schemas/license_policy.py wire shapes (snake_case).
// ---------------------------------------------------------------------------

/** The 3-value gate posture set. Mirrors `PolicyCategory` on the backend. */
export type PolicyCategory = "allowed" | "conditional" | "forbidden";

/** Compound-operator resolution strategy. Mirrors `CompoundStrategy`. */
export type CompoundStrategy = "most_restrictive" | "least_restrictive";

/** Closed operator set for `compound_operator_strategy` keys. */
export type CompoundOperator = "AND" | "OR" | "WITH";

/** One explicit allow-regardless-of-category waiver. */
export interface LicenseException {
  spdx_id: string;
  reason: string;
  /** RFC 3339 datetime or null/absent. */
  expires_at?: string | null;
  /** Scopes the waiver to one component; absent → any component. */
  component_purl?: string | null;
}

/** One license exception on a team, and where it comes from. */
export interface AppliedLicenseException {
  spdx_id: string;
  reason: string;
  expires_at: string | null;
  /** null applies to every component with the license. */
  component_purl: string | null;
  /** The group it belongs to; null for the organization's policy. */
  group_id: string | null;
  /** `group`: added to a group that has no policy of its own. */
  source: "policy" | "group";
  /** False once it has expired or no longer covers a forbidden license. */
  in_force: boolean;
  /** Why it is not in force; null when it is. */
  not_in_force_reason:
    | "expression"
    | "unreadable"
    | "expired"
    | "no_expiry"
    | "expiry_too_far"
    | null;
}

/** The exceptions on a team, its own first. */
export interface AppliedLicenseExceptions {
  team_id: string;
  license_exceptions: AppliedLicenseException[];
}

/** A temporary exception for a package flagged as malicious. */
export interface MaliciousException {
  component_purl: string;
  reason: string;
  expires_at: string;
}

/** ORM-derived response shape for a single license policy. */
export interface LicensePolicyOut {
  id: string;
  organization_id: string;
  /** null → org-default scope; set → that team's policy. */
  team_id: string | null;
  name: string | null;
  category_overrides: Record<string, PolicyCategory>;
  license_exceptions: LicenseException[];
  /** Not edited in the portal: a save leaves them out, which keeps them. */
  malicious_exceptions: MaliciousException[];
  unknown_license_category: PolicyCategory;
  compound_operator_strategy: Record<CompoundOperator, CompoundStrategy>;
  enabled: boolean;
  created_by_user_id: string | null;
  created_at: string;
  updated_at: string;
}

/** The policy a team is under, with the exceptions on the team. */
export interface TeamLicensePolicyOut extends LicensePolicyOut {
  /**
   * Each exception on the team. `license_exceptions` has the policy's and the
   * team's own only, which are the ones a save writes back.
   */
  applied_exceptions: AppliedLicenseException[];
  /** Those of the team's own policy still in effect, also while it is disabled. */
  own_malicious_exceptions: MaliciousException[];
  /** False when no policy applies: the other fields have built-in values. */
  policy_in_effect: boolean;
}

/** Request body for PUT (upsert) of a team or org policy. */
export interface LicensePolicyUpsertIn {
  name?: string | null;
  category_overrides: Record<string, PolicyCategory>;
  license_exceptions: LicenseException[];
  unknown_license_category: PolicyCategory;
  compound_operator_strategy: Record<CompoundOperator, CompoundStrategy>;
  enabled: boolean;
}

export interface LicensePolicyListPage {
  items: LicensePolicyOut[];
  total: number;
  page: number;
  page_size: number;
}

export interface ListLicensePoliciesParams {
  organization_id?: string | null;
  team_id?: string | null;
  page?: number;
  page_size?: number;
}

// ---------------------------------------------------------------------------
// Defaults — kept in sync with the backend's `_default_compound_strategy()`.
// ---------------------------------------------------------------------------

export function defaultCompoundStrategy(): Record<
  CompoundOperator,
  CompoundStrategy
> {
  return {
    AND: "most_restrictive",
    OR: "least_restrictive",
    WITH: "most_restrictive",
  };
}

/** A blank policy draft used when a scope has no policy yet. */
export function emptyPolicyDraft(): LicensePolicyUpsertIn {
  return {
    name: null,
    category_overrides: {},
    license_exceptions: [],
    unknown_license_category: "conditional",
    compound_operator_strategy: defaultCompoundStrategy(),
    enabled: true,
  };
}

// ---------------------------------------------------------------------------
// Endpoints
// ---------------------------------------------------------------------------

export async function listLicensePolicies(
  params: ListLicensePoliciesParams = {},
  config?: AxiosRequestConfig,
): Promise<LicensePolicyListPage> {
  const { data } = await api.get<LicensePolicyListPage>("/v1/license-policies", {
    ...config,
    params: {
      organization_id: params.organization_id ?? undefined,
      team_id: params.team_id ?? undefined,
      page: params.page,
      page_size: params.page_size,
    },
  });
  return data;
}

/**
 * Read the EFFECTIVE policy for a team (team override, else org default).
 *
 * The backend `404`s when neither applies — that means "no policy, falls back
 * to the static catalog", not an error. Callers treat a 404 as "draft a new
 * policy" rather than surfacing it as a failure.
 */
export async function getTeamPolicy(
  teamId: string,
): Promise<TeamLicensePolicyOut> {
  const { data } = await api.get<TeamLicensePolicyOut>(
    `/v1/license-policies/teams/${teamId}`,
  );
  return data;
}

export async function upsertTeamPolicy(
  teamId: string,
  payload: LicensePolicyUpsertIn,
): Promise<LicensePolicyOut> {
  const { data } = await api.put<LicensePolicyOut>(
    `/v1/license-policies/teams/${teamId}`,
    payload,
  );
  return data;
}

export async function deleteTeamPolicy(teamId: string): Promise<void> {
  await api.delete(`/v1/license-policies/teams/${teamId}`);
}

/**
 * Waive a single forbidden (or otherwise gated) license for one component.
 *
 * Backs the per-component "Waive" action on the Compliance tab. The backend
 * endpoint is idempotent: re-POSTing the same ``spdx_id`` + ``component_purl``
 * pair updates the existing exception (reason / expiry) rather than creating a
 * duplicate. ``reason`` is mandatory; ``component_purl`` scopes the waiver to a
 * single ``purl_with_version`` so unrelated components keep failing the gate.
 *
 * A team without a policy of its own stays under the one above it.
 *
 * Returns the {@link TeamLicensePolicyOut} now on the team so callers can
 * seed the cache without a second round-trip.
 */
export interface AddLicenseExceptionIn {
  spdx_id: string;
  /** Mandatory free-text justification (backend rejects empty with 422). */
  reason: string;
  /** purl_with_version this waiver is scoped to. */
  component_purl: string;
  /** RFC 3339 datetime or null/absent → never expires. */
  expires_at?: string | null;
}

/** The exceptions on a team: its own and those from above. */
export async function getTeamLicenseExceptions(
  teamId: string,
): Promise<AppliedLicenseExceptions> {
  const { data } = await api.get<AppliedLicenseExceptions>(
    `/v1/license-policies/teams/${teamId}/exceptions`,
  );
  return data;
}

export async function addTeamLicenseException(
  teamId: string,
  payload: AddLicenseExceptionIn,
): Promise<TeamLicensePolicyOut> {
  const { data } = await api.post<TeamLicensePolicyOut>(
    `/v1/license-policies/teams/${teamId}/exceptions`,
    payload,
  );
  return data;
}

/**
 * Remove a per-component waiver (un-waive). The component falls back to its
 * static classification, so a forbidden license starts failing the gate again.
 * Only the team's own exception is removed. Returns what is now on the team.
 */
export async function deleteTeamLicenseException(
  teamId: string,
  params: { spdx_id: string; component_purl: string },
): Promise<TeamLicensePolicyOut> {
  const { data } = await api.delete<TeamLicensePolicyOut>(
    `/v1/license-policies/teams/${teamId}/exceptions`,
    {
      params: {
        spdx_id: params.spdx_id,
        component_purl: params.component_purl,
      },
    },
  );
  return data;
}

export async function getOrgPolicy(
  organizationId: string,
): Promise<LicensePolicyOut> {
  const { data } = await api.get<LicensePolicyOut>(
    `/v1/license-policies/org/${organizationId}`,
  );
  return data;
}

export async function upsertOrgPolicy(
  organizationId: string,
  payload: LicensePolicyUpsertIn,
): Promise<LicensePolicyOut> {
  const { data } = await api.put<LicensePolicyOut>(
    `/v1/license-policies/org/${organizationId}`,
    payload,
  );
  return data;
}
