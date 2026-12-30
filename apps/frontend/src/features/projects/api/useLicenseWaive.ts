// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * useLicenseWaive — per-component license waive hooks (Compliance tab).
 *
 * cdxgen sometimes mis-classifies a disjunctive license (e.g. pyphen's
 * ``GPL-2.0-or-later OR MPL-1.1``) as a single forbidden GPL, which then fails
 * the build gate. A group_admin can waive that *single component* with a reason
 * so the gate passes for it alone — every other component keeps the strict
 * classification.
 *
 * Server state lives exclusively in TanStack Query (CLAUDE.md §state). The
 * waive / un-waive mutations:
 *
 *   - seed the cache of the team's exceptions with the ones the backend
 *     returned (no extra round-trip), and
 *   - invalidate the ``["projects", projectId]`` prefix so the Compliance grid,
 *     the Overview risk gauge, AND the gate-result card all re-fetch, as the gate
 *     posture for the waived component must flip from blocked → allowed
 *     immediately.
 *   - invalidate the ``["license-policies"]`` prefix so the policy editor (if
 *     open elsewhere) sees the new exception.
 */
import {
  useMutation,
  useQuery,
  useQueryClient,
  type UseQueryResult,
} from "@tanstack/react-query";

import {
  addTeamLicenseException,
  deleteTeamLicenseException,
  getTeamLicenseExceptions,
  type AddLicenseExceptionIn,
  type AppliedLicenseException,
  type AppliedLicenseExceptions,
  type TeamLicensePolicyOut,
} from "@/lib/licensePoliciesApi";
import { ProblemError } from "@/lib/problem";

export type { AppliedLicenseException } from "@/lib/licensePoliciesApi";

export function teamLicenseExceptionsKey(teamId: string | null) {
  return ["license-policies", "exceptions", teamId ?? "__none__"] as const;
}

/** Do not retry a 4xx: it is a stable answer. Retry transport and 5xx once. */
function retryNon4xx(failureCount: number, error: Error): boolean {
  if (
    error instanceof ProblemError &&
    error.status >= 400 &&
    error.status < 500
  ) {
    return false;
  }
  return failureCount < 1;
}

/** Read the license exceptions on the team: its own and those from above. */
export function useTeamLicenseExceptions(
  teamId: string | null | undefined,
): UseQueryResult<AppliedLicenseExceptions, Error> {
  return useQuery({
    queryKey: teamLicenseExceptionsKey(teamId ?? null),
    enabled: typeof teamId === "string" && teamId.length > 0,
    staleTime: 30_000,
    retry: retryNon4xx,
    queryFn: () => getTeamLicenseExceptions(teamId as string),
  });
}

/**
 * The exception in force for a (spdx_id, component_purl) pair, or null. The
 * team's own come first in the list, so they are found before one from above.
 * Matching is exact on both axes: a `component_purl: null` exception covers
 * every component and is not one of this component alone.
 */
export function findComponentException(
  exceptions: AppliedLicenseExceptions | null | undefined,
  spdxId: string | null,
  componentPurl: string | null,
): AppliedLicenseException | null {
  if (!exceptions || !spdxId || !componentPurl) return null;
  return (
    exceptions.license_exceptions.find(
      (ex) =>
        ex.in_force &&
        ex.spdx_id === spdxId &&
        ex.component_purl === componentPurl,
    ) ?? null
  );
}

/** Why the pair's exception does not apply; null when it has none, or one that does. */
export function lapsedExceptionReason(
  exceptions: AppliedLicenseExceptions | null | undefined,
  spdxId: string | null,
  componentPurl: string | null,
): AppliedLicenseException["not_in_force_reason"] {
  if (findComponentException(exceptions, spdxId, componentPurl)) return null;
  return (
    exceptions?.license_exceptions.find(
      (ex) => ex.spdx_id === spdxId && ex.component_purl === componentPurl,
    )?.not_in_force_reason ?? null
  );
}

interface WaiveVars extends AddLicenseExceptionIn {
  teamId: string;
}

/**
 * Waive one component's forbidden license. Invalidates the project prefix so
 * the gate / overview / compliance surfaces all reflect the new posture.
 */
export function useWaiveLicense(projectId: string) {
  const queryClient = useQueryClient();
  return useMutation<TeamLicensePolicyOut, Error, WaiveVars>({
    mutationFn: ({ teamId, ...payload }) =>
      addTeamLicenseException(teamId, payload),
    // Error surfaced locally (toast/inline) — keep the global error toast quiet.
    meta: { errorToast: false },
    onSuccess: (updated, { teamId }) => {
      queryClient.setQueryData(teamLicenseExceptionsKey(teamId), {
        team_id: teamId,
        license_exceptions: updated.applied_exceptions,
      });
      void queryClient.invalidateQueries({ queryKey: ["license-policies"] });
      // Gate-result + overview + compliance all hang off this prefix.
      void queryClient.invalidateQueries({
        queryKey: ["projects", projectId],
      });
    },
  });
}

interface UnwaiveVars {
  teamId: string;
  spdx_id: string;
  component_purl: string;
}

/** Remove one component's waiver. Same invalidation surface as the waive. */
export function useUnwaiveLicense(projectId: string) {
  const queryClient = useQueryClient();
  return useMutation<TeamLicensePolicyOut, Error, UnwaiveVars>({
    mutationFn: ({ teamId, spdx_id, component_purl }) =>
      deleteTeamLicenseException(teamId, { spdx_id, component_purl }),
    meta: { errorToast: false },
    onSuccess: (updated, { teamId }) => {
      queryClient.setQueryData(teamLicenseExceptionsKey(teamId), {
        team_id: teamId,
        license_exceptions: updated.applied_exceptions,
      });
      void queryClient.invalidateQueries({ queryKey: ["license-policies"] });
      void queryClient.invalidateQueries({
        queryKey: ["projects", projectId],
      });
    },
  });
}
