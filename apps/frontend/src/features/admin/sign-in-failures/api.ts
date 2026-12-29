// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** The failed sign-in counts. Mirrors `schemas/admin_sign_in_failures.py`. */
import { keepPreviousData, useQuery, type UseQueryResult } from "@tanstack/react-query";

import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

/** How an attempt ended, in the order the tables show them. */
export const OUTCOMES = [
  "wrong_password",
  "wrong_code",
  "account_paused",
  "rate_limited",
] as const;
export type Outcome = (typeof OUTCOMES)[number];

export type FailureCounts = Record<Outcome, number> & { total: number };

export interface SignInFailures {
  generated_at: string;
  days: number;
  period: "hour" | "day";
  window_start: string;
  retention_days: number;
  totals: FailureCounts;
  unknown_account: number;
  unresolved_account: number;
  /** Oldest first, without gaps. */
  periods: (FailureCounts & { start: string })[];
  addresses: (FailureCounts & { address: string })[];
  address_count: number;
  other_addresses: number;
  accounts: (FailureCounts & {
    user_id: string;
    email: string;
    full_name: string | null;
    is_active: boolean;
  })[];
  account_count: number;
  other_accounts: number;
}

/** The database ended the report at its time limit. Asking again would too. */
export function isTooSlow(error: unknown): boolean {
  return (
    error instanceof ProblemError &&
    error.problem?.type === "urn:trustedoss:problem:sign_in_failures_too_slow"
  );
}

export function useSignInFailures(days: number): UseQueryResult<SignInFailures, Error> {
  return useQuery({
    queryKey: ["admin", "sign-in-failures", days],
    queryFn: async () =>
      (await api.get<SignInFailures>("/v1/admin/sign-in-failures", { params: { days } })).data,
    placeholderData: keepPreviousData,
    retry: (failed, error) => failed < 1 && !isTooSlow(error),
  });
}
