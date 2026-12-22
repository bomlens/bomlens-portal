// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * How a policy write that may become a change request answers (stage 4).
 *
 * A write that weakens a policy while the organization asks for approval
 * changes nothing and answers 202 with this body; any other write answers as it
 * always did. Mirrors `schemas.check_policy.PolicyWriteOut`.
 */
import { ProblemError } from "@/lib/problem";

export interface PolicyWriteOut {
  outcome: "applied" | "requested";
  classification: "loosening" | "other";
  change_request_id: string | null;
  loosened_count: number;
  loosened_project_count: number;
}

/** The body of a 202, or null when the write was applied. */
export function requestedWrite(response: {
  status?: number;
  data: unknown;
}): PolicyWriteOut | null {
  return response.status === 202 ? (response.data as PolicyWriteOut) : null;
}

/** `reason` tokens a policy write is refused with that have their own wording. */
const WRITE_REFUSALS = [
  "already_open",
  "change_requests_disabled",
  "busy",
  "not_group_admin",
  "not_super_admin",
  "not_set",
] as const;

export type WriteRefusal = (typeof WRITE_REFUSALS)[number];

export function writeRefusal(error: unknown): WriteRefusal | null {
  if (!(error instanceof ProblemError)) return null;
  const reason = String(error.problem?.reason ?? "");
  return (WRITE_REFUSALS as readonly string[]).includes(reason)
    ? (reason as WriteRefusal)
    : null;
}
