// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The match service of the deployment (apps/backend/api/v1/admin/source_match.py).
 *
 * The key is write-only: it goes out in `saveRegistration` and comes back from
 * nowhere. That one is called directly, never through `useMutation`, because a
 * mutation keeps its variables in the query client.
 */
import type { SourceMatchReason } from "@/features/projects/api/useSourceMatch";
import { api } from "@/lib/api";

export type ApplyTo = "selected" | "all";

export const PROBE_OUTCOMES = [
  "ok",
  "name_not_found",
  "address_refused",
  "unreachable",
  "certificate_error",
  "key_refused",
  "timed_out",
  "redirected",
  "unexpected_answer",
] as const;
export type ProbeOutcome = (typeof PROBE_OUTCOMES)[number];

export interface SourceMatchRegistration {
  generation: number;
  url: string;
  host: string;
  has_api_key: boolean;
  /** Kubernetes only. */
  secret_name: string | null;
  secret_has_key: boolean;
  enabled: boolean;
  apply_to: ApplyTo;
  agreed_by_user_id: string | null;
  agreed_at: string;
  updated_at: string;
}

export interface NamedProjects {
  count: number;
  projects: { id: string; name: string }[];
}

export interface SourceMatchAdmin {
  etag: string;
  registration: SourceMatchRegistration | null;
  engine_supported: boolean;
  uses_kubernetes_secret: boolean;
  /** Null when it could not be read. */
  paused: boolean | null;
  projects_without_branch: NamedProjects;
  projects_matched_without_branch: NamedProjects;
  last_match: {
    project_id: string;
    project_name: string;
    scan_id: string;
    at: string;
    status: "verified" | "unverified" | "withdrawn";
    reason: SourceMatchReason | null;
  } | null;
}

export interface RegistrationInput {
  url: string;
  enabled: boolean;
  apply_to: ApplyTo;
  /** Left out: the stored key stays. Null: it is removed. */
  api_key?: string | null;
  secret_name?: string;
  secret_has_key?: boolean;
  agreed: boolean;
}

export const adminSourceMatchKey = ["admin", "source-match"] as const;

export async function getSourceMatchAdmin(): Promise<SourceMatchAdmin> {
  const { data } = await api.get<SourceMatchAdmin>("/v1/admin/source-match");
  return data;
}

export async function saveRegistration(input: RegistrationInput, etag: string): Promise<void> {
  await api.put("/v1/admin/source-match", input, { headers: { "If-Match": `"${etag}"` } });
}

export async function deleteRegistration(etag: string): Promise<number> {
  const { data } = await api.delete<{ projects_with_evidence: number }>(
    "/v1/admin/source-match",
    { headers: { "If-Match": `"${etag}"` } },
  );
  return data.projects_with_evidence;
}

export async function testRegistration(): Promise<{
  outcome: ProbeOutcome;
  http_status: number | null;
}> {
  const { data } = await api.post<{ outcome: ProbeOutcome; http_status: number | null }>(
    "/v1/admin/source-match/test",
  );
  return data;
}
