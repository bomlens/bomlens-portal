// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Whether a project's scans are matched, and the release of its evidence
 * (`/v1/projects/{id}/source-match/settings` and `/release`).
 */
import { api } from "@/lib/api";

import type { SourceMatchBranchEvidence } from "./useSourceMatch";

export interface ProjectSourceMatchSettings {
  etag: string;
  /** Null when nobody has chosen. */
  choice: "enabled" | "excluded" | null;
  /** Whether the next source scan is matched. */
  active: boolean;
  engine_supported: boolean;
  may_change: boolean;
  registration_enabled: boolean;
  /** Only for somebody who may change it. */
  host: string | null;
  default_branch: string | null;
  fetched_branch: string | null;
  confirmed_branch: string | null;
  default_branch_changed: boolean;
  default_branch_differs_from_host: boolean;
  evidence: (Omit<SourceMatchBranchEvidence, "library_count"> & {
    component_count: number;
  })[];
  scans_with_a_copy: number;
  release_request_id: string | null;
}

export const sourceMatchSettingsKey = (projectId: string) =>
  ["projects", projectId, "source-match-settings"] as const;

export async function getSourceMatchSettings(
  projectId: string,
): Promise<ProjectSourceMatchSettings> {
  const { data } = await api.get<ProjectSourceMatchSettings>(
    `/v1/projects/${projectId}/source-match/settings`,
  );
  return data;
}

export async function setSourceMatch(
  projectId: string,
  input: { enabled: boolean; default_branch?: string; agreed?: boolean },
  etag: string,
): Promise<ProjectSourceMatchSettings> {
  const { data } = await api.put<ProjectSourceMatchSettings>(
    `/v1/projects/${projectId}/source-match/settings`,
    input,
    { headers: { "If-Match": `"${etag}"` } },
  );
  return data;
}

/** `change_request_id` is set when a second person has to agree first. */
export async function releaseSourceMatch(
  projectId: string,
  justification: string,
): Promise<{ released: number; change_request_id: string | null }> {
  const { data } = await api.post<{ released: number; change_request_id: string | null }>(
    `/v1/projects/${projectId}/source-match/release`,
    { justification },
  );
  return data;
}
