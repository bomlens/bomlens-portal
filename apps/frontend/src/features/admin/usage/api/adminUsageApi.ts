// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Admin usage REST surface. Mirrors `apps/backend/schemas/admin_usage.py`.
 *   GET /v1/admin/usage?months=N
 */
import { api } from "@/lib/api";

export interface UsageQuantiles {
  p50_seconds: number | null;
  p95_seconds: number | null;
  samples: number;
}

export interface UsageMonth {
  month: string;
  in_progress: boolean;
  scans: number;
  by_kind: { source: number; container: number; sbom: number; unknown: number };
  succeeded: number;
  failed: number;
  cancelled: number;
  unfinished: number;
  unverifiable: number;
  failure_rate: number | null;
  incomplete: boolean;
  wait: UsageQuantiles;
  run: UsageQuantiles;
}

export interface UsageStage extends UsageQuantiles {
  stage: string;
}

export interface UsageProject {
  project_id: string;
  name: string;
  archived: boolean;
  artifact_bytes: number;
  artifacts: number;
  unsized_artifacts: number;
  scans: number;
}

export interface AdminUsageOut {
  timezone: "UTC";
  generated_at: string;
  months: UsageMonth[];
  undated_deleted_scans: number;
  stage_months: number;
  stages: UsageStage[];
  projects: UsageProject[];
}

export async function getAdminUsage(months: number): Promise<AdminUsageOut> {
  const { data } = await api.get<AdminUsageOut>("/v1/admin/usage", {
    params: { months },
  });
  return data;
}
