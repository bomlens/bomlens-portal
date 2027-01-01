// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Admin Audit-Log REST surface — Phase 4 PR #14 §4.7.
 *
 * Mirrors `apps/backend/schemas/admin_ops.py` `AuditSearchQuery` + `AuditLogListPage`.
 *
 *   GET /v1/admin/audit              → AuditLogListPage   (paginated JSON)
 *   GET /v1/admin/audit/export.csv   → text/csv           (streaming download)
 *
 * The export endpoint is exposed via {@link buildAuditCsvUrl} rather than a
 * fetched function — the browser navigates to it so the Content-Disposition
 * attachment header drives the file dialog. The same axios instance can't
 * easily plumb a streaming download, and the route itself only needs the
 * query string.
 *
 * Diff PII columns (email / full_name / token_hash) are stored as sha256
 * fingerprints by the backend (chore PR #8 F4). The UI surfaces them as
 * `sha256:abcdef…` pills via {@link AuditDiffSha256Pill}.
 */
import type { AxiosRequestConfig } from "axios";

import { api } from "@/lib/api";

export const AUDIT_TARGET_TABLES = [
  "api_keys",
  "backups",
  "change_requests",
  "commit_status_hook_receipts",
  "commit_status_pendings",
  "component_approvals",
  "component_dependency_edges",
  "component_intake_requests",
  "component_versions",
  "components",
  "deployment_records",
  "diagnostics",
  "eol_sync_state",
  "epss_sync_state",
  "finding_exceptions",
  "gate_policies",
  "gate_verdict_status_names",
  "gate_verdicts",
  "github_app_credentials",
  "github_app_installations",
  "group_license_exceptions",
  "groups",
  "kev_catalog_entries",
  "kev_sync_state",
  "license_fetch_cache",
  "license_findings",
  "license_policies",
  "licenses",
  "malicious_sync_state",
  "memberships",
  "notice_templates",
  "notification_preferences",
  "notification_routing_rules",
  "notifications",
  "oauth_identities",
  "obligation_fulfilments",
  "obligations",
  "organization_component_verdicts",
  "organizations",
  "password_reset_tokens",
  "project_security_check_baseline_keys",
  "project_security_check_settings",
  "projects",
  "refresh_tokens",
  "registry_credentials",
  "remediation_pull_requests",
  "report_format_templates",
  "saved_searches",
  "sbom_conformance",
  "sca_verdict_cutover_arming",
  "scan_artifacts",
  "scan_components",
  "scan_followups",
  "scan_schedules",
  "scans",
  "security_check_judgment_states",
  "security_check_policies",
  "security_check_runs",
  "security_check_units",
  "security_finding_deadline_outcomes",
  "security_finding_episodes",
  "security_finding_holds",
  "security_findings",
  "service_projects",
  "services",
  "source_match_bundles",
  "source_match_decisions",
  "source_match_evidence",
  "source_match_projects",
  "source_match_registrations",
  "task_runs",
  "teams",
  "ticket_credentials",
  "transition_approvals",
  "user_anonymisation_requests",
  "user_recovery_codes",
  "users",
  "vcs_connection_groups",
  "vcs_connections",
  "vulnerabilities",
  "vulnerability_finding_verdict_archive",
  "vulnerability_findings",
  "webhook_deliveries",
] as const;

export type AuditTargetTable = (typeof AUDIT_TARGET_TABLES)[number];

/**
 * Every `action` value the backend writes into `audit_logs`.
 *
 * The backend has no single enum for this column: the flush listener
 * (`core/audit.py`) writes the five generic verbs, and a handful of routes,
 * tasks and scripts write their own dotted names. The filter offers this list
 * so nobody has to guess a spelling. The parity test
 * (`tests/unit/contracts/auditActions.test.ts`) reads the backend source and
 * fails when a new action appears there without landing here, or when one
 * listed here is no longer written anywhere.
 *
 * The listener verbs come first because they make up nearly every row.
 */
export const AUDIT_ACTIONS = [
  "create",
  "update",
  "delete",
  "archive",
  "unarchive",
  "anonymise",
  "approvals.auto_enrolled",
  "backup.completed",
  "backup.deleted",
  "backup.failed",
  "backup.pruned",
  "backup.requested",
  "backup.restore_failed",
  "backup.restore_requested",
  "backup.restored",
  "commit_status.forged",
  "diagnostics.exported",
  "oauth.identity.unlinked",
  "sca_pr_comment.posted",
  "sca_pr_comment.updated",
  "service.moved_in",
  "source_archive.uploaded",
  "source_match.confirmed",
  "source_match.connection_tested",
  "source_match.decided",
  "source_match.evidence_released",
  "source_match.ref_deleted",
  "source_match.request_replaced",
  "user.mfa_cleared",
  "user.sessions_revoked",
  "user.sign_in_unlocked",
] as const;

export type AuditAction = (typeof AUDIT_ACTIONS)[number];

export interface AuditLogItem {
  id: string;
  created_at: string;
  actor_user_id: string | null;
  actor_email: string | null;
  team_id: string | null;
  target_table: string;
  target_id: string | null;
  action: string;
  request_id: string | null;
  diff: Record<string, unknown> | null;
}

export interface AuditLogListPage {
  items: AuditLogItem[];
  total: number;
  page: number;
  page_size: number;
  has_more: boolean;
}

export interface AuditSearchParams {
  actor_user_id?: string | null;
  target_table?: AuditTargetTable | null;
  action?: string | null;
  from?: string | null;
  to?: string | null;
  q?: string | null;
  /** Exact match; the backend requires `target_table` with it. */
  target_id?: string | null;
  request_id?: string | null;
  page?: number;
  page_size?: number;
}

/**
 * How the backend compares `action` (`AuditActionMatch` in
 * `schemas/admin_ops.py`). The API defaults to `contains`, a substring match
 * kept for scripts; the Action select names one action, so the page always
 * asks for `exact`. Otherwise `archive` would also return `unarchive` rows.
 */
export const AUDIT_ACTION_MATCH = "exact";

function toQueryParams(params: AuditSearchParams): Record<string, unknown> {
  return {
    actor_user_id: params.actor_user_id ?? undefined,
    target_table: params.target_table ?? undefined,
    action: params.action ?? undefined,
    action_match: params.action ? AUDIT_ACTION_MATCH : undefined,
    from: params.from ?? undefined,
    to: params.to ?? undefined,
    q: params.q ?? undefined,
    target_id: params.target_id ?? undefined,
    request_id: params.request_id ?? undefined,
    page: params.page,
    page_size: params.page_size,
  };
}

export async function searchAdminAudit(
  params: AuditSearchParams = {},
  config?: AxiosRequestConfig,
): Promise<AuditLogListPage> {
  const { data } = await api.get<AuditLogListPage>("/v1/admin/audit", {
    ...config,
    params: toQueryParams(params),
  });
  return data;
}

export interface AuditCsvDownload {
  filename: string;
  blobUrl: string;
}

/**
 * Fetch the CSV export and turn it into a blob URL that the caller can
 * hand to an `<a download>` element. Doing this through axios keeps the
 * bearer token in the Authorization header (out of the URL / history /
 * server access logs).
 *
 * The streaming-vs-buffering trade-off: axios buffers the full response
 * into memory before resolving. The backend service caps the export at
 * 100k rows (`audit_export_too_large` Problem extension), so the worst
 * case is a few MB — well within browser tolerance.
 */
export async function downloadAdminAuditCsv(
  params: AuditSearchParams = {},
): Promise<AuditCsvDownload> {
  const response = await api.get<Blob>("/v1/admin/audit/export.csv", {
    params: toQueryParams(params),
    responseType: "blob",
  });
  // The backend sets `Content-Disposition: attachment; filename=...`; use
  // it when present, otherwise synthesize one from the window so a stuck
  // proxy can't strip the suggested name.
  const disposition =
    (response.headers as Record<string, string>)["content-disposition"] ?? "";
  const match = disposition.match(/filename="?([^";]+)"?/);
  const filename = match?.[1] ?? "audit_export.csv";
  const blobUrl = URL.createObjectURL(response.data as Blob);
  return { filename, blobUrl };
}
