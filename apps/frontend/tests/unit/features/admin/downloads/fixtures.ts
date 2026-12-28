import type { Download, DownloadPage } from "@/features/admin/downloads/api";

export const USER_ID = "11111111-1111-4111-8111-111111111111";
export const PROJECT_ID = "22222222-2222-4222-8222-222222222222";
export const TEAM_ID = "33333333-3333-4333-8333-333333333333";

export function download(overrides: Partial<Download> = {}): Download {
  return {
    id: "d1",
    created_at: "2026-12-01T10:00:00Z",
    user: { id: USER_ID, email: "dev@example.com" },
    project: { id: PROJECT_ID, name: "payments" },
    team: { id: TEAM_ID, name: "core" },
    scan_id: "44444444-4444-4444-8444-444444444444",
    report_type: "sbom",
    format: "cyclonedx-json",
    size_bytes: 2048,
    ...overrides,
  };
}

export function page(items: Download[], next_cursor: string | null = null): DownloadPage {
  return { items, has_more: next_cursor !== null, next_cursor };
}
