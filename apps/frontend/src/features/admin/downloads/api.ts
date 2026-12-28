// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The organization-wide download history. Mirrors
 * `schemas/admin_report_downloads.py`; the type list is pinned by
 * `tests/contracts/admin-report-download-types.json`.
 */
import { useInfiniteQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

export const DOWNLOAD_TYPES = ["sbom", "notice", "vuln_pdf", "vuln_xlsx", "vex_export"] as const;
export type DownloadType = (typeof DOWNLOAD_TYPES)[number];

/** The longest period the server accepts when only a type narrows the list. */
export const TYPE_PERIOD_DAYS = 31;

export interface Download {
  id: string;
  created_at: string;
  /** null when the user's row was deleted. */
  user: { id: string; email: string } | null;
  project: { id: string; name: string };
  team: { id: string; name: string };
  scan_id: string | null;
  report_type: DownloadType;
  format: string;
  size_bytes: number | null;
}

export interface DownloadPage {
  items: Download[];
  has_more: boolean;
  next_cursor: string | null;
}

export interface DownloadFilters {
  userId: string;
  projectId: string;
  teamId: string;
  type: DownloadType | "";
  /** `YYYY-MM-DD` in UTC, or "" for open. */
  from: string;
  to: string;
}

export const DOWNLOADS_PAGE_SIZE = 50;

export function useDownloads(filters: DownloadFilters, enabled: boolean) {
  return useInfiniteQuery({
    queryKey: ["admin", "report-downloads", filters],
    enabled,
    initialPageParam: null as string | null,
    queryFn: async ({ pageParam }) =>
      (
        await api.get<DownloadPage>("/v1/admin/report-downloads", {
          params: {
            limit: DOWNLOADS_PAGE_SIZE,
            ...(filters.userId ? { user_id: filters.userId } : {}),
            ...(filters.projectId ? { project_id: filters.projectId } : {}),
            ...(filters.teamId ? { team_id: filters.teamId } : {}),
            ...(filters.type ? { type: filters.type } : {}),
            ...(filters.from ? { from: `${filters.from}T00:00:00Z` } : {}),
            ...(filters.to ? { to: `${filters.to}T23:59:59.999999Z` } : {}),
            ...(pageParam ? { cursor: pageParam } : {}),
          },
        })
      ).data,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    refetchOnMount: "always",
    refetchOnWindowFocus: "always",
  });
}
