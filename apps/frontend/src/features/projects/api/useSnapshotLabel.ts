// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Whether a scan is an older snapshot of its project, and what to call it.
 *
 * Shared by the project page and the component page, so both say the same thing
 * about the same `?scan=`.
 */
import { useTranslation } from "react-i18next";

import { useLatestRelease } from "@/features/projects/api/useLatestRelease";
import { useReleases } from "@/features/projects/api/useReleases";
import { releaseLabel } from "@/features/projects/lib/releaseLabel";

export function useSnapshotLabel(
  projectId: string | undefined,
  scanId: string | undefined,
  /**
   * What the caller already knows of the scan, as the component detail does. The
   * releases list has no superseded scan, so it cannot name every one.
   */
  known?: {
    isHistorical?: boolean;
    release: string | null;
    created_at: string;
  },
): { latestScanId: string | null; isHistorical: boolean; label: string } {
  const { i18n } = useTranslation();
  // Resolve the latest succeeded scan (newest-first releases list, size 1).
  // Loading → not historical yet, so the banner only appears once we can
  // confirm it's an older scan.
  const latestScanId = useLatestRelease(projectId).data?.scan_id ?? null;
  const isHistorical =
    known?.isHistorical ??
    (scanId != null && latestScanId != null && scanId !== latestScanId);

  // The label comes from the releases list (shares the ReleasesTab query key,
  // so it's deduped when that tab is open). Falls back to the scan id until the
  // list resolves.
  const releases = useReleases(isHistorical && !known ? projectId : undefined, {
    page: 1,
    size: 50,
  });
  const match =
    known ??
    releases.data?.items.find((item) => item.scan_id === scanId);
  return {
    latestScanId,
    isHistorical,
    label: match ? releaseLabel(match, i18n.language) : (scanId ?? ""),
  };
}
