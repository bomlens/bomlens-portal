// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { SyncIcon, type Icon } from "@primer/octicons-react";
import type { ReactNode } from "react";

import { Skeleton } from "@/components/primer/Skeleton";

/**
 * One row of the "Data feeds" box on `/admin/health` (design-system
 * principles 1 and 5). A feed used to be a panel of four number tiles; it is
 * now a row of the box: the feed's name, status and source on the left, and
 * its figures on the right as label and value pairs without a frame, in the
 * same four columns on every row so the feeds line up like a table.
 *
 * Each feed panel (Trivy DB, KEV, end of life, malicious packages) renders
 * one `FeedRow` and keeps its own query, loading and error states and its
 * test ids: the row root carries the panel id and `data-status`, each
 * figure its tile id and raw `data-value`.
 */
export interface FeedMetric {
  label: string;
  /** Formatted for display; one text node in `tabular-nums`. */
  value: string;
  /** Absolute time or the age behind a relative value, shown on hover. */
  tooltip?: string;
  /** A muted line under the value. */
  hint?: string;
  testId: string;
  /** Raw wire value for e2e assertions. */
  dataValue?: string | number | null;
}

export interface FeedRowProps {
  icon: Icon;
  title: string;
  /** Status label next to the title. */
  badge?: ReactNode;
  /** Shows the small refresh mark while a background refetch runs. */
  fetching?: boolean;
  fetchingTestId?: string;
  /** Notes under the title (stale, skipped, newly flagged). */
  notes?: ReactNode;
  /** Source lines in mono under the title (cache directory, feed host). */
  footer?: ReactNode;
  /** The figures; when absent, `children` fills the right side (empty or error state). */
  metrics?: readonly FeedMetric[];
  children?: ReactNode;
  status?: string;
  busy?: boolean;
  "data-testid": string;
}

export function FeedRow({
  icon: LeadingIcon,
  title,
  badge,
  fetching,
  fetchingTestId,
  notes,
  footer,
  metrics,
  children,
  status,
  busy,
  "data-testid": testId,
}: FeedRowProps) {
  return (
    <li
      className="grid gap-x-6 gap-y-3 px-4 py-3 text-sm lg:grid-cols-[minmax(14rem,2fr)_minmax(0,5fr)]"
      data-testid={testId}
      data-status={status}
      aria-busy={busy || undefined}
    >
      <div className="flex min-w-0 flex-col gap-1.5">
        <div className="flex flex-wrap items-center gap-2">
          <h3 className="flex items-center gap-2 text-sm font-semibold">
            <LeadingIcon size={16} className="text-muted-foreground" aria-hidden />
            {title}
          </h3>
          {badge}
          {fetching ? (
            <SyncIcon
              size={12}
              className="animate-spin text-muted-foreground"
              data-testid={fetchingTestId}
            />
          ) : null}
        </div>
        {notes}
        {footer}
      </div>
      <div className="min-w-0">
        {metrics ? (
          <dl className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
            {metrics.map((metric) => (
              <div
                key={metric.testId}
                className="min-w-0"
                data-testid={metric.testId}
                data-value={metric.dataValue ?? undefined}
              >
                <dt className="text-xs text-muted-foreground">{metric.label}</dt>
                <dd className="truncate tabular-nums text-foreground" title={metric.tooltip}>
                  {metric.value}
                </dd>
                {metric.hint ? (
                  <dd className="text-xs text-muted-foreground">{metric.hint}</dd>
                ) : null}
              </div>
            ))}
          </dl>
        ) : (
          children
        )}
      </div>
    </li>
  );
}

/** Four figure placeholders while the feed loads, in the figures' own grid. */
export function FeedRowSkeleton({ testId }: { testId: string }) {
  return (
    <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-4">
      {Array.from({ length: 4 }).map((_, i) => (
        <div key={i} data-testid={testId}>
          <Skeleton className="mb-1.5 h-3 w-1/2" />
          <Skeleton className="h-4 w-3/4" />
        </div>
      ))}
    </div>
  );
}

/** The mono source lines under a feed's title. */
export function FeedFooter({ children, testId }: { children: ReactNode; testId: string }) {
  return (
    <div className="flex flex-col gap-0.5 break-all font-mono text-xs text-muted-foreground" data-testid={testId}>
      {children}
    </div>
  );
}
