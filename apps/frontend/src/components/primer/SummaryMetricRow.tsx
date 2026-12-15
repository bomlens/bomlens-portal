// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { ArrowDownIcon, ArrowUpIcon, ChevronRightIcon } from "@primer/octicons-react";
import type { ReactNode } from "react";

import { SummaryRowLink, type SummaryRowTarget } from "@/components/primer/SummaryRowLink";
import { SPARK_H, SPARK_W, sparklinePoints } from "@/lib/sparkline";
import { cn } from "@/lib/utils";

/**
 * A metric row of a summary box (design-system principle 3, portal-specific):
 * a derived figure such as a score, a ratio, an age or an SLA attainment,
 * which is not a count of rows. Label, value, change, an optional sparkline,
 * and one muted line naming the source and the time window. It links to the
 * screen that explains the figure, not to a filtered list.
 *
 * No frame of its own: the row is one line of the box's list, so the figure
 * is never a lone number in a card.
 */
export type MetricDeltaTone = "good" | "bad" | "neutral";

export interface MetricDelta {
  /** Signed and formatted by the caller (`formatSignedDelta`), "+4" or "−2". */
  text: string;
  direction: "up" | "down" | "flat";
  /** Whether the movement is welcome; up is good for SLA attainment and bad for a risk score. */
  tone?: MetricDeltaTone;
}

export interface SummaryMetricRowProps extends SummaryRowTarget {
  label: ReactNode;
  /** Formatted by the caller ("72", "94%", "3.4 d"); one text node. */
  value: string;
  delta?: MetricDelta;
  /** Points oldest first; drawn as a decorative line. */
  sparkline?: readonly number[];
  /** Where the figure comes from ("Scan results"). */
  source?: ReactNode;
  /** The time window ("Last 30 days"). */
  timeWindow?: ReactNode;
  "data-testid"?: string;
}

const DELTA_TONE: Record<MetricDeltaTone, string> = {
  good: "text-status-success-foreground",
  bad: "text-status-warning-foreground",
  neutral: "text-muted-foreground",
};

export function SummaryMetricRow({
  label,
  value,
  delta,
  sparkline,
  source,
  timeWindow,
  to,
  href,
  onSelect,
  "data-testid": testId,
}: SummaryMetricRowProps) {
  const base = testId ?? "summary-metric-row";
  const points = sparkline ? sparklinePoints(sparkline) : "";
  const linked = Boolean(to || href || onSelect);
  const DeltaIcon = delta?.direction === "up" ? ArrowUpIcon : delta?.direction === "down" ? ArrowDownIcon : null;
  return (
    <li data-testid={testId}>
      <SummaryRowLink to={to} href={href} onSelect={onSelect} data-testid={`${base}-link`}>
        <span className="min-w-0 flex-1">
          <span className="block">{label}</span>
          {source || timeWindow ? (
            <span
              className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground"
              data-testid={`${base}-source`}
            >
              {source ? <span>{source}</span> : null}
              {source && timeWindow ? <span aria-hidden="true">·</span> : null}
              {timeWindow ? <span>{timeWindow}</span> : null}
            </span>
          ) : null}
        </span>
        {points ? (
          <svg
            viewBox={`0 0 ${SPARK_W} ${SPARK_H}`}
            width={SPARK_W}
            height={SPARK_H}
            aria-hidden="true"
            focusable="false"
            className="shrink-0 text-muted-foreground"
            data-testid={`${base}-sparkline`}
          >
            <polyline
              points={points}
              fill="none"
              stroke="currentColor"
              strokeWidth="1.5"
              strokeLinejoin="round"
              strokeLinecap="round"
            />
          </svg>
        ) : null}
        <span className="shrink-0 font-semibold tabular-nums" data-testid={`${base}-value`}>
          {value}
        </span>
        {delta ? (
          <span
            className={cn(
              "inline-flex shrink-0 items-center gap-0.5 text-xs",
              DELTA_TONE[delta.tone ?? "neutral"],
            )}
            data-testid={`${base}-delta`}
            data-direction={delta.direction}
          >
            {DeltaIcon ? <DeltaIcon size={12} aria-hidden /> : null}
            <span className="tabular-nums">{delta.text}</span>
          </span>
        ) : null}
        {linked ? (
          <span className="inline-flex shrink-0 text-muted-foreground">
            <ChevronRightIcon size={16} aria-hidden />
          </span>
        ) : null}
      </SummaryRowLink>
    </li>
  );
}
