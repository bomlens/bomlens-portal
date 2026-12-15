// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { LEGEND_CELL_MIN_WIDTH } from "@/components/primer/distributionSegments";
import { Marker, type MarkerShape } from "@/components/primer/Marker";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A distribution (design-system principle 5), the BomLens `.bl-ovbar` and its
 * legend: an 8 px bar with rounded ends, split into one segment per class,
 * and under it one legend entry per class with its shape, number and label.
 *
 * The legend is where the reader acts: an entry with a count opens or
 * filters that class (`to` or `onSelect`); an entry with zero is dimmed and
 * does nothing. The bar itself is one image with a text alternative, so a
 * keyboard user meets each class once, in the legend.
 *
 * `legend="cells"` is the severity grid (number over label, BomLens
 * `.bl-sevgrid`); `legend="chips"` is the licence row of outlined chips
 * (BomLens `.bl-tierchip`).
 *
 * Both wrap inside the box. The cells are as many columns as fit at
 * {@link LEGEND_CELL_MIN_WIDTH} each, not one column per class: six classes
 * in the dashboard's 340 px column, or on a phone, cut the last cell at the
 * box edge once a count reached seven digits. The chips wrap to new lines.
 */

export interface DistributionSegment {
  /** Stable id: the filter value, also used in test ids. */
  key: string;
  /** Translated class name. */
  label: string;
  count: number;
  /** Fill of the segment and colour of the shape, a token reference (`var(--risk-high)`). */
  color: string;
  shape: MarkerShape;
  to?: string;
  onSelect?: () => void;
  /** Set when the screen is filtered by this class; announced as pressed. */
  selected?: boolean;
}

export interface DistributionBarProps {
  segments: readonly DistributionSegment[];
  /** Translated name of what is distributed ("Severity distribution"). */
  label: string;
  legend?: "cells" | "chips";
  className?: string;
  /** Optional content under the legend, such as a source line. */
  footer?: ReactNode;
  "data-testid"?: string;
}

const ENTRY_INTERACTIVE =
  "transition-colors duration-fast ease-out-soft hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring";

export function DistributionBar({
  segments,
  label,
  legend = "cells",
  className,
  footer,
  "data-testid": testId,
}: DistributionBarProps) {
  const { i18n } = useTranslation("common");
  const locale = resolveLocale(i18n);
  const base = testId ?? "distribution";
  const total = segments.reduce((sum, s) => sum + Math.max(0, s.count), 0);
  const summary = segments.map((s) => `${s.label} ${formatNumber(s.count, locale)}`).join(", ");

  return (
    <div className={cn("flex flex-col gap-3", className)} data-testid={testId}>
      <div
        role="img"
        aria-label={`${label}: ${summary}`}
        className="flex h-2 gap-0.5 overflow-hidden rounded-full bg-muted"
        data-testid={`${base}-bar`}
      >
        {total > 0
          ? segments
              .filter((s) => s.count > 0)
              .map((s) => (
                <span
                  key={s.key}
                  className="block h-full min-w-1"
                  style={{ flexGrow: s.count, flexBasis: 0, backgroundColor: s.color }}
                  data-testid={`${base}-segment-${s.key}`}
                  data-count={s.count}
                />
              ))
          : null}
      </div>
      <ul
        className={cn(
          legend === "cells" ? "grid gap-0.5" : "flex flex-wrap gap-1.5",
        )}
        style={
          legend === "cells"
            ? { gridTemplateColumns: `repeat(auto-fit, minmax(${LEGEND_CELL_MIN_WIDTH}, 1fr))` }
            : undefined
        }
        aria-label={label}
        data-testid={`${base}-legend`}
      >
        {segments.map((s) => (
          <li key={s.key} className="min-w-0">
            <LegendEntry
              segment={s}
              legend={legend}
              locale={locale}
              testId={`${base}-legend-${s.key}`}
            />
          </li>
        ))}
      </ul>
      {footer}
    </div>
  );
}

interface LegendEntryProps {
  segment: DistributionSegment;
  legend: "cells" | "chips";
  locale: string;
  testId: string;
}

function LegendEntry({ segment, legend, locale, testId }: LegendEntryProps) {
  const zero = segment.count <= 0;
  const shape = <Marker shape={segment.shape} color={segment.color} />;
  const number = (
    <span
      className={cn("tabular-nums", legend === "cells" && "text-sm font-semibold")}
      data-testid={`${testId}-count`}
    >
      {formatNumber(segment.count, locale)}
    </span>
  );
  const content =
    legend === "cells" ? (
      <>
        <span className="inline-flex max-w-full items-center gap-1">
          {shape}
          {number}
        </span>
        <span className="max-w-full truncate">{segment.label}</span>
      </>
    ) : (
      <>
        {shape}
        <span>{segment.label}</span>
        {number}
      </>
    );
  const entryClass = cn(
    "text-xs text-foreground",
    legend === "cells"
      ? "flex w-full min-w-0 flex-col items-start gap-0.5 rounded-md px-0.5 py-1 text-left"
      : "inline-flex max-w-full items-center gap-1.5 whitespace-nowrap rounded-full border px-2 leading-5",
    // Selection is neutral near-black, never the accent (principle 6).
    segment.selected && (legend === "chips" ? "border-foreground bg-foreground text-background" : "bg-muted"),
    zero && "cursor-not-allowed opacity-50",
  );
  const pressed = segment.selected === undefined ? undefined : segment.selected;

  if (!zero && segment.to) {
    return (
      <Link
        to={segment.to}
        className={cn(entryClass, ENTRY_INTERACTIVE)}
        data-testid={testId}
        data-count={segment.count}
      >
        {content}
      </Link>
    );
  }
  if (!zero && segment.onSelect) {
    return (
      <button
        type="button"
        onClick={segment.onSelect}
        aria-pressed={pressed}
        className={cn(entryClass, ENTRY_INTERACTIVE)}
        data-testid={testId}
        data-count={segment.count}
      >
        {content}
      </button>
    );
  }
  return (
    <span
      className={entryClass}
      aria-disabled={zero ? "true" : undefined}
      data-testid={testId}
      data-count={segment.count}
    >
      {content}
    </span>
  );
}
