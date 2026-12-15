// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useId, type ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * A summary box (design-system principle 5), the BomLens `.bl-box`: a 1 px
 * border, a 6 px radius and no shadow, on the canvas colour. The head is
 * muted and carries a 14 px semibold title, an optional subtitle sentence
 * (where a count belongs, "4 of 12 with vulnerabilities") and an optional
 * hint or link on the right ("Click a severity to filter", "All
 * components").
 *
 * The body is either a list of rows (`SummaryCountRow`, `SummaryMetricRow`),
 * the default, free content with padding (`layout="body"`), such as a
 * `DistributionBar`, or content that draws its own edges (`layout="flush"`),
 * such as a table whose rows run to the border. Boxes stack vertically; a box
 * never sits inside a box.
 *
 * Below the body, an optional footnote says where the numbers come from
 * (`source`, "Source: the latest successful scan of each project you can
 * see") and, when the numbers have a known limit (a time window, a cap on
 * rows, rows left out), one plain sentence naming it (`limit`). The plan's
 * principle 13: say the source and the limit next to the number.
 */
export interface SummaryBoxProps {
  /** Translated title. */
  title: ReactNode;
  /** A sentence next to the title, muted; counts sit here in their own `tabular-nums` nodes. */
  subtitle?: ReactNode;
  /** Right side of the head: a short hint or a link to the full list. */
  end?: ReactNode;
  /** `list` wraps the children (row components) in a list; `body` pads free content; `flush` adds no padding. */
  layout?: "list" | "body" | "flush";
  /** Where the numbers come from, one short sentence starting "Source:". */
  source?: ReactNode;
  /** The known limit of the numbers (window, cap, rows left out), one plain sentence. */
  limit?: ReactNode;
  /** Heading level of the title; 2 by default, 3 under a section heading. */
  headingLevel?: 2 | 3;
  className?: string;
  children?: ReactNode;
  "data-testid"?: string;
}

export function SummaryBox({
  title,
  subtitle,
  end,
  layout = "list",
  source,
  limit,
  headingLevel = 2,
  className,
  children,
  "data-testid": testId,
}: SummaryBoxProps) {
  const headingId = useId();
  const Heading = headingLevel === 3 ? "h3" : "h2";
  const base = testId ?? "summary-box";
  return (
    <section
      aria-labelledby={headingId}
      data-testid={testId}
      className={cn("rounded-md border bg-background text-foreground", className)}
    >
      <div
        className="flex flex-wrap items-center gap-x-2 gap-y-1 rounded-t-md border-b bg-muted px-4 py-3"
        data-testid={`${base}-head`}
      >
        <Heading id={headingId} className="text-sm font-semibold tracking-normal">
          {title}
        </Heading>
        {subtitle ? (
          <span className="text-sm text-muted-foreground" data-testid={`${base}-subtitle`}>
            {subtitle}
          </span>
        ) : null}
        {end ? (
          <span
            className="ml-auto inline-flex items-center gap-1 text-xs text-muted-foreground"
            data-testid={`${base}-end`}
          >
            {end}
          </span>
        ) : null}
      </div>
      {layout === "list" ? (
        <ul className="divide-y divide-border" data-testid={`${base}-rows`}>
          {children}
        </ul>
      ) : (
        <div className={cn("text-sm", layout === "body" && "p-4")} data-testid={`${base}-body`}>
          {children}
        </div>
      )}
      {source || limit ? (
        <div
          className="space-y-0.5 rounded-b-md border-t px-4 py-2 text-xs text-muted-foreground"
          data-testid={`${base}-footnote`}
        >
          {source ? <p data-testid={`${base}-source`}>{source}</p> : null}
          {limit ? <p data-testid={`${base}-limit`}>{limit}</p> : null}
        </div>
      ) : null}
    </section>
  );
}
