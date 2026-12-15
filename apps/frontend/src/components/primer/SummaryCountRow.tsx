// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { ChevronRightIcon, type Icon } from "@primer/octicons-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { SummaryRowLink, type SummaryRowTarget } from "@/components/primer/SummaryRowLink";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A count row of a summary box, the BomLens `.bl-ovrow`: an icon, two lines of
 * text (what is counted, then where the count comes from), a Counter and a
 * chevron. The whole row opens the exact rows it counts (design-system
 * principle 2), so `to`, `href` or `onSelect` is that list, filtered the same
 * way. A zero is dimmed and opens nothing. A count with no list that holds
 * exactly its rows is given no target: it is shown, with no chevron, and
 * opens nothing.
 */
export interface SummaryCountRowProps extends SummaryRowTarget {
  /** 16 px octicon, decorative. */
  icon?: Icon;
  /** First line: what is counted. */
  label: ReactNode;
  /** Second line, muted: the source, or what the count does not cover. */
  description?: ReactNode;
  count: number;
  "data-testid"?: string;
}

export function SummaryCountRow({
  icon: LeadingIcon,
  label,
  description,
  count,
  to,
  href,
  onSelect,
  "data-testid": testId,
}: SummaryCountRowProps) {
  const { i18n } = useTranslation("common");
  const zero = count === 0;
  const opens = !zero && Boolean(to || href || onSelect);
  const base = testId ?? "summary-count-row";
  return (
    <li data-testid={testId} data-count={count}>
      <SummaryRowLink
        to={to}
        href={href}
        onSelect={onSelect}
        disabled={zero}
        className={cn(zero && "text-muted-foreground")}
        data-testid={`${base}-link`}
      >
        {LeadingIcon ? (
          <span className="inline-flex shrink-0 text-muted-foreground">
            <LeadingIcon size={16} aria-hidden />
          </span>
        ) : null}
        <span className="min-w-0 flex-1">
          <span className="block">{label}</span>
          {description ? (
            <span className="block text-xs text-muted-foreground">{description}</span>
          ) : null}
        </span>
        <span
          className={cn(
            "inline-flex min-w-6 shrink-0 justify-center rounded-full bg-muted px-1.5 text-xs leading-5 tabular-nums",
            zero ? "text-muted-foreground" : "font-semibold text-foreground",
          )}
          data-testid={`${base}-count`}
        >
          {formatNumber(count, resolveLocale(i18n))}
        </span>
        <span className={cn("inline-flex shrink-0 text-muted-foreground", !opens && "invisible")}>
          <ChevronRightIcon size={16} aria-hidden />
        </span>
      </SummaryRowLink>
    </li>
  );
}
