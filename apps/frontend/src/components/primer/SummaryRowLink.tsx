// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

import { cn } from "@/lib/utils";

/**
 * Where a summary row goes: a route (`to`), an outside address (`href`) or a
 * handler (`onSelect`, for a row that filters the screen it sits on). With
 * none of them, or when `disabled`, the row is plain text: a count of zero
 * is shown but opens nothing (design-system principle 2).
 */
export interface SummaryRowTarget {
  to?: string;
  href?: string;
  onSelect?: () => void;
}

interface Props extends SummaryRowTarget {
  disabled?: boolean;
  className?: string;
  children: ReactNode;
  "data-testid"?: string;
}

/** Row chrome shared by the count and metric rows: no border of its own, the list draws the dividers. */
export const SUMMARY_ROW_CLASS =
  "flex w-full items-center gap-3 px-4 py-2 text-left text-sm text-foreground";
const INTERACTIVE =
  "transition-colors duration-fast ease-out-soft hover:bg-muted focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring";

export function SummaryRowLink({
  to,
  href,
  onSelect,
  disabled = false,
  className,
  children,
  "data-testid": testId,
}: Props) {
  if (!disabled && to) {
    return (
      <Link to={to} className={cn(SUMMARY_ROW_CLASS, INTERACTIVE, className)} data-testid={testId}>
        {children}
      </Link>
    );
  }
  if (!disabled && href) {
    return (
      <a href={href} className={cn(SUMMARY_ROW_CLASS, INTERACTIVE, className)} data-testid={testId}>
        {children}
      </a>
    );
  }
  if (!disabled && onSelect) {
    return (
      <button
        type="button"
        onClick={onSelect}
        className={cn(SUMMARY_ROW_CLASS, INTERACTIVE, className)}
        data-testid={testId}
      >
        {children}
      </button>
    );
  }
  return (
    <div
      className={cn(SUMMARY_ROW_CLASS, className)}
      aria-disabled={disabled ? "true" : undefined}
      data-testid={testId}
    >
      {children}
    </div>
  );
}
