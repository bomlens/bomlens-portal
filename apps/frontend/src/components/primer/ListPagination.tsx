// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { cn } from "@/lib/utils";

/**
 * Previous and next for a paged list, directly under its table (design
 * alignment DA-3). Every paged list places it the same way: the position in
 * words on the left, the two buttons on the right, nothing pinned to the
 * bottom of the window, so the controls are where the reader's eyes end up
 * after the last row.
 *
 * The test ids are the caller's, so each list keeps the ids its harness
 * already uses.
 */
export interface ListPaginationProps {
  page: number;
  totalPages: number;
  /** Translated position, e.g. "Page 2 of 5". */
  summary: string;
  onPrevious: () => void;
  onNext: () => void;
  previousLabel: string;
  nextLabel: string;
  /** Optional control on the left, before the position (a page size). */
  start?: ReactNode;
  /**
   * Hold the reader on this page for a moment. The buttons keep the focus and
   * do nothing, unlike `disabled`, which would drop a keyboard reader's place.
   */
  busy?: boolean;
  /** The region's name, for a page with more than one paged list. */
  label?: string;
  className?: string;
  "data-testid"?: string;
  summaryTestId?: string;
  previousTestId?: string;
  nextTestId?: string;
}

export function ListPagination({
  page,
  totalPages,
  summary,
  onPrevious,
  onNext,
  previousLabel,
  nextLabel,
  start,
  busy = false,
  label,
  className,
  "data-testid": testId,
  summaryTestId,
  previousTestId,
  nextTestId,
}: ListPaginationProps) {
  const { t } = useTranslation("common");
  return (
    <nav
      aria-label={label ?? t("pagination.label")}
      className={cn(
        "flex flex-wrap items-center justify-between gap-3 py-3 text-xs",
        className,
      )}
      data-testid={testId}
    >
      <div className="flex flex-wrap items-center gap-3">
        {start}
        <span
          className="tabular-nums text-muted-foreground"
          data-testid={summaryTestId}
        >
          {summary}
        </span>
      </div>
      <div className="flex items-center gap-2">
        <Button
          size="sm"
          variant="outline"
          disabled={page <= 1}
          aria-disabled={busy || undefined}
          onClick={busy ? undefined : onPrevious}
          data-testid={previousTestId}
        >
          {previousLabel}
        </Button>
        <Button
          size="sm"
          variant="outline"
          disabled={page >= totalPages}
          aria-disabled={busy || undefined}
          onClick={busy ? undefined : onNext}
          data-testid={nextTestId}
        >
          {nextLabel}
        </Button>
      </div>
    </nav>
  );
}
