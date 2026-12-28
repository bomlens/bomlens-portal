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
 *
 * A button with nowhere to go stays focusable (`aria-disabled`, and it does
 * nothing). The native `disabled` drops the focus of the button that was just
 * pressed, so a keyboard reader who reached the last page was sent back to the
 * top of the document.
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
   * Hold the reader on this page for a moment: both buttons do nothing.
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
  const noPrevious = busy || page <= 1;
  const noNext = busy || page >= totalPages;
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
          aria-disabled={noPrevious || undefined}
          onClick={noPrevious ? undefined : onPrevious}
          data-testid={previousTestId}
        >
          {previousLabel}
        </Button>
        <Button
          size="sm"
          variant="outline"
          aria-disabled={noNext || undefined}
          onClick={noNext ? undefined : onNext}
          data-testid={nextTestId}
        >
          {nextLabel}
        </Button>
      </div>
    </nav>
  );
}
