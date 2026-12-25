// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { CSSProperties, ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * The frame around a plain table: a 1 px border, a 6 px radius, and the
 * fixed parts of BomLens components-table.css. The frame is always its own
 * sideways scroll area: a table wider than the screen (any list on a 390 px
 * phone) scrolls inside the frame instead of being cut off at its edge or
 * pushing the page wider. `stickyHeader` keeps the header row in view while
 * the rows scroll inside the frame, which needs a `maxHeight` to scroll down
 * as well; `stickyFirstColumn` keeps the first column in view when the table
 * is wider than the frame.
 *
 * It used to clip sideways unless a column was fixed, so that the header
 * could stick to the page instead. On the scans and users lists that hid the
 * right-hand columns on a phone with no way to reach them, which the
 * narrow-screen gate counted as a spill.
 */
export interface TableFrameProps {
  stickyHeader?: boolean;
  stickyFirstColumn?: boolean;
  /** Make the frame its own vertical scroll area, e.g. "60vh". */
  maxHeight?: CSSProperties["maxHeight"];
  className?: string;
  /**
   * Name of the scroll area. Given one, the frame takes keyboard focus, so a
   * table wider than the screen can be scrolled without a pointer (axe
   * scrollable-region-focusable).
   */
  scrollLabel?: string;
  children: ReactNode;
  "data-testid"?: string;
}

export function TableFrame({
  stickyHeader = true,
  stickyFirstColumn = false,
  maxHeight,
  className,
  scrollLabel,
  children,
  "data-testid": testId,
}: TableFrameProps) {
  return (
    <div
      className={cn(
        // `isolate` keeps the z-index of the sticky cells inside the frame, so
        // they are not drawn over a menu opened above the table.
        "relative isolate overflow-auto rounded-md border",
        stickyHeader && "table-sticky-head",
        stickyFirstColumn && "table-sticky-first",
        scrollLabel !== undefined &&
          "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
        className,
      )}
      {...(scrollLabel !== undefined
        ? { role: "group", "aria-label": scrollLabel, tabIndex: 0 }
        : {})}
      style={maxHeight !== undefined ? { maxHeight } : undefined}
      data-testid={testId}
    >
      {children}
    </div>
  );
}
