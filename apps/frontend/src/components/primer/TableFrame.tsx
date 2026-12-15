// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { CSSProperties, ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * The frame around a plain table: a 1 px border, a 6 px radius, and the
 * fixed parts of BomLens components-table.css. `stickyHeader` keeps the
 * header row in view while the rows scroll (the page's main area, or this
 * frame when it has a `maxHeight`); `stickyFirstColumn` keeps the first
 * column in view when the table is wider than the frame.
 */
export interface TableFrameProps {
  stickyHeader?: boolean;
  stickyFirstColumn?: boolean;
  /** Make the frame its own vertical scroll area, e.g. "60vh". */
  maxHeight?: CSSProperties["maxHeight"];
  className?: string;
  children: ReactNode;
  "data-testid"?: string;
}

export function TableFrame({
  stickyHeader = true,
  stickyFirstColumn = false,
  maxHeight,
  className,
  children,
  "data-testid": testId,
}: TableFrameProps) {
  // A frame that scrolls sideways is a scroll container, so a header fixed
  // to the page would stop at its edge; clip instead unless the first
  // column has to stay in view.
  const scrollsX = stickyFirstColumn || maxHeight !== undefined;
  return (
    <div
      className={cn(
        "relative rounded-md border",
        scrollsX ? "overflow-auto" : "overflow-x-clip",
        stickyHeader && "table-sticky-head",
        stickyFirstColumn && "table-sticky-first",
        className,
      )}
      style={maxHeight !== undefined ? { maxHeight } : undefined}
      data-testid={testId}
    >
      {children}
    </div>
  );
}
