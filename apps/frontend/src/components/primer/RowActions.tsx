// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * Light row actions (design-system principle 12): icon buttons that appear
 * when the row is hovered or anything in it has focus, instead of an
 * outlined button in every row. Put `ROW_ACTIONS_ROW_CLASS` on the row and
 * the buttons (`IconButton variant="invisible" size="small"`) inside.
 *
 * The buttons are only faded, never removed, so Tab still reaches them and
 * shows them; on a device without hover they are always shown.
 */
export const ROW_ACTIONS_ROW_CLASS = "group/row";

export interface RowActionsProps {
  children: ReactNode;
  className?: string;
  "data-testid"?: string;
}

export function RowActions({ children, className, "data-testid": testId }: RowActionsProps) {
  return (
    <span
      className={cn(
        "inline-flex items-center gap-0.5 opacity-0 transition-opacity duration-fast ease-out-soft",
        "group-hover/row:opacity-100 group-focus-within/row:opacity-100 focus-within:opacity-100",
        "[@media(hover:none)]:opacity-100",
        className,
      )}
      data-testid={testId}
      data-row-actions=""
    >
      {children}
    </span>
  );
}
