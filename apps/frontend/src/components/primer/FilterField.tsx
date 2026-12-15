// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";

import { cn } from "@/lib/utils";

/**
 * One labelled dropdown in a filter bar (design-system principle 12): the
 * label sits to the left of its control on the same line, so every control in
 * the row shares one baseline whatever its label's length, and no select goes
 * without a visible name. The label is a real `<label for>`, which a select,
 * an input and a button all accept.
 */
export interface FilterFieldProps {
  /** Translated label. */
  label: string;
  /** id of the control the label names. */
  htmlFor: string;
  /** Optional longer explanation, shown as the label's tooltip. */
  hint?: string;
  children: ReactNode;
  className?: string;
  "data-testid"?: string;
}

export function FilterField({
  label,
  htmlFor,
  hint,
  children,
  className,
  "data-testid": testId,
}: FilterFieldProps) {
  return (
    <div className={cn("flex items-center gap-1.5", className)} data-testid={testId}>
      <label
        htmlFor={htmlFor}
        title={hint}
        className="whitespace-nowrap text-xs text-muted-foreground"
      >
        {label}
      </label>
      {children}
    </div>
  );
}
