// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * A Counter (design-system principle 1), the small rounded count that sits
 * next to a word: in a sentence ("12 scans, 3 approvals"), in a filter chip,
 * beside a tab or a sidebar item. It is the place a count goes instead of a
 * number card. The number is its own `tabular-nums` node; a zero is muted.
 */
export interface CounterProps {
  count: number;
  className?: string;
  "data-testid"?: string;
}

export function Counter({ count, className, "data-testid": testId }: CounterProps) {
  const { i18n } = useTranslation("common");
  const zero = count === 0;
  return (
    <span
      className={cn(
        "inline-flex min-w-5 justify-center rounded-full bg-muted px-1.5 text-xs leading-5 tabular-nums",
        zero ? "text-muted-foreground" : "font-semibold text-foreground",
        className,
      )}
      data-testid={testId}
      data-value={count}
    >
      {formatNumber(count, resolveLocale(i18n))}
    </span>
  );
}
