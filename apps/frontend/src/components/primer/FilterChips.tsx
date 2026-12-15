// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { ReactNode } from "react";

import { Counter } from "@/components/primer/Counter";
import { cn } from "@/lib/utils";

/**
 * Filter chips with their counts (design-system principles 1, 2 and 6), the
 * BomLens Vulnerabilities strip "All 2 · Fix available 2 · No fix yet 0": one
 * chip per value of a single-choice filter, each naming the rows it keeps and
 * how many there are. Choosing a chip filters the table under it, so the
 * count is the size of the row set the chip opens.
 *
 * The chosen chip is neutral near-black, never the accent. A chip whose
 * count is zero is dimmed and cannot be chosen (it would open nothing),
 * unless it is the chosen one, so a filter set from the URL can still be
 * cleared by choosing another chip.
 */
export interface FilterChipOption<V extends string> {
  value: V;
  /** Translated label; a leading icon or shape goes in `leading`. */
  label: string;
  /** Rows the chip keeps. Omit for a chip without a count. */
  count?: number;
  leading?: ReactNode;
}

export interface FilterChipsProps<V extends string> {
  options: readonly FilterChipOption<V>[];
  value: V;
  onChange: (value: V) => void;
  /** Translated name of the group ("Filter by check state"). */
  label: string;
  className?: string;
  /** Prefix of the test ids: `${testId}-${value}` on each chip. */
  "data-testid"?: string;
}

const CHIP =
  "inline-flex h-7 items-center gap-1.5 whitespace-nowrap rounded-full border px-2.5 text-xs transition-colors duration-fast ease-out-soft focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring";

export function FilterChips<V extends string>({
  options,
  value,
  onChange,
  label,
  className,
  "data-testid": testId = "filter-chips",
}: FilterChipsProps<V>) {
  return (
    <div
      role="group"
      aria-label={label}
      className={cn("flex flex-wrap items-center gap-1.5", className)}
      data-testid={testId}
    >
      {options.map((option) => {
        const selected = option.value === value;
        const zero = option.count === 0;
        const inert = zero && !selected;
        return (
          <button
            key={option.value}
            type="button"
            aria-pressed={selected}
            disabled={inert}
            onClick={() => {
              if (!selected) onChange(option.value);
            }}
            className={cn(
              CHIP,
              selected
                ? "border-foreground bg-foreground text-background"
                : "bg-background text-foreground hover:bg-muted",
              inert && "cursor-not-allowed opacity-50 hover:bg-background",
            )}
            data-testid={`${testId}-${option.value}`}
            data-active={selected ? "true" : "false"}
            data-count={option.count}
          >
            {option.leading}
            <span>{option.label}</span>
            {option.count !== undefined ? <Counter count={option.count} /> : null}
          </button>
        );
      })}
    </div>
  );
}
