// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { XIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

/**
 * The filters in force, as removable chips under the filter row
 * (design-system principle 12). Each chip says the filter in words and
 * removes it; "Clear all" removes them together. With no filter the row is
 * not drawn at all, so an unfiltered table has no empty strip above it.
 */
export interface AppliedFilter {
  /** Stable id, used in the test id. */
  id: string;
  /** Translated "Severity: High". */
  label: string;
  onRemove: () => void;
}

export interface AppliedFilterChipsProps {
  filters: readonly AppliedFilter[];
  onClearAll?: () => void;
  "data-testid"?: string;
}

export function AppliedFilterChips({
  filters,
  onClearAll,
  "data-testid": testId = "applied-filters",
}: AppliedFilterChipsProps) {
  const { t } = useTranslation("common");
  if (filters.length === 0) return null;
  return (
    <div
      role="group"
      aria-label={t("filter_bar.applied")}
      className="flex flex-wrap items-center gap-1.5"
      data-testid={testId}
    >
      {filters.map((filter) => (
        <span
          key={filter.id}
          className="inline-flex items-center gap-1 rounded-full border py-0.5 pl-2 pr-1 text-xs leading-4 text-foreground"
          data-testid={`${testId}-chip-${filter.id}`}
        >
          <span>{filter.label}</span>
          <button
            type="button"
            onClick={filter.onRemove}
            aria-label={t("filter_bar.remove", { filter: filter.label })}
            className="inline-flex rounded-full p-0.5 text-muted-foreground transition-colors duration-fast ease-out-soft hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
            data-testid={`${testId}-remove-${filter.id}`}
          >
            <XIcon size={12} aria-hidden />
          </button>
        </span>
      ))}
      {onClearAll && filters.length > 1 ? (
        <button
          type="button"
          onClick={onClearAll}
          className="rounded-sm px-1 text-xs text-muted-foreground underline-offset-2 hover:text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          data-testid={`${testId}-clear`}
        >
          {t("filter_bar.clear_all")}
        </button>
      ) : null}
    </div>
  );
}
