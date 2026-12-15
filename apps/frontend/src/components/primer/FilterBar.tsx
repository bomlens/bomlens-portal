// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { SearchIcon } from "@primer/octicons-react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import { AppliedFilterChips, type AppliedFilter } from "@/components/primer/AppliedFilterChips";
import { Input } from "@/components/primer/Input";
import { ViewMenu, type ViewMenuProps } from "@/components/primer/ViewMenu";

/**
 * The filter bar above a table (design-system principle 12, the BomLens
 * Components toolbar): one row with the search, the dropdown filters, and on
 * the right the View menu and Export; under it the applied filters as
 * removable chips, a row that is absent when nothing is filtered. No filter
 * dialogs.
 *
 * The dropdowns and the export button are the caller's (`filters`,
 * `exportAction`), so each screen keeps its own controls and test ids.
 */
export interface FilterBarSearch {
  value: string;
  onChange: (value: string) => void;
  /** Translated accessible name, also the placeholder unless one is given. */
  label: string;
  placeholder?: string;
  "data-testid"?: string;
}

export interface FilterBarProps {
  search?: FilterBarSearch;
  /** Dropdown filters, in reading order. */
  filters?: ReactNode;
  /** The View menu; `false` leaves it out (a list that is not a table). */
  view?: ViewMenuProps | false;
  /** The export control, at the right end. */
  exportAction?: ReactNode;
  applied?: readonly AppliedFilter[];
  onClearAll?: () => void;
  /** Translated name of the filter controls group. */
  label?: string;
  "data-testid"?: string;
}

export function FilterBar({
  search,
  filters,
  view = {},
  exportAction,
  applied = [],
  onClearAll,
  label,
  "data-testid": testId = "filter-bar",
}: FilterBarProps) {
  const { t } = useTranslation("common");
  return (
    <div className="flex flex-col gap-2" data-testid={testId}>
      <div
        role="group"
        aria-label={label ?? t("filter_bar.label")}
        className="flex flex-wrap items-center gap-2"
        data-testid={`${testId}-row`}
      >
        {search ? (
          <div className="min-w-56 max-w-lg flex-[1_1_14rem]">
            <Input
              type="search"
              size="small"
              leadingVisual={SearchIcon}
              value={search.value}
              onChange={(event) => search.onChange(event.target.value)}
              aria-label={search.label}
              placeholder={search.placeholder ?? search.label}
              data-testid={search["data-testid"] ?? `${testId}-search`}
            />
          </div>
        ) : null}
        {filters}
        {view !== false || exportAction ? (
          <div className="ml-auto flex flex-wrap items-center gap-2" data-testid={`${testId}-end`}>
            {view !== false ? <ViewMenu data-testid={`${testId}-view`} {...view} /> : null}
            {exportAction}
          </div>
        ) : null}
      </div>
      <AppliedFilterChips
        filters={applied}
        onClearAll={onClearAll}
        data-testid={`${testId}-applied`}
      />
    </div>
  );
}
