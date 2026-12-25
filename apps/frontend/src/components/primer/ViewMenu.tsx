// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { GearIcon } from "@primer/octicons-react";
import { ActionList, ActionMenu } from "@primer/react";
import { useTranslation } from "react-i18next";

import type { ColumnsPickerColumn } from "@/components/filters/ColumnsPicker";
import { useTableDensity } from "@/hooks/useTableDensity";
import type { Density } from "@/lib/tableDensity";

/**
 * The View menu of a filter bar (design-system principle 12, the BomLens
 * "View" button): the row density, shared by every table and remembered,
 * and, when the table offers it, which columns are shown. Required columns
 * stay checked and cannot be hidden.
 */
export interface ViewMenuProps {
  columns?: readonly ColumnsPickerColumn[];
  visibleColumns?: ReadonlySet<string>;
  onColumnsChange?: (next: Set<string>) => void;
  /** The column list is not final yet: its entries show but cannot be toggled. */
  columnsDisabled?: boolean;
  "data-testid"?: string;
}

const DENSITY_OPTIONS: readonly Density[] = ["compact", "comfortable"];

export function ViewMenu({
  columns,
  visibleColumns,
  onColumnsChange,
  columnsDisabled = false,
  "data-testid": testId = "view-menu",
}: ViewMenuProps) {
  const { t } = useTranslation("common");
  const { density, setDensity } = useTableDensity();
  const densityLabel = (d: Density) =>
    d === "compact" ? t("filter_bar.density_compact") : t("filter_bar.density_comfortable");

  const toggleColumn = (column: ColumnsPickerColumn) => {
    if (columnsDisabled || !visibleColumns || !onColumnsChange || !columns) return;
    const next = new Set(visibleColumns);
    if (next.has(column.id)) next.delete(column.id);
    else next.add(column.id);
    for (const c of columns) if (c.required) next.add(c.id);
    onColumnsChange(next);
  };

  return (
    <ActionMenu>
      <ActionMenu.Button leadingVisual={GearIcon} size="small" data-testid={`${testId}-trigger`}>
        {t("filter_bar.view")}
      </ActionMenu.Button>
      <ActionMenu.Overlay width="small">
        <ActionList>
          <ActionList.Group selectionVariant="single">
            <ActionList.GroupHeading>{t("filter_bar.density")}</ActionList.GroupHeading>
            {DENSITY_OPTIONS.map((d) => (
              <ActionList.Item
                key={d}
                selected={density === d}
                onSelect={() => setDensity(d)}
                data-testid={`${testId}-density-${d}`}
              >
                {densityLabel(d)}
              </ActionList.Item>
            ))}
          </ActionList.Group>
          {columns && columns.length > 0 && visibleColumns ? (
            <ActionList.Group selectionVariant="multiple">
              <ActionList.GroupHeading>{t("filter_bar.columns")}</ActionList.GroupHeading>
              {columns.map((column) => {
                const visible = column.required === true || visibleColumns.has(column.id);
                return (
                  <ActionList.Item
                    key={column.id}
                    selected={visible}
                    disabled={column.required || columnsDisabled}
                    onSelect={(event) => {
                      // Keep the menu open so several columns can be toggled.
                      event.preventDefault();
                      toggleColumn(column);
                    }}
                    data-testid={`${testId}-column-${column.id}`}
                    data-visible={visible ? "true" : "false"}
                  >
                    {column.label}
                  </ActionList.Item>
                );
              })}
            </ActionList.Group>
          ) : null}
        </ActionList>
      </ActionMenu.Overlay>
    </ActionMenu>
  );
}
