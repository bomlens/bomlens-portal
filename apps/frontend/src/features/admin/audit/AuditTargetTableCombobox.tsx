// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { CheckIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { PaletteEmpty, PaletteItem } from "@/components/primer/CommandPalette";
import { ComboboxPopover } from "@/components/primer/ComboboxPopover";
import {
  AUDIT_TARGET_TABLES,
  type AuditTargetTable,
} from "@/features/admin/audit/api/adminAuditApi";
import { useSourceMatchAudited } from "@/features/admin/audit/useSourceMatchAudited";
import { cn } from "@/lib/utils";

interface Props {
  /** The table in the URL, or null for every table. */
  selected: AuditTargetTable | null;
  /** A name the URL holds that this build does not list, shown as it is. */
  unknown?: string;
  onSelect: (table: string | null) => void;
  triggerId?: string;
}

/**
 * Target table filter: a searchable list, because the vocabulary is every
 * audited table. The names are the stored values and are not translated.
 */
export function AuditTargetTableCombobox({
  selected,
  unknown,
  onSelect,
  triggerId,
}: Props) {
  const { t } = useTranslation("admin");
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");

  const needle = search.trim().toLowerCase();
  const matching = useSourceMatchAudited();
  const items = AUDIT_TARGET_TABLES.filter(
    (name) => name.includes(needle) && (matching || !name.startsWith("source_match_")),
  );

  function handleOpenChange(next: boolean): void {
    setOpen(next);
    if (!next) setSearch("");
  }

  function handleSelect(table: string | null): void {
    onSelect(table);
    handleOpenChange(false);
  }

  return (
    <ComboboxPopover
      open={open}
      onOpenChange={handleOpenChange}
      triggerId={triggerId}
      triggerTestId="admin-audit-target-table"
      triggerProps={{ "data-value": selected ?? "" }}
      triggerLabel={
        <span
          className={cn(
            "truncate",
            selected || unknown ? "font-mono" : "text-muted-foreground",
          )}
        >
          {selected ?? unknown ?? t("admin.audit.filter.target_table_all")}
        </span>
      }
      searchValue={search}
      onSearchChange={setSearch}
      searchPlaceholder={t("admin.audit.filter.target_table_search")}
      searchAriaLabel={t("admin.audit.filter.target_table_search")}
      searchTestId="admin-audit-target-table-search"
      listTestId="admin-audit-target-table-list"
    >
      {(selected || unknown) && !needle ? (
        <PaletteItem
          value="__all__"
          data-testid="admin-audit-target-table-clear"
          onSelect={() => handleSelect(null)}
        >
          <span className="ml-6 truncate">
            {t("admin.audit.filter.target_table_all")}
          </span>
        </PaletteItem>
      ) : null}
      {items.length === 0 ? (
        <PaletteEmpty data-testid="admin-audit-target-table-empty">
          {t("admin.audit.filter.target_table_empty")}
        </PaletteEmpty>
      ) : (
        items.map((name) => (
          <PaletteItem
            key={name}
            value={name}
            data-testid="admin-audit-target-table-option"
            data-value={name}
            onSelect={() => handleSelect(name)}
          >
            <CheckIcon
              className={cn(
                "mr-2 shrink-0",
                selected === name ? "opacity-100" : "opacity-0",
              )}
            />
            <span className="truncate font-mono text-xs">{name}</span>
          </PaletteItem>
        ))
      )}
    </ComboboxPopover>
  );
}
