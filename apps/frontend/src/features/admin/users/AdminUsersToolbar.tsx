// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The filter bar above the admin Users table (design-system principle 12):
 * the search, Role and Status with visible labels on one baseline, the View
 * menu and the roster export at the right, and the filters in force as
 * removable chips. The parent owns the filter values (they live in the URL).
 */
import { Select } from "@primer/react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import type { AppliedFilter } from "@/components/primer/AppliedFilterChips";
import { FilterBar } from "@/components/primer/FilterBar";
import { FilterField } from "@/components/primer/FilterField";
import type { UserRole } from "@/features/admin/api/adminUsersApi";
import { UNUSED_DAY_CHOICES, type UnusedDays } from "@/lib/unusedDays";

export type UsersActiveFilter = "all" | "active" | "inactive";
/** A number is "unused for that many days". */
export type UsersActivityFilter = "all" | "never" | UnusedDays;

export interface AdminUsersToolbarProps {
  search: string;
  onSearchChange: (next: string) => void;
  role: UserRole | "all";
  onRoleChange: (next: UserRole | "all") => void;
  active: UsersActiveFilter;
  onActiveChange: (next: UsersActiveFilter) => void;
  activity: UsersActivityFilter;
  onActivityChange: (next: UsersActivityFilter) => void;
  /** The roster export, at the right end of the bar. */
  exportAction?: ReactNode;
  /**
   * Clears Role, Status and Activity in one URL update. Two setter calls in a row
   * would each start from the same address, and the second would put back
   * what the first removed.
   */
  onClearAll: () => void;
}

export function AdminUsersToolbar({
  search,
  onSearchChange,
  role,
  onRoleChange,
  active,
  onActiveChange,
  activity,
  onActivityChange,
  exportAction,
  onClearAll,
}: AdminUsersToolbarProps) {
  const { t } = useTranslation("admin");

  const roleLabel = (value: UserRole) => t(`admin.users.role.${value}`);
  const activeLabel = (value: Exclude<UsersActiveFilter, "all">) =>
    value === "active"
      ? t("admin.users.filter.active_only")
      : t("admin.users.filter.inactive_only");
  const activityLabel = (value: Exclude<UsersActivityFilter, "all">) =>
    value === "never"
      ? t("admin.users.activity.never")
      : t("admin.users.activity.unused_for", { days: value });
  const applied: AppliedFilter[] = [
    ...(role !== "all"
      ? [
          {
            id: "role",
            label: t("admin.users.filter.applied_role", { value: roleLabel(role) }),
            onRemove: () => onRoleChange("all"),
          },
        ]
      : []),
    ...(active !== "all"
      ? [
          {
            id: "active",
            label: t("admin.users.filter.applied_active", {
              value: activeLabel(active),
            }),
            onRemove: () => onActiveChange("all"),
          },
        ]
      : []),
    ...(activity !== "all"
      ? [
          {
            id: "activity",
            label: t("admin.users.activity.applied", {
              value: activityLabel(activity),
            }),
            onRemove: () => onActivityChange("all"),
          },
        ]
      : []),
  ];

  return (
    <div
      className="border-b bg-background px-6 py-3"
      data-testid="admin-users-toolbar"
    >
      <FilterBar
        label={t("admin.users.filter.label")}
        data-testid="admin-users-filter-bar"
        search={{
          value: search,
          onChange: onSearchChange,
          label: t("admin.users.filter.search_placeholder"),
          "data-testid": "admin-users-search",
        }}
        filters={
          <>
            <FilterField
              label={t("admin.users.column.role")}
              htmlFor="admin-users-role-filter"
            >
              <Select
                id="admin-users-role-filter"
                size="small"
                data-testid="admin-users-role-filter"
                value={role}
                onChange={(e) => onRoleChange(e.target.value as UserRole | "all")}
              >
                <option value="all">{t("admin.users.filter.role_all")}</option>
                <option value="super_admin">{roleLabel("super_admin")}</option>
                <option value="group_admin">{roleLabel("group_admin")}</option>
                <option value="developer">{roleLabel("developer")}</option>
                <option value="viewer">{roleLabel("viewer")}</option>
              </Select>
            </FilterField>

            <FilterField
              label={t("admin.users.column.active")}
              htmlFor="admin-users-active-filter"
            >
              <Select
                id="admin-users-active-filter"
                size="small"
                data-testid="admin-users-active-filter"
                value={active}
                onChange={(e) =>
                  onActiveChange(e.target.value as UsersActiveFilter)
                }
              >
                <option value="all">{t("admin.users.filter.active_all")}</option>
                <option value="active">{activeLabel("active")}</option>
                <option value="inactive">{activeLabel("inactive")}</option>
              </Select>
            </FilterField>

            <FilterField
              label={t("admin.users.activity.label")}
              htmlFor="admin-users-activity-filter"
            >
              <Select
                id="admin-users-activity-filter"
                size="small"
                data-testid="admin-users-activity-filter"
                value={String(activity)}
                onChange={(e) => {
                  const raw = e.target.value;
                  onActivityChange(
                    raw === "all" || raw === "never"
                      ? raw
                      : (Number(raw) as UnusedDays),
                  );
                }}
              >
                <option value="all">{t("admin.users.activity.all")}</option>
                {UNUSED_DAY_CHOICES.map((days) => (
                  <option key={days} value={days}>
                    {activityLabel(days)}
                  </option>
                ))}
                <option value="never">{activityLabel("never")}</option>
              </Select>
            </FilterField>
          </>
        }
        exportAction={exportAction}
        applied={applied}
        onClearAll={onClearAll}
      />
    </div>
  );
}
