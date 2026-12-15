// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";

import type { AppliedFilter } from "@/components/primer/AppliedFilterChips";
import { FilterBar } from "@/components/primer/FilterBar";
import { FilterField } from "@/components/primer/FilterField";
import {
  DISTRIBUTION_MODELS,
  UNSET_DISTRIBUTION_MODEL,
} from "@/lib/projectConstants";
import { cn } from "@/lib/utils";

/**
 * ProjectListToolbar: the filter bar above the project list (design-system
 * principle 12): the search, then Sort, Status, Distribution and, when the
 * page spans several teams, Group, each with a visible label on one
 * baseline; the View menu at the right; and under the row every filter in
 * force as a removable chip, the dashboard's queue filters included. The
 * toolbar is controlled: the parent owns the filter state and builds the
 * chips.
 */

export type ProjectStatusFilter =
  | "all"
  | "queued"
  | "running"
  | "succeeded"
  | "failed"
  | "idle";

export type ProjectSortKey = "name" | "latest_scan" | "risk";

const STATUS_OPTIONS: ProjectStatusFilter[] = [
  "all",
  "queued",
  "running",
  "succeeded",
  "failed",
  "idle",
];

const SORT_OPTIONS: ProjectSortKey[] = ["name", "latest_scan", "risk"];

export interface ProjectListToolbarProps {
  query: string;
  onQueryChange: (value: string) => void;
  status: ProjectStatusFilter;
  onStatusChange: (value: ProjectStatusFilter) => void;
  sort: ProjectSortKey;
  onSortChange: (value: ProjectSortKey) => void;
  /** Null means no filter, which keeps every project including the unset ones. */
  distribution: string | null;
  onDistributionChange: (value: string | null) => void;
  /**
   * The teams represented in the currently loaded page, `{id, name}`. Fewer
   * than two entries means every visible row already shares one team (the
   * common case for a team-scoped Developer/Team Admin), so the control adds
   * nothing there: the toolbar renders no team filter at all rather than a
   * useless one-option dropdown.
   */
  teamOptions: { id: string; name: string }[];
  /** Null means no filter, which keeps every team's projects in. */
  team: string | null;
  onTeamChange: (value: string | null) => void;
  /** The filters in force, as chips under the bar. */
  applied: readonly AppliedFilter[];
  onClearAll: () => void;
  className?: string;
}

export function ProjectListToolbar({
  query,
  onQueryChange,
  status,
  onStatusChange,
  sort,
  onSortChange,
  distribution,
  onDistributionChange,
  teamOptions,
  team,
  onTeamChange,
  applied,
  onClearAll,
  className,
}: ProjectListToolbarProps) {
  const { t } = useTranslation("projects");
  return (
    <div
      className={cn("border-b bg-background px-6 py-3", className)}
      data-testid="project-list-toolbar"
    >
      <FilterBar
        label={t("toolbar.label")}
        data-testid="project-list-filter-bar"
        search={{
          value: query,
          onChange: onQueryChange,
          label: t("toolbar.search_placeholder"),
          "data-testid": "project-search",
        }}
        filters={
          <>
            <FilterField label={t("toolbar.sort_label")} htmlFor="project-sort">
              <Select
                id="project-sort"
                size="small"
                value={sort}
                onChange={(event) =>
                  onSortChange(event.target.value as ProjectSortKey)
                }
                data-testid="project-sort"
              >
                {SORT_OPTIONS.map((key) => (
                  <option key={key} value={key}>
                    {t(`toolbar.sort_by_${key}`)}
                  </option>
                ))}
              </Select>
            </FilterField>

            <FilterField
              label={t("toolbar.filter_status_label")}
              htmlFor="project-status-filter"
            >
              <Select
                id="project-status-filter"
                size="small"
                value={status}
                onChange={(event) =>
                  onStatusChange(event.target.value as ProjectStatusFilter)
                }
                data-testid="project-status-filter"
              >
                {STATUS_OPTIONS.map((opt) => (
                  <option key={opt} value={opt}>
                    {opt === "all"
                      ? t("toolbar.filter_status_all_option")
                      : t(`status.${opt}`)}
                  </option>
                ))}
              </Select>
            </FilterField>

            <FilterField
              label={t("toolbar.filter_distribution_label")}
              htmlFor="project-distribution-filter"
            >
              <Select
                id="project-distribution-filter"
                size="small"
                value={distribution ?? ""}
                onChange={(event) =>
                  // Empty back to null rather than an empty string: the two
                  // mean the same thing to the server, but null is what the
                  // URL and the query key read as "no filter", and mixing them
                  // would make two cache entries for one view.
                  onDistributionChange(event.target.value || null)
                }
                data-testid="project-distribution-filter"
              >
                <option value="">
                  {t("toolbar.filter_distribution_all_option")}
                </option>
                {DISTRIBUTION_MODELS.map((model) => (
                  <option key={model} value={model}>
                    {t(`toolbar.filter_distribution_option.${model}`)}
                  </option>
                ))}
                <option value={UNSET_DISTRIBUTION_MODEL}>
                  {t("toolbar.filter_distribution_unset")}
                </option>
              </Select>
            </FilterField>

            {teamOptions.length > 1 ? (
              <FilterField
                label={t("toolbar.filter_team_label")}
                htmlFor="project-team-filter"
              >
                <Select
                  id="project-team-filter"
                  size="small"
                  value={team ?? ""}
                  onChange={(event) => onTeamChange(event.target.value || null)}
                  data-testid="project-team-filter"
                >
                  <option value="">{t("toolbar.filter_team_all")}</option>
                  {teamOptions.map((opt) => (
                    <option key={opt.id} value={opt.id}>
                      {opt.name}
                    </option>
                  ))}
                </Select>
              </FilterField>
            ) : null}
          </>
        }
        applied={applied}
        onClearAll={onClearAll}
      />
    </div>
  );
}
