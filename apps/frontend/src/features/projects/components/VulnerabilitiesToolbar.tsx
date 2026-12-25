// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";

import type { ColumnsPickerColumn } from "@/components/filters/ColumnsPicker";
import {
  MoreFiltersMenu,
  type MoreFiltersMenuOption,
} from "@/components/filters/MoreFiltersMenu";
import { ExportCsvButton } from "@/components/ExportCsvButton";
import type { AppliedFilter } from "@/components/primer/AppliedFilterChips";
import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { FilterBar } from "@/components/primer/FilterBar";
import { FilterChips } from "@/components/primer/FilterChips";
import { FilterField } from "@/components/primer/FilterField";
import { Input } from "@/components/primer/Input";
import { MultiSelect } from "@/components/primer/multi-select";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import type {
  LicenseCategoryName,
  TeamScopedRole,
} from "@/features/projects/api/projectDetailApi";
import type {
  ReachabilityFilter,
  AssigneeFilter,
  SlaFilter,
  VulnFindingStatus,
  VulnSegment,
  VulnSegmentCounts,
  VulnSeverity,
  VulnerabilitySortKey,
} from "@/features/projects/api/vulnerabilitiesApi";
import {
  SLA_STATUS_VALUES,
  VULN_SEGMENT_VALUES,
} from "@/features/projects/api/vulnerabilitiesApi";
import { usePriorityEnabled } from "@/features/priority/usePriorityEnabled";
import { VexMenu } from "@/features/projects/components/VexMenu";
import { ALL_VULNERABILITY_STATUSES } from "@/features/projects/lib/vulnerabilityTransitions";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * W9 #52 — facet ids the "+ Add filter" dropdown exposes on the
 * Vulnerabilities tab. Each id maps to one mount-on-demand MultiSelect; the
 * dropdown surfaces only facets that currently exist in chip form (severity
 * + license category — populated via the Overview chart deep-links / VEX
 * suppressions) so a user discovers they can also filter by these without
 * having to click the chart first.
 */
export type VulnerabilitiesExtraFilter =
  | "license_category"
  | "reachable"
  | "assignee"
  | "sla"
  | "epss"
  | "vex_suppressed";

/**
 * W9-#53 — grouping mode of the Vulnerabilities list. `"flat"` is the paginated
 * findings table; `"upgrade"` swaps it for the whole-project minimum-safe-
 * upgrade clusters (not paginated / not filtered), so the flat-list-only
 * controls (sort, status, filters, columns) are hidden in that mode.
 */
export type VulnerabilitiesGroupByMode = "flat" | "upgrade";

const GROUP_BY_OPTIONS: { value: VulnerabilitiesGroupByMode; key: string }[] = [
  { value: "flat", key: "flat" },
  { value: "upgrade", key: "upgrade" },
];

/**
 * VulnerabilitiesToolbar: the controls above the findings table, in the
 * design system's filter bar pattern (principle 12, BomLens Vulnerabilities).
 *
 * - The segment strip: single-choice chips with the rows each keeps ("All 4
 *   | Fix available 2 | No fix yet 2 | Known exploited 1 | Critical and
 *   High 3"), and the group-by switch at the right.
 * - The filter bar: search; Status, Severity and Sort as labelled dropdowns;
 *   the rarer filters behind "Add filter"; the View menu (row height and
 *   columns); Export and VEX at the right end.
 * - Applied filters as removable chips under the bar.
 *
 * In the "By upgrade" grouping only the group-by switch stays: that view is
 * the whole project, neither filtered nor paged.
 */

export const STATUS_OPTIONS: VulnFindingStatus[] = [
  ...ALL_VULNERABILITY_STATUSES,
];

/**
 * Reachability filter dropdown options (v2.3 r2). `""` is the "any" / off state;
 * the three tokens map to the backend's `?reachable=` parameter.
 */
export const REACHABLE_OPTIONS: ReachabilityFilter[] = [
  "true",
  "false",
  "unknown",
];

/**
 * SLA filter dropdown options (X1). `""` is the "any" / off state; the three
 * tokens map to the backend's single-valued `?sla=` parameter. Sourced from
 * the contract-tested vocabulary mirror so the select can never offer a
 * token the backend rejects.
 */
export const SLA_OPTIONS: SlaFilter[] = [...SLA_STATUS_VALUES];

/**
 * KEV feature — sort keys offered by the toolbar's sort select. Column sorts
 * moved to the headers in W4-B #19, but the composite `priority` ranking
 * (KEV → severity → EPSS) is not a column, so the select returns as the home
 * for it — listing the column keys too so the select always reflects the
 * current sort (single `sort` state shared with the headers).
 */
export const SORT_OPTIONS: VulnerabilitySortKey[] = [
  "priority",
  "severity",
  "cvss",
  "epss",
  "reachable",
  "sla_due",
  "component",
  "status",
  "discovered_at",
];

/** i18n label key per sort option — column sorts reuse the column labels. */
const SORT_OPTION_LABEL_KEY: Record<VulnerabilitySortKey, string> = {
  priority: "vulnerabilities.toolbar.sort_option.priority",
  severity: "vulnerabilities.column.severity",
  cvss: "vulnerabilities.column.cvss",
  epss: "vulnerabilities.column.epss",
  reachable: "vulnerabilities.column.reachable",
  sla_due: "vulnerabilities.column.sla_due",
  component: "vulnerabilities.column.component",
  status: "vulnerabilities.column.status",
  discovered_at: "vulnerabilities.column.discovered",
};

export interface VulnerabilitiesToolbarProps {
  /**
   * W9-#53 — current grouping mode. `"flat"` renders every filter/sort/column
   * control; `"upgrade"` hides them (the grouped view is whole-project and not
   * paginated) leaving only the group-by segmented control.
   */
  groupBy: VulnerabilitiesGroupByMode;
  onGroupByChange: (value: VulnerabilitiesGroupByMode) => void;
  search: string;
  onSearchChange: (value: string) => void;
  /**
   * Current sort key (KEV feature). Shared state with the column headers —
   * clicking a header updates the select, and vice versa. `"priority"` is
   * the default (KEV → severity → EPSS).
   */
  sort: VulnerabilitySortKey;
  /** Called with the picked key; the parent resets direction to desc. */
  onSortKeyChange: (value: VulnerabilitySortKey) => void;
  status: VulnFindingStatus[];
  onStatusChange: (value: VulnFindingStatus[]) => void;
  /**
   * EPSS threshold (0–1) or `null` for "no threshold". Keeps findings with
   * `epss_score >= minEpss` and drops NULL-EPSS rows (v2.1).
   */
  minEpss: number | null;
  onMinEpssChange: (value: number | null) => void;
  /**
   * Tri-state reachability filter (v2.3 r2): `"true"` / `"false"` / `"unknown"`
   * or `null` for "any". Backs the `?reachable=` query parameter.
   */
  reachable: ReachabilityFilter | null;
  onReachableChange: (value: ReachabilityFilter | null) => void;
  /**
   * SLA-status filter (X1): `"overdue"` / `"imminent"` / `"ok"` or `null`
   * for "any". Backs the single-valued `?sla=` query parameter.
   */
  sla: SlaFilter | null;
  onSlaChange: (value: SlaFilter | null) => void;
  /** ER28b - ownership filter; `null` is "anyone". */
  assignee: AssigneeFilter | null;
  onAssigneeChange: (value: AssigneeFilter | null) => void;
  /**
   * Keep only findings whose status was driven by a VEX import
   * (`analysis_source === "vex_import"`), v2.1 A3. Client-side narrowing of the
   * current page since the backend has no dedicated source filter yet.
   */
  vexSuppressedOnly: boolean;
  onVexSuppressedOnlyChange: (value: boolean) => void;
  /** Project id (for the VEX import/export controls). */
  projectId: string;
  /** Project name (download filename fallback). */
  projectName?: string | null;
  /** The actor's project-team-scoped role — gates the VEX import button. */
  projectRole?: TeamScopedRole;
  /**
   * Historical (read-only) snapshot mode (feature #28). When `true`, the VEX
   * import control is disabled (importing into an old snapshot would mutate the
   * current findings). The export + PDF report controls stay enabled — they are
   * read-only.
   */
  readOnly?: boolean;
  /**
   * W9 #52 — current severity selection (mirrors the parent tab's `severity`
   * state). When the user mounts the severity facet via "+ Add filter", the
   * toolbar renders an inline MultiSelect bound to this prop.
   */
  severity: VulnSeverity[];
  onSeverityChange: (value: VulnSeverity[]) => void;
  /**
   * W9 #52 — current license-category selection (mirrors the parent tab's
   * `licenseCategory` state). Same mount-on-demand pattern as `severity`.
   */
  licenseCategory: LicenseCategoryName[];
  onLicenseCategoryChange: (value: LicenseCategoryName[]) => void;
  /**
   * W9 #52 — facets the user has opted into via "+ Add filter". Mounting is
   * independent of having a non-empty selection so a user can dismount an
   * empty facet without re-mounting later.
   */
  mountedExtraFilters: Set<VulnerabilitiesExtraFilter>;
  onMountExtraFilter: (filter: VulnerabilitiesExtraFilter) => void;
  onUnmountExtraFilter: (filter: VulnerabilitiesExtraFilter) => void;
  /**
   * W9 #52 — column-picker catalog + visibility set. Parents own the state so
   * row-render code can decide which cells to draw. The picker delegates the
   * localStorage round-trip via `storageKey`.
   */
  columnsCatalog: ColumnsPickerColumn[];
  /** The column list waits on the priority switch; the menu entries are off until it is settled. */
  columnsDisabled?: boolean;
  visibleColumns: Set<string>;
  onVisibleColumnsChange: (next: Set<string>) => void;
  /** The segment strip's choice; `null` is "All". */
  segment: VulnSegment | null;
  onSegmentChange: (value: VulnSegment | null) => void;
  /**
   * Rows each segment keeps, from the list response. Omitted while it loads
   * and while a filter narrows the rows in the browser (the VEX filter), when
   * the server's counts would not describe the rows on screen.
   */
  segmentCounts?: VulnSegmentCounts;
  /** The KEV deadline filter (`?kev_due=1`), opened from the Overview tab. */
  kevDue: boolean;
  onKevDueChange: (value: boolean) => void;
  /** Clears every filter at once ("Clear all" under the bar). */
  onClearAll: () => void;
  /**
   * B5: download the currently filtered findings as CSV. The parent owns
   * this because the parent owns the filter state the export has to match.
   */
  onExportCsv: () => Promise<void>;
  className?: string;
}

/**
 * `VulnSeverity` options of the Severity dropdown.
 * Mirrors the parent's `VALID_SEVERITY` tuple so the inline MultiSelect lists
 * the same tokens that already round-trip through the URL.
 */
const VULN_SEVERITY_OPTIONS: VulnSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
];

/**
 * W9 #52 — license-category options for the optional license facet. Mirrors
 * Components/Vulnerabilities `VALID_LICENSE`.
 */
const LICENSE_CATEGORY_OPTIONS: LicenseCategoryName[] = [
  "forbidden",
  "conditional",
  "allowed",
  "unknown",
];

export function VulnerabilitiesToolbar({
  groupBy,
  onGroupByChange,
  search,
  onSearchChange,
  sort,
  onSortKeyChange,
  status,
  onStatusChange,
  minEpss,
  onMinEpssChange,
  reachable,
  onReachableChange,
  sla,
  onSlaChange,
  assignee,
  onAssigneeChange,
  vexSuppressedOnly,
  onVexSuppressedOnlyChange,
  projectId,
  projectName,
  projectRole = "developer",
  readOnly = false,
  severity,
  onSeverityChange,
  licenseCategory,
  onLicenseCategoryChange,
  mountedExtraFilters,
  onMountExtraFilter,
  onUnmountExtraFilter,
  columnsCatalog,
  columnsDisabled = false,
  visibleColumns,
  onVisibleColumnsChange,
  segment,
  onSegmentChange,
  segmentCounts,
  kevDue,
  onKevDueChange,
  onClearAll,
  onExportCsv,
  className,
}: VulnerabilitiesToolbarProps) {
  const { t, i18n } = useTranslation("project_detail");
  const locale = resolveLocale(i18n);
  // With priorities computed, the list has a Priority column whose tier this
  // sort does not follow, so its hint says so.
  const priorityOn = usePriorityEnabled();
  const prioritySortHint = priorityOn
    ? t("vulnerabilities.toolbar.sort_option_hint.priority_with_tier")
    : t("vulnerabilities.toolbar.sort_option_hint.priority");

  // The rarer filters live behind "Add filter" and keep the bar on one line.
  // A filter that holds a value stays visible even if it was never mounted
  // by hand, so a deep link shows the control it set.
  const availableExtraFilters: MoreFiltersMenuOption[] = [
    { id: "reachable", label: t("vulnerabilities.toolbar.reachable_label") },
    { id: "assignee", label: t("vulnerabilities.filter.assignee_label") },
    { id: "sla", label: t("vulnerabilities.toolbar.sla_label") },
    { id: "epss", label: t("vulnerabilities.filter.minEpss") },
    { id: "vex_suppressed", label: t("vulnerabilities.vex.filter_label") },
    {
      id: "license_category",
      label: t("extra_filters.license_category_label"),
    },
  ];
  const show_reachable =
    mountedExtraFilters.has("reachable") || reachable !== null;
  const show_assignee =
    mountedExtraFilters.has("assignee") || assignee !== null;
  const show_sla = mountedExtraFilters.has("sla") || sla !== null;
  const show_epss = mountedExtraFilters.has("epss") || minEpss !== null;
  const show_vex_suppressed =
    mountedExtraFilters.has("vex_suppressed") || vexSuppressedOnly;
  const show_license =
    mountedExtraFilters.has("license_category") || licenseCategory.length > 0;
  const activeFilterIds = new Set<string>();
  if (show_reachable) activeFilterIds.add("reachable");
  if (show_assignee) activeFilterIds.add("assignee");
  if (show_sla) activeFilterIds.add("sla");
  if (show_epss) activeFilterIds.add("epss");
  if (show_vex_suppressed) activeFilterIds.add("vex_suppressed");
  if (show_license) activeFilterIds.add("license_category");

  function clearExtraFilter(filterId: VulnerabilitiesExtraFilter) {
    if (filterId === "reachable") onReachableChange(null);
    if (filterId === "assignee") onAssigneeChange(null);
    if (filterId === "sla") onSlaChange(null);
    if (filterId === "epss") onMinEpssChange(null);
    if (filterId === "vex_suppressed") onVexSuppressedOnlyChange(false);
    if (filterId === "license_category") onLicenseCategoryChange([]);
    onUnmountExtraFilter(filterId);
  }

  function handleMoreFiltersSelect(filterId: string) {
    const id = filterId as VulnerabilitiesExtraFilter;
    // Picking an active filter again clears it and removes the control.
    if (activeFilterIds.has(id)) clearExtraFilter(id);
    else onMountExtraFilter(id);
  }

  /**
   * Parse a free-text EPSS threshold. Empty → null (filter off). Numbers are
   * clamped to [0, 1] so a typo can't send an out-of-range value to the wire.
   */
  function handleMinEpssInput(raw: string) {
    const trimmed = raw.trim();
    if (trimmed.length === 0) {
      onMinEpssChange(null);
      return;
    }
    const parsed = Number.parseFloat(trimmed);
    if (!Number.isFinite(parsed)) return;
    const clamped = Math.min(1, Math.max(0, parsed));
    onMinEpssChange(clamped);
  }

  // Every filter in force, in words, each removable on its own.
  const applied: AppliedFilter[] = [
    ...(kevDue
      ? [
          {
            id: "kev_due",
            label: t("vulnerabilities.applied.kev_due"),
            onRemove: () => onKevDueChange(false),
          },
        ]
      : []),
    ...status.map((value) => ({
      id: `status-${value}`,
      label: t("vulnerabilities.applied.status", {
        value: t(`vulnerabilities.status.${value}`),
      }),
      onRemove: () => onStatusChange(status.filter((s) => s !== value)),
    })),
    ...severity.map((value) => ({
      id: `severity-${value}`,
      label: t("vulnerabilities.applied.severity", {
        value: t(`severity.${value}`),
      }),
      onRemove: () => onSeverityChange(severity.filter((s) => s !== value)),
    })),
    ...licenseCategory.map((value) => ({
      id: `license_category-${value}`,
      label: t("vulnerabilities.applied.license_category", {
        value: t(`license_category.${value}`),
      }),
      onRemove: () => {
        const next = licenseCategory.filter((c) => c !== value);
        onLicenseCategoryChange(next);
        if (next.length === 0) onUnmountExtraFilter("license_category");
      },
    })),
    ...(reachable !== null
      ? [
          {
            id: "reachable",
            label: t("vulnerabilities.applied.reachable", {
              value: t(`vulnerabilities.toolbar.reachable_option.${reachable}`),
            }),
            onRemove: () => clearExtraFilter("reachable"),
          },
        ]
      : []),
    ...(sla !== null
      ? [
          {
            id: "sla",
            label: t("vulnerabilities.applied.sla", {
              value: t(`vulnerabilities.sla.state.${sla}`),
            }),
            onRemove: () => clearExtraFilter("sla"),
          },
        ]
      : []),
    ...(assignee !== null
      ? [
          {
            id: "assignee",
            label: t("vulnerabilities.applied.assignee", {
              value: t(`vulnerabilities.filter.assignee_${assignee}`),
            }),
            onRemove: () => clearExtraFilter("assignee"),
          },
        ]
      : []),
    ...(minEpss !== null
      ? [
          {
            id: "epss",
            label: t("vulnerabilities.applied.min_epss", {
              value: formatNumber(minEpss, locale),
            }),
            onRemove: () => clearExtraFilter("epss"),
          },
        ]
      : []),
    ...(vexSuppressedOnly
      ? [
          {
            id: "vex_suppressed",
            label: t("vulnerabilities.vex.filter_suppressed"),
            onRemove: () => clearExtraFilter("vex_suppressed"),
          },
        ]
      : []),
  ];

  const segmentOptions = [
    {
      value: "all" as const,
      label: t("vulnerabilities.segment.all"),
      count: segmentCounts?.all,
    },
    ...VULN_SEGMENT_VALUES.map((value) => ({
      value,
      label: t(`vulnerabilities.segment.${value}`),
      count: segmentCounts?.[value],
    })),
  ];

  return (
    <div
      className={cn(
        "flex flex-col gap-3 border-b bg-background px-6 py-3",
        className,
      )}
      data-testid="vulnerabilities-toolbar"
    >
      <div className="flex flex-wrap items-center gap-2">
        {groupBy === "flat" ? (
          <FilterChips<VulnSegment | "all">
            label={t("vulnerabilities.segment.label")}
            options={segmentOptions}
            value={segment ?? "all"}
            onChange={(next) => onSegmentChange(next === "all" ? null : next)}
            data-testid="vulnerabilities-segment"
          />
        ) : null}
        {/* The grouping switch stays in every mode: it is how the "By
            upgrade" view is left. */}
        <div className="ml-auto flex items-center gap-1.5">
          <span
            id="vulnerabilities-group-by-label"
            className="text-xs text-muted-foreground"
          >
            {t("vulnerabilities.group_by.label")}
          </span>
          <SegmentedControl
            size="small"
            aria-labelledby="vulnerabilities-group-by-label"
            data-testid="vulnerabilities-group-by"
            value={groupBy}
            onChange={onGroupByChange}
            options={GROUP_BY_OPTIONS.map((opt) => ({
              value: opt.value,
              label: t(`vulnerabilities.group_by.${opt.key}`),
              testId: `vulnerabilities-group-by-${opt.key}`,
            }))}
          />
        </div>
      </div>

      {groupBy === "flat" ? (
        <FilterBar
          label={t("vulnerabilities.toolbar.label")}
          data-testid="vulnerabilities-filter-bar"
          search={{
            value: search,
            onChange: onSearchChange,
            label: t("vulnerabilities.toolbar.search_label"),
            placeholder: t("vulnerabilities.toolbar.search_placeholder"),
            "data-testid": "vulnerabilities-search",
          }}
          filters={
            <>
              <FilterField
                label={t("vulnerabilities.toolbar.status_label")}
                htmlFor="vulnerabilities-status-filter"
              >
                <MultiSelect
                  id="vulnerabilities-status-filter"
                  testId="vulnerabilities-status-filter"
                  size="small"
                  className="w-32"
                  label={t("vulnerabilities.toolbar.status_label")}
                  options={STATUS_OPTIONS.map((opt) => ({
                    value: opt,
                    label: t(`vulnerabilities.status.${opt}`),
                  }))}
                  selected={status}
                  onChange={(next) => onStatusChange(next as VulnFindingStatus[])}
                />
              </FilterField>
              <FilterField
                label={t("extra_filters.severity_label")}
                htmlFor="vulnerabilities-severity-filter"
              >
                <MultiSelect
                  id="vulnerabilities-severity-filter"
                  testId="vulnerabilities-severity-filter"
                  size="small"
                  className="w-32"
                  label={t("extra_filters.severity_label")}
                  options={VULN_SEVERITY_OPTIONS.map((opt) => ({
                    value: opt,
                    label: t(`severity.${opt}`),
                  }))}
                  selected={severity}
                  onChange={(next) => onSeverityChange(next as VulnSeverity[])}
                />
              </FilterField>
              {/* The default "priority" ranking (KEV, then severity, then
                  EPSS) is not a column, so it needs this dropdown; the
                  column keys are listed too and stay in step with the
                  clickable headers. */}
              <FilterField
                label={t("vulnerabilities.toolbar.sort_label")}
                htmlFor="vulnerabilities-sort-select"
              >
                <Select
                  id="vulnerabilities-sort-select"
                  size="small"
                  value={sort}
                  onChange={(event) =>
                    onSortKeyChange(event.target.value as VulnerabilitySortKey)
                  }
                  data-testid="vulnerabilities-sort-select"
                  title={
                    sort === "priority"
                      ? prioritySortHint
                      : undefined
                  }
                >
                  {SORT_OPTIONS.map((opt) => (
                    <option
                      key={opt}
                      value={opt}
                      title={
                        opt === "priority"
                          ? prioritySortHint
                          : undefined
                      }
                    >
                      {t(SORT_OPTION_LABEL_KEY[opt])}
                    </option>
                  ))}
                </Select>
              </FilterField>

              {show_reachable ? (
                <FilterField
                  label={t("vulnerabilities.toolbar.reachable_label")}
                  htmlFor="vulnerabilities-reachable-filter"
                  hint={t("vulnerabilities.reachability.tooltip_filter")}
                >
                  <Select
                    id="vulnerabilities-reachable-filter"
                    size="small"
                    value={reachable ?? ""}
                    onChange={(event) =>
                      onReachableChange(
                        event.target.value === ""
                          ? null
                          : (event.target.value as ReachabilityFilter),
                      )
                    }
                    data-testid="vulnerabilities-reachable-filter"
                  >
                    <option value="">
                      {t("vulnerabilities.toolbar.reachable_any")}
                    </option>
                    {REACHABLE_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {t(`vulnerabilities.toolbar.reachable_option.${opt}`)}
                      </option>
                    ))}
                  </Select>
                </FilterField>
              ) : null}

              {/* ER28b ownership filter. Tokens, not a user picker: a
                  developer can only assign to themselves. The labels reuse
                  the badge's words. */}
              {show_assignee ? (
                <FilterField
                  label={t("vulnerabilities.filter.assignee_label")}
                  htmlFor="vulnerabilities-assignee-filter"
                >
                  <Select
                    id="vulnerabilities-assignee-filter"
                    size="small"
                    value={assignee ?? ""}
                    onChange={(event) =>
                      onAssigneeChange(
                        event.target.value === ""
                          ? null
                          : (event.target.value as AssigneeFilter),
                      )
                    }
                    data-testid="vulnerabilities-assignee-filter"
                  >
                    <option value="">{t("vulnerabilities.filter.assignee_all")}</option>
                    <option value="me">{t("vulnerabilities.filter.assignee_me")}</option>
                    <option value="unassigned">
                      {t("vulnerabilities.filter.assignee_unassigned")}
                    </option>
                    <option value="inactive">
                      {t("vulnerabilities.filter.assignee_inactive")}
                    </option>
                  </Select>
                </FilterField>
              ) : null}

              {show_sla ? (
                <FilterField
                  label={t("vulnerabilities.toolbar.sla_label")}
                  htmlFor="vulnerabilities-sla-filter"
                  hint={t("vulnerabilities.sla.tooltip_filter")}
                >
                  <Select
                    id="vulnerabilities-sla-filter"
                    size="small"
                    value={sla ?? ""}
                    onChange={(event) =>
                      onSlaChange(
                        event.target.value === ""
                          ? null
                          : (event.target.value as SlaFilter),
                      )
                    }
                    data-testid="vulnerabilities-sla-filter"
                  >
                    <option value="">{t("vulnerabilities.toolbar.sla_any")}</option>
                    {SLA_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {t(`vulnerabilities.sla.state.${opt}`)}
                      </option>
                    ))}
                  </Select>
                </FilterField>
              ) : null}

              {show_epss ? (
                <FilterField
                  label={t("vulnerabilities.filter.minEpss")}
                  htmlFor="vulnerabilities-min-epss"
                  hint={t("vulnerabilities.epss.tooltip")}
                >
                  <Input
                    id="vulnerabilities-min-epss"
                    type="number"
                    size="small"
                    inputMode="decimal"
                    min={0}
                    max={1}
                    step={0.01}
                    value={minEpss ?? ""}
                    onChange={(event) => handleMinEpssInput(event.target.value)}
                    placeholder={t("vulnerabilities.filter.minEpssPlaceholder")}
                    data-testid="vulnerabilities-min-epss"
                    className="w-24 font-mono tabular-nums"
                    aria-describedby="vulnerabilities-min-epss-hint"
                  />
                  {minEpss != null ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      onClick={() => onMinEpssChange(null)}
                      data-testid="vulnerabilities-min-epss-clear"
                    >
                      {t("vulnerabilities.filter.minEpssClear")}
                    </Button>
                  ) : null}
                  <span id="vulnerabilities-min-epss-hint" className="sr-only">
                    {t("vulnerabilities.filter.minEpssHint")}
                  </span>
                </FilterField>
              ) : null}

              {show_vex_suppressed ? (
                <label className="flex h-7 items-center gap-2 text-xs text-foreground">
                  <Checkbox
                    checked={vexSuppressedOnly}
                    onChange={(event) =>
                      onVexSuppressedOnlyChange(event.target.checked)
                    }
                    data-testid="vulnerabilities-vex-suppressed-filter"
                  />
                  <span>{t("vulnerabilities.vex.filter_suppressed")}</span>
                </label>
              ) : null}

              {show_license ? (
                <FilterField
                  label={t("extra_filters.license_category_label")}
                  htmlFor="vulnerabilities-license-category-filter"
                  data-testid="vulnerabilities-license-category-facet"
                >
                  <MultiSelect
                    id="vulnerabilities-license-category-filter"
                    testId="vulnerabilities-license-category-filter"
                    size="small"
                    className="w-32"
                    label={t("extra_filters.license_category_label")}
                    options={LICENSE_CATEGORY_OPTIONS.map((opt) => ({
                      value: opt,
                      label: t(`license_category.${opt}`),
                    }))}
                    selected={licenseCategory}
                    onChange={(next) =>
                      onLicenseCategoryChange(next as LicenseCategoryName[])
                    }
                  />
                </FilterField>
              ) : null}

              <MoreFiltersMenu
                availableFilters={availableExtraFilters}
                activeFilterIds={activeFilterIds}
                onSelect={handleMoreFiltersSelect}
                testId="vulnerabilities-more-filters-trigger"
                disabled={readOnly}
              />
            </>
          }
          view={{
            columns: columnsCatalog,
            visibleColumns,
            onColumnsChange: onVisibleColumnsChange,
            columnsDisabled,
          }}
          exportAction={
            <>
              <ExportCsvButton
                onExport={() => onExportCsv()}
                namespace="project_detail"
                tooLargeExtension="vulnerabilities_export_too_large"
                tooLargeMessageKey="export.too_large.vulnerabilities"
                // The VEX filter narrows rows in the browser, not on the
                // server, so the file would carry findings the screen is
                // hiding; refuse rather than ship a file that misdescribes
                // itself.
                disabled={vexSuppressedOnly}
                disabledReason={t("export.unavailable_vex_filter")}
                data-testid="vulnerabilities-export-csv"
              />
              <VexMenu
                projectId={projectId}
                projectName={projectName}
                projectRole={projectRole}
                readOnly={readOnly}
              />
            </>
          }
          applied={applied}
          onClearAll={onClearAll}
        />
      ) : null}
    </div>
  );
}
