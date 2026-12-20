// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import { ActionList, ActionMenu } from "@primer/react";
import type { ReactNode } from "react";
import { useTranslation } from "react-i18next";

import type { ColumnsPickerColumn } from "@/components/filters/ColumnsPicker";
import { ExportCsvButton } from "@/components/ExportCsvButton";
import type { AppliedFilter } from "@/components/primer/AppliedFilterChips";
import { FilterBar } from "@/components/primer/FilterBar";
import { FilterField } from "@/components/primer/FilterField";
import { MultiSelect } from "@/components/primer/multi-select";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import type {
  ComponentSeverity,
  DependencyScopeFilter,
  LicenseCategoryName,
} from "@/features/projects/api/projectDetailApi";
import { cn } from "@/lib/utils";

/**
 * Severity option set for the Components tab. Mirrors the parent's
 * `VALID_SEVERITY` tuple so URL-driven values stay round-trip stable.
 */
const COMPONENT_SEVERITY_OPTIONS: ComponentSeverity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none",
];

/**
 * W9 #52 — license-category options. Same shape as Vulnerabilities.
 */
const COMPONENT_LICENSE_CATEGORY_OPTIONS: LicenseCategoryName[] = [
  "forbidden",
  "conditional",
  "allowed",
  "unknown",
];

/**
 * ComponentsToolbar: the controls above the component list, in the design
 * system's filter bar pattern (principle 12, BomLens Components): the search;
 * Dependency, Usage, Severity, License and Show only as labelled controls on
 * one baseline; the View menu (row height and columns), Export and the
 * Table / Graph switch at the right; the filters in force as removable chips
 * under the row. Sorting stays on the column headers.
 */

/**
 * W2 #31 — commercial-SCA-style "Usage" facet options. Mirrors the backend's accepted
 * values for ``?dependency_scope=``; ``unspecified`` selects the NULL-scope
 * bucket (cdxgen often produces no scope on edges).
 */
export const USAGE_OPTIONS: DependencyScopeFilter[] = [
  "required",
  "optional",
  "unspecified",
];

/**
 * W2 #31 — Dependency-type segmented control values. ``null`` means "All"
 * (no `?direct=` on the wire), ``true`` keeps only direct, ``false`` only
 * transitive (and the depth-null bucket).
 */
const DEPENDENCY_TYPE_OPTIONS: { value: boolean | null; key: string }[] = [
  { value: null, key: "all" },
  { value: true, key: "direct" },
  { value: false, key: "transitive" },
];


export interface ComponentsToolbarProps {
  search: string;
  onSearchChange: (value: string) => void;
  /** Dependency-type 3-state (null/true/false). */
  direct: boolean | null;
  onDirectChange: (value: boolean | null) => void;
  /** commercial-SCA-style "Usage" multi-select. */
  dependencyScope: DependencyScopeFilter[];
  onDependencyScopeChange: (value: DependencyScopeFilter[]) => void;
  /** Phase M — EOL-only toggle (`?eol=true` when on; off = no opinion). */
  eolOnly: boolean;
  onEolOnlyChange: (value: boolean) => void;
  /**
   * Version-currency-only toggle (sibling of `eolOnly`). `?outdated=true` when
   * on; off = no opinion (`?outdated=false` is never emitted from here).
   */
  outdatedOnly: boolean;
  onOutdatedOnlyChange: (value: boolean) => void;
  /**
   * #26 — known-malicious-only toggle (`?malicious=true` when on; off = no
   * opinion). Same boolean shape as the EOL/currency pills, different axis:
   * a flagged package is an attack in the build, not a maintenance backlog
   * item.
   */
  maliciousOnly: boolean;
  onMaliciousOnlyChange: (value: boolean) => void;
  severity: ComponentSeverity[];
  onSeverityChange: (value: ComponentSeverity[]) => void;
  licenseCategory: LicenseCategoryName[];
  onLicenseCategoryChange: (value: LicenseCategoryName[]) => void;
  /**
   * W9 #52 — column-picker catalog + visibility. Parents own the state so
   * row code can gate cell rendering on it.
   */
  columnsCatalog: ColumnsPickerColumn[];
  visibleColumns: Set<string>;
  onVisibleColumnsChange: (next: Set<string>) => void;
  /** Clears every filter at once ("Clear all" under the bar). */
  onClearAll: () => void;
  /**
   * B5: download the currently filtered components as CSV. The parent owns
   * this because the parent owns the filter state the export has to match.
   */
  onExportCsv: () => Promise<void>;
  /**
   * The Table / Graph switch. The parent owns the view state; the toolbar
   * only gives it a place at the end of the row, beside Columns and Export,
   * so the filter area stays one line instead of gaining a strip of its own.
   */
  viewToggle?: ReactNode;
  className?: string;
}

export function ComponentsToolbar({
  search,
  onSearchChange,
  direct,
  onDirectChange,
  dependencyScope,
  onDependencyScopeChange,
  eolOnly,
  onEolOnlyChange,
  outdatedOnly,
  maliciousOnly,
  onMaliciousOnlyChange,
  onOutdatedOnlyChange,
  severity,
  onSeverityChange,
  licenseCategory,
  onLicenseCategoryChange,
  columnsCatalog,
  visibleColumns,
  onVisibleColumnsChange,
  onClearAll,
  onExportCsv,
  viewToggle,
  className,
}: ComponentsToolbarProps) {
  const { t } = useTranslation("project_detail");

  const showOnly: ShowOnlyOption[] = [
    {
      key: "malicious",
      active: maliciousOnly,
      onChange: onMaliciousOnlyChange,
      testId: "components-malicious-filter",
    },
    {
      key: "eol",
      active: eolOnly,
      onChange: onEolOnlyChange,
      testId: "components-eol-filter",
    },
    {
      key: "outdated",
      active: outdatedOnly,
      onChange: onOutdatedOnlyChange,
      testId: "components-outdated-filter",
    },
  ];

  // The filters in force, in words, each removable on its own.
  const applied: AppliedFilter[] = [
    ...(direct !== null
      ? [
          {
            id: "direct",
            label: t("components.toolbar.applied.dependency", {
              value: t(
                `components.toolbar.dependency_type.${direct ? "direct" : "transitive"}`,
              ),
            }),
            onRemove: () => onDirectChange(null),
          },
        ]
      : []),
    ...dependencyScope.map((value) => ({
      id: `usage-${value}`,
      label: t("components.toolbar.applied.usage", {
        value: t(`components.toolbar.usage.${value}`),
      }),
      onRemove: () =>
        onDependencyScopeChange(dependencyScope.filter((v) => v !== value)),
    })),
    ...severity.map((value) => ({
      id: `severity-${value}`,
      label: t("components.toolbar.applied.severity", {
        value: t(`severity.${value}`),
      }),
      onRemove: () => onSeverityChange(severity.filter((v) => v !== value)),
    })),
    ...licenseCategory.map((value) => ({
      id: `license_category-${value}`,
      label: t("components.toolbar.applied.license", {
        value: t(`license_category.${value}`),
      }),
      onRemove: () =>
        onLicenseCategoryChange(licenseCategory.filter((v) => v !== value)),
    })),
    ...showOnly
      .filter((option) => option.active)
      .map((option) => ({
        id: option.key,
        label: t(`components.toolbar.show_only.${option.key}`),
        onRemove: () => option.onChange(false),
      })),
  ];

  // "Excluded" only where the server has it on, or where a shared link already
  // selected it, so the choice can still be seen and removed.
  const features = useDeploymentFeatures();
  const usageOptions =
    features.dependency_scope_excluded || dependencyScope.includes("excluded")
      ? [...USAGE_OPTIONS, "excluded" as const]
      : USAGE_OPTIONS;

  return (
    <div
      className={cn("border-b bg-background px-6 py-3", className)}
      data-testid="components-toolbar"
    >
      <FilterBar
        label={t("components.toolbar.label")}
        data-testid="components-filter-bar"
        search={{
          value: search,
          onChange: onSearchChange,
          label: t("components.toolbar.search_label"),
          placeholder: t("components.toolbar.search_placeholder"),
          "data-testid": "components-search",
        }}
        filters={
          <>
            <div
              className="flex items-center gap-1.5"
              data-testid="components-dependency-type-filter"
            >
              <span
                id="components-dependency-type-label"
                className="whitespace-nowrap text-xs text-muted-foreground"
              >
                {t("components.toolbar.dependency_type_label")}
              </span>
              <SegmentedControl
                size="small"
                aria-labelledby="components-dependency-type-label"
                value={direct}
                onChange={onDirectChange}
                options={DEPENDENCY_TYPE_OPTIONS.map((opt) => ({
                  value: opt.value,
                  label: t(`components.toolbar.dependency_type.${opt.key}`),
                  testId: `components-dependency-type-${opt.key}`,
                }))}
              />
            </div>

            <FilterField
              label={t("components.toolbar.usage_label")}
              htmlFor="components-usage-filter"
            >
              <MultiSelect
                id="components-usage-filter"
                testId="components-usage-filter"
                size="small"
                className="w-28"
                label={t("components.toolbar.usage_label")}
                options={usageOptions.map((opt) => ({
                  value: opt,
                  label: t(`components.toolbar.usage.${opt}`),
                }))}
                selected={dependencyScope}
                onChange={(next) =>
                  onDependencyScopeChange(next as DependencyScopeFilter[])
                }
              />
            </FilterField>

            <FilterField
              label={t("extra_filters.severity_label")}
              htmlFor="components-severity-filter"
            >
              <MultiSelect
                id="components-severity-filter"
                testId="components-severity-filter"
                size="small"
                className="w-28"
                label={t("extra_filters.severity_label")}
                options={COMPONENT_SEVERITY_OPTIONS.map((opt) => ({
                  value: opt,
                  label: t(`severity.${opt}`),
                }))}
                selected={severity}
                onChange={(next) => onSeverityChange(next as ComponentSeverity[])}
              />
            </FilterField>

            <FilterField
              label={t("extra_filters.license_category_label")}
              htmlFor="components-license-category-filter"
            >
              <MultiSelect
                id="components-license-category-filter"
                testId="components-license-category-filter"
                size="small"
                className="w-28"
                label={t("extra_filters.license_category_label")}
                options={COMPONENT_LICENSE_CATEGORY_OPTIONS.map((opt) => ({
                  value: opt,
                  label: t(`license_category.${opt}`),
                }))}
                selected={licenseCategory}
                onChange={(next) =>
                  onLicenseCategoryChange(next as LicenseCategoryName[])
                }
              />
            </FilterField>

            {/* #26, Phase M and the currency axis: three "only" filters in
                one menu. Each stays its own URL flag (`?malicious=true`,
                `?eol=true`, `?outdated=true`), so links from the Overview
                banners still land filtered; "off" is no opinion and never
                emits `=false`. */}
            <ShowOnlyMenu options={showOnly} />
          </>
        }
        view={{
          columns: columnsCatalog,
          visibleColumns,
          onColumnsChange: onVisibleColumnsChange,
        }}
        exportAction={
          <>
            <ExportCsvButton
              onExport={() => onExportCsv()}
              namespace="project_detail"
              tooLargeExtension="components_export_too_large"
              tooLargeMessageKey="export.too_large.components"
              data-testid="components-export-csv"
            />
            {viewToggle}
          </>
        }
        applied={applied}
        onClearAll={onClearAll}
      />
    </div>
  );
}

interface ShowOnlyOption {
  key: "malicious" | "eol" | "outdated";
  active: boolean;
  onChange: (value: boolean) => void;
  testId: string;
}

/**
 * The "Show only" menu: independent on/off narrowing flags behind one
 * trigger. They used to be three pills, which with the rest of the row did
 * not fit one line at 1440 px. Each option keeps the test id its pill had
 * and reports its state as `aria-checked` (Primer drops other data
 * attributes on menu items). Like every other control in the bar it has a
 * visible label to its left; the trigger says what is on ("All" or "2
 * selected"), in its text and in `data-active-count` / `data-active-keys`,
 * so the state is visible while the menu is closed.
 */
function ShowOnlyMenu({ options }: { options: ShowOnlyOption[] }) {
  const { t } = useTranslation("project_detail");
  const active = options.filter((option) => option.active);
  return (
    <FilterField
      label={t("components.toolbar.show_only.label")}
      htmlFor="components-show-only-trigger"
    >
      <ActionMenu>
        <ActionMenu.Button
          id="components-show-only-trigger"
          size="small"
          data-testid="components-show-only-trigger"
          data-active-count={active.length}
          data-active-keys={active.map((option) => option.key).join(",")}
        >
          {active.length > 0
            ? t("common:multiselect.count_selected", { count: active.length })
            : t("common:multiselect.all")}
        </ActionMenu.Button>
        <ActionMenu.Overlay width="small">
          <ActionList selectionVariant="multiple">
            {options.map((option) => (
              <ActionList.Item
                key={option.key}
                selected={option.active}
                // Keep the menu open so several can be toggled in one visit.
                onSelect={(event) => {
                  event.preventDefault();
                  option.onChange(!option.active);
                }}
                data-testid={option.testId}
              >
                {t(`components.toolbar.show_only.${option.key}`)}
              </ActionList.Item>
            ))}
          </ActionList>
        </ActionMenu.Overlay>
      </ActionMenu>
    </FilterField>
  );
}
