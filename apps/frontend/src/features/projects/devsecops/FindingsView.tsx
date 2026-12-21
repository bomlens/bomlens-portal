// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import {
  ChevronDownIcon,
  ChevronRightIcon,
  PersonIcon,
} from "@primer/octicons-react";
import { useId, useMemo, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useSearchParams } from "react-router-dom";
import { Virtuoso } from "react-virtuoso";

import { MoreFiltersMenu } from "@/components/filters/MoreFiltersMenu";
import RelativeTime from "@/components/RelativeTime";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { FilterField } from "@/components/primer/FilterField";
import { MultiSelect } from "@/components/primer/multi-select";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { VIRTUOSO_TABLE_BODY } from "@/components/primer/virtuoso-table-body";
import { PriorityCell, PriorityDetails } from "@/features/priority/Priority";
import {
  PRIORITY_REASON_CODES,
  PRIORITY_TIERS,
  type PriorityReasonCode,
  type PriorityTier,
} from "@/features/priority/priorityVocabulary";
import { usePriorityEnabled } from "@/features/priority/usePriorityEnabled";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";
import { VulnerabilityStatusBadge } from "@/features/projects/components/VulnerabilityStatusBadge";
import type { ProjectVerdictCutover } from "@/lib/projectsApi";

import { BaselineKeyBanner } from "./BaselineKeyBanner";
import { ExceptionDrawer } from "./ExceptionDrawer";
import { ExceptionsPanel } from "./ExceptionsPanel";
import { EXCEPTION_PARAM, EXCEPTIONS_PARAM } from "./exceptionsApi";
import { FindingDrawer } from "./FindingDrawer";
import { findingErrorMessage } from "./findingErrors";
import { FindingPackageDetails } from "./FindingPackageDetails";
import {
  FINDING_PARAM,
  isFindingsDisabled,
  useFindings,
  type FindingFilters,
  type FindingsAvailability,
  type SecurityFindingItem,
  type SecurityFindingPage,
} from "./findingsApi";
import { FindingsBulkBar } from "./FindingsBulkBar";
import { HOLDS_PARAM } from "./holdsApi";
import { HoldsPanel } from "./HoldsPanel";
import {
  filtersFromAddress,
  GATE_CHECK_PARAM,
  GATE_SEVERITY_PARAM,
} from "./gateFilter";
import {
  FINDING_SEVERITIES,
  FINDING_SORTS,
  OBSERVED_BY_VALUES,
  PRIORITY_SORT_STATUSES,
  STATUS_FILTER_VALUES,
  type FindingSeverity,
  type FindingSort,
  type FindingStatusFilter,
  type ObservedBy,
} from "./findingsVocabulary";
import { isPackageFinding, verdictBesideStatus } from "./findingVerdict";
import { CHECK_TYPES, type CheckType } from "./vocabulary";

/**
 * The "Findings" sub view of the DevSecOps tab (D2-4, unit 2a-14a).
 *
 * The list holds the findings baseline runs have seen; the findings only
 * pull request and other non-baseline runs reported sit in their own section
 * below it, outside the workflow. SCA and container findings of the secondary
 * source are folded away, and a banner says how many and offers to show them.
 *
 * Unit 2a-14b adds the held resolutions panel, scan target retirement and a
 * banner for checks no baseline key can resolve. Unit 2a-14c adds finding
 * exceptions: the `excepted` filter and badge, the exception panel, the
 * request form in the finding drawer and the exception drawer
 * (`?exception=<id>`).
 *
 * Unit 2b-16 lists the SCA and container findings of the portal's own scans
 * here once a check's verdicts moved to the findings layer: a source column
 * and filter tell them from uploads, a package row expands to its versions,
 * its two states and a link to the Vulnerabilities tab, and a notice says
 * where a check's portal findings are while its verdicts have not moved.
 */
export function FindingsView({
  projectId,
  canWrite,
  canManage,
  isSuperAdmin,
  availability,
  groupId,
  archived = false,
  currentUserId,
  verdictCutover = null,
}: {
  projectId: string;
  canWrite: boolean;
  /** Group Admin or super admin: decides holds and retires scan targets. */
  canManage: boolean;
  isSuperAdmin: boolean;
  /** What `/v1/about` said; the list is asked only when it may answer. */
  availability: FindingsAvailability;
  /** The project's group: its Group Admins decide exceptions. */
  groupId: string | null;
  /** An archived project takes no new exception request. */
  archived?: boolean;
  currentUserId: string | null;
  /** Where each package check's verdicts live (`verdict_cutover` of the project). */
  verdictCutover?: ProjectVerdictCutover[] | null;
}) {
  const { t } = useTranslation("devsecops");
  const [params, setParams] = useSearchParams();
  const [filters, setFilters] = useState<FindingFilters>(() =>
    filtersFromAddress(params),
  );
  // Whether the status filter in force is the one the priority sort set.
  const [statusFromSort, setStatusFromSort] = useState(false);
  const priorityOn = usePriorityEnabled();
  const [selected, setSelected] = useState<Map<string, SecurityFindingItem>>(
    () => new Map(),
  );
  const [prOpen, setPrOpen] = useState(false);
  const askable = availability === "on" || availability === "unknown";
  const findings = useFindings(projectId, filters, askable);
  const openId = params.get(FINDING_PARAM);
  const exceptionId = params.get(EXCEPTION_PARAM);

  function setOpen(id: string | null) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (id) merged.set(FINDING_PARAM, id);
        else merged.delete(FINDING_PARAM);
        return merged;
      },
      { replace: false },
    );
  }

  /** Open an exception's drawer; a finding's drawer closes. */
  function showException(id: string | null) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (id) merged.set(EXCEPTION_PARAM, id);
        else merged.delete(EXCEPTION_PARAM);
        merged.delete(FINDING_PARAM);
        return merged;
      },
      { replace: false },
    );
  }

  /** From an exception of one finding back to its finding. */
  function showFinding(id: string) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        merged.delete(EXCEPTION_PARAM);
        merged.set(FINDING_PARAM, id);
        return merged;
      },
      { replace: false },
    );
  }

  /** Show a check's holds; from the drawer, which closes. */
  function showHolds(check: CheckType) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        merged.set(HOLDS_PARAM, check);
        merged.delete(FINDING_PARAM);
        return merged;
      },
      { replace: false },
    );
  }

  function openCi() {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        merged.set("view", "ci");
        merged.delete(FINDING_PARAM);
        merged.delete(HOLDS_PARAM);
        merged.delete(EXCEPTIONS_PARAM);
        merged.delete(EXCEPTION_PARAM);
        return merged;
      },
      { replace: false },
    );
  }

  function update(patch: Partial<FindingFilters>) {
    let next = { ...filters, ...patch };
    let fromSort = statusFromSort && patch.status === undefined;
    if (patch.sort === "priority" && next.status.length === 0) {
      next = { ...next, status: [...PRIORITY_SORT_STATUSES] };
      fromSort = true;
    } else if (patch.sort !== undefined && patch.sort !== "priority" && fromSort) {
      next = { ...next, status: [] };
      fromSort = false;
    }
    setFilters(next);
    if (params.has(GATE_CHECK_PARAM)) {
      setParams(
        (prev) => {
          const merged = new URLSearchParams(prev);
          merged.delete(GATE_CHECK_PARAM);
          merged.delete(GATE_SEVERITY_PARAM);
          return merged;
        },
        { replace: true },
      );
    }
    setStatusFromSort(fromSort);
    setSelected(new Map());
  }

  // The switch can turn off under a view that sorts or filters by priority
  // (`/v1/about` is read again). Adjusted while rendering, so no request goes
  // out with parameters the server no longer takes.
  if (
    !priorityOn &&
    (filters.sort === "priority" ||
      filters.priority_tier.length > 0 ||
      filters.priority_reason.length > 0)
  ) {
    update({
      ...(filters.sort === "priority" ? { sort: "severity" as const } : {}),
      priority_tier: [],
      priority_reason: [],
    });
  }

  const firstPage = findings.data?.pages[0];

  if (availability === "pending") {
    return (
      <div className="space-y-2" aria-busy="true" data-testid="findings-pending">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }
  if (
    availability === "off" ||
    (findings.isError && isFindingsDisabled(findings.error))
  ) {
    return (
      <Notice data-testid="findings-unavailable">
        <span className="block font-semibold">
          {t("findings.unavailable.title")}
        </span>
        <span className="block">{t("findings.unavailable.text")}</span>
      </Notice>
    );
  }

  return (
    <div className="space-y-4" data-testid="devsecops-findings">
      <p className="text-xs text-muted-foreground">{t("findings.intro")}</p>
      {firstPage ? (
        <BaselineKeyBanner
          checks={firstPage.baseline_key_missing_check_types}
          canManage={canManage}
          onOpenCi={openCi}
        />
      ) : null}
      {firstPage ? (
        <PortalFindingsElsewhere
          projectId={projectId}
          page={firstPage}
          verdictCutover={verdictCutover}
        />
      ) : null}
      {firstPage ? (
        <SecondaryBanner
          page={firstPage}
          shown={filters.include_secondary}
          onToggle={() =>
            update({ include_secondary: !filters.include_secondary })
          }
        />
      ) : null}
      <HoldsPanel
        projectId={projectId}
        canDecide={canManage}
        isSuperAdmin={isSuperAdmin}
        defaultCheck={
          firstPage?.items.find((item) => item.held)?.check_type ??
          CHECK_TYPES[0]
        }
      />
      <ExceptionsPanel
        projectId={projectId}
        groupId={groupId}
        currentUserId={currentUserId}
        canRequest={canManage && !archived}
        onOpen={showException}
      />
      <Filters filters={filters} priorityOn={priorityOn} onChange={update} />
      {canWrite ? (
        <FindingsBulkBar
          projectId={projectId}
          selected={[...selected.values()]}
          onClear={() => setSelected(new Map())}
        />
      ) : null}
      <FindingsTable
        projectId={projectId}
        query={findings}
        showPriority={priorityOn}
        label={t("findings.table.caption")}
        testId="findings-table"
        emptyKey={
          filtersAreDefault(filters)
            ? "findings.empty.none"
            : "findings.empty.filtered"
        }
        selection={
          canWrite
            ? {
                selected,
                onToggle: (item) =>
                  setSelected((prev) => {
                    const next = new Map(prev);
                    if (next.has(item.id)) next.delete(item.id);
                    else next.set(item.id, item);
                    return next;
                  }),
                onToggleAll: (items) =>
                  setSelected((prev) =>
                    items.every((item) => prev.has(item.id))
                      ? new Map()
                      : new Map(items.map((item) => [item.id, item])),
                  ),
              }
            : null
        }
        onOpen={setOpen}
      />
      <section
        className="rounded-md border bg-card"
        data-testid="findings-pr-only"
      >
        <button
          type="button"
          className="flex w-full items-center gap-2 px-4 py-2 text-left text-sm font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          aria-expanded={prOpen}
          onClick={() => setPrOpen((open) => !open)}
          data-testid="findings-pr-only-toggle"
        >
          {prOpen ? (
            <ChevronDownIcon size={16} />
          ) : (
            <ChevronRightIcon size={16} />
          )}
          {t("findings.pr_only.title")}
        </button>
        {prOpen ? (
          <div className="space-y-2 px-4 pb-4">
            <p className="text-xs text-muted-foreground">
              {t("findings.pr_only.text")}
            </p>
            <PrOnlyList
              projectId={projectId}
              filters={filters}
              showPriority={priorityOn}
              onOpen={setOpen}
            />
          </div>
        ) : null}
      </section>
      <FindingDrawer
        projectId={projectId}
        findingId={openId}
        canWrite={canWrite}
        canManage={canManage}
        groupId={groupId}
        archived={archived}
        currentUserId={currentUserId}
        onShowHolds={showHolds}
        onShowException={showException}
        onClose={() => setOpen(null)}
      />
      <ExceptionDrawer
        owner={{ kind: "project", id: projectId }}
        exceptionId={exceptionId}
        canManage={canManage}
        canWrite={canWrite}
        currentUserId={currentUserId}
        onOpenFinding={showFinding}
        onClose={() => showException(null)}
      />
    </div>
  );
}

function filtersAreDefault(filters: FindingFilters): boolean {
  return (
    filters.check_type.length === 0 &&
    filters.status.length === 0 &&
    filters.severity.length === 0 &&
    filters.source.length === 0 &&
    filters.assignee === null &&
    filters.excepted === null &&
    filters.priority_tier.length === 0 &&
    filters.priority_reason.length === 0
  );
}

function PrOnlyList({
  projectId,
  filters,
  showPriority,
  onOpen,
}: {
  projectId: string;
  filters: FindingFilters;
  showPriority: boolean;
  onOpen: (id: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  // The status filter does not apply: these findings have no status.
  const query = useFindings(projectId, {
    ...filters,
    status: [],
    pr_only: true,
  });
  return (
    <FindingsTable
      projectId={projectId}
      query={query}
      showPriority={showPriority}
      label={t("findings.pr_only.title")}
      testId="findings-pr-only-table"
      emptyKey="findings.pr_only.empty"
      selection={null}
      onOpen={onOpen}
    />
  );
}

/**
 * A package check whose portal findings are not on this list yet: its source
 * in effect is the portal's own scan, but its verdicts have not moved to the
 * findings layer, so the API keeps those findings on the Vulnerabilities tab
 * (unit 2b-11). Without the note the check would look as if the portal found
 * nothing.
 */
function PortalFindingsElsewhere({
  projectId,
  page,
  verdictCutover,
}: {
  projectId: string;
  page: SecurityFindingPage;
  verdictCutover: ProjectVerdictCutover[] | null;
}) {
  const { t } = useTranslation("devsecops");
  const waiting = page.baseline_sources
    .filter((source) => source.baseline_source === "self_scan")
    .map((source) => source.check_type)
    .filter((check) =>
      (verdictCutover ?? []).some(
        (entry) => entry.check_type === check && entry.state !== "cut_over",
      ),
    );
  if (waiting.length === 0) return null;
  return (
    <Notice
      data-testid="findings-portal-elsewhere"
      data-checks={waiting.join(",")}
    >
      <span className="block">
        {t("findings.portal_elsewhere.text", {
          checks: waiting.map((check) => t(`check.${check}`)).join(", "),
        })}
      </span>
      <Link
        to={`/projects/${projectId}?tab=vulnerabilities`}
        className="text-sm text-brand hover:underline focus-visible:underline focus-visible:outline-none"
        data-testid="findings-portal-elsewhere-link"
      >
        {t("findings.portal_elsewhere.link")}
      </Link>
    </Notice>
  );
}

function SecondaryBanner({
  page,
  shown,
  onToggle,
}: {
  page: SecurityFindingPage;
  shown: boolean;
  onToggle: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const folded = page.baseline_sources.filter(
    (source) =>
      source.baseline_source === "self_scan" && source.secondary_total > 0,
  );
  if (folded.length === 0) return null;
  const total = folded.reduce((sum, source) => sum + source.secondary_total, 0);
  return (
    <Notice data-testid="findings-secondary-banner" data-total={total}>
      <span className="block">
        {t("findings.secondary.text", {
          count: total,
          checks: folded
            .map((source) => t(`check.${source.check_type}`))
            .join(", "),
        })}
      </span>
      <Button
        type="button"
        size="sm"
        variant="link"
        onClick={onToggle}
        aria-pressed={shown}
        data-testid="findings-secondary-toggle"
      >
        {shown ? t("findings.secondary.hide") : t("findings.secondary.show")}
      </Button>
    </Notice>
  );
}

type SecondaryFilter = "source" | "assignee" | "excepted" | "reason";

/**
 * One row of the filters used most; the rest sit behind "Add filter" and
 * appear in the same row once chosen or holding a value.
 */
function Filters({
  filters,
  priorityOn,
  onChange,
}: {
  filters: FindingFilters;
  priorityOn: boolean;
  onChange: (patch: Partial<FindingFilters>) => void;
}) {
  const { t } = useTranslation(["devsecops", "priority"]);
  const id = useId();
  const [mounted, setMounted] = useState<ReadonlySet<SecondaryFilter>>(
    () => new Set(),
  );
  const holds: Record<SecondaryFilter, boolean> = {
    source: filters.source.length > 0,
    assignee: filters.assignee !== null,
    excepted: filters.excepted !== null,
    reason: filters.priority_reason.length > 0,
  };
  const offered: Array<{ id: SecondaryFilter; label: string }> = [
    { id: "source", label: t("findings.filters.source") },
    { id: "assignee", label: t("findings.filters.assignee") },
    { id: "excepted", label: t("findings.filters.excepted") },
    ...(priorityOn
      ? [{ id: "reason" as const, label: t("priority:filter.reason") }]
      : []),
  ];
  const shown = new Set<string>(
    offered
      .filter((option) => mounted.has(option.id) || holds[option.id])
      .map((option) => option.id),
  );

  function toggleSecondary(value: string) {
    const key = value as SecondaryFilter;
    const next = new Set(mounted);
    if (shown.has(key)) {
      next.delete(key);
      // Removing a filter drops its value too, or it would stay in force.
      if (holds[key]) {
        const cleared: Record<SecondaryFilter, Partial<FindingFilters>> = {
          source: { source: [] },
          assignee: { assignee: null },
          excepted: { excepted: null },
          reason: { priority_reason: [] },
        };
        onChange(cleared[key]);
      }
    } else {
      next.add(key);
    }
    setMounted(next);
  }

  const sorts = FINDING_SORTS.filter(
    (value) => value !== "priority" || priorityOn,
  );
  return (
    <div
      className="flex flex-wrap items-center gap-2"
      role="group"
      aria-label={t("findings.filters.label")}
      data-testid="findings-filters"
    >
      <FilterField label={t("findings.filters.check")} htmlFor={`${id}-check`}>
        <MultiSelect
          id={`${id}-check`}
          size="small"
          label={t("findings.filters.check")}
          testId="findings-filter-check"
          options={CHECK_TYPES.map((value) => ({
            value,
            label: t(`check.${value}`),
          }))}
          selected={filters.check_type}
          onChange={(next) => onChange({ check_type: next as CheckType[] })}
        />
      </FilterField>
      <FilterField label={t("findings.filters.status")} htmlFor={`${id}-status`}>
        <MultiSelect
          id={`${id}-status`}
          size="small"
          label={t("findings.filters.status")}
          testId="findings-filter-status"
          options={STATUS_FILTER_VALUES.map((value) => ({
            value,
            label:
              value === "none"
                ? t("findings.status_none")
                : t(`project_detail:vulnerabilities.status.${value}`),
          }))}
          selected={filters.status}
          onChange={(next) =>
            onChange({ status: next as FindingStatusFilter[] })
          }
        />
      </FilterField>
      <FilterField
        label={t("findings.filters.severity")}
        htmlFor={`${id}-severity`}
      >
        <MultiSelect
          id={`${id}-severity`}
          size="small"
          label={t("findings.filters.severity")}
          testId="findings-filter-severity"
          options={FINDING_SEVERITIES.map((value) => ({
            value,
            label: t(`project_detail:severity.${value}`),
          }))}
          selected={filters.severity}
          onChange={(next) => onChange({ severity: next as FindingSeverity[] })}
        />
      </FilterField>
      {priorityOn ? (
        <FilterField label={t("priority:filter.tier")} htmlFor={`${id}-tier`}>
          <MultiSelect
            id={`${id}-tier`}
            size="small"
            label={t("priority:filter.tier")}
            testId="findings-filter-tier"
            options={PRIORITY_TIERS.map((value) => ({
              value,
              label: t(`priority:tier.${value}`),
            }))}
            selected={filters.priority_tier}
            onChange={(next) =>
              onChange({ priority_tier: next as PriorityTier[] })
            }
          />
        </FilterField>
      ) : null}
      <FilterField label={t("findings.filters.sort")} htmlFor={`${id}-sort`}>
        <Select
          id={`${id}-sort`}
          size="small"
          value={filters.sort}
          onChange={(event) =>
            onChange({ sort: event.target.value as FindingSort })
          }
          data-testid="findings-sort"
        >
          {sorts.map((value) => (
            <Select.Option key={value} value={value}>
              {t(`findings.sort.${value}`)}
            </Select.Option>
          ))}
        </Select>
      </FilterField>
      {shown.has("source") ? (
        <FilterField label={t("findings.filters.source")} htmlFor={`${id}-source`}>
          <MultiSelect
            id={`${id}-source`}
            size="small"
            label={t("findings.filters.source")}
            testId="findings-filter-source"
            options={OBSERVED_BY_VALUES.map((value) => ({
              value,
              label: t(`findings.source.${value}`),
            }))}
            selected={filters.source}
            onChange={(next) => onChange({ source: next as ObservedBy[] })}
          />
        </FilterField>
      ) : null}
      {shown.has("assignee") ? (
        <FilterField
          label={t("findings.filters.assignee")}
          htmlFor={`${id}-assignee`}
        >
          <Select
            id={`${id}-assignee`}
            size="small"
            value={filters.assignee ?? ""}
            onChange={(event) =>
              onChange({
                assignee:
                  event.target.value === "me" || event.target.value === "none"
                    ? event.target.value
                    : null,
              })
            }
            data-testid="findings-filter-assignee"
          >
            <Select.Option value="">{t("findings.filters.anyone")}</Select.Option>
            <Select.Option value="me">{t("findings.filters.me")}</Select.Option>
            <Select.Option value="none">
              {t("findings.filters.nobody")}
            </Select.Option>
          </Select>
        </FilterField>
      ) : null}
      {shown.has("excepted") ? (
        <FilterField
          label={t("findings.filters.excepted")}
          htmlFor={`${id}-excepted`}
        >
          <Select
            id={`${id}-excepted`}
            size="small"
            value={filters.excepted === null ? "" : String(filters.excepted)}
            onChange={(event) =>
              onChange({
                excepted:
                  event.target.value === "true"
                    ? true
                    : event.target.value === "false"
                      ? false
                      : null,
              })
            }
            data-testid="findings-filter-excepted"
          >
            <Select.Option value="">
              {t("findings.filters.excepted_any")}
            </Select.Option>
            <Select.Option value="true">
              {t("findings.filters.excepted_yes")}
            </Select.Option>
            <Select.Option value="false">
              {t("findings.filters.excepted_no")}
            </Select.Option>
          </Select>
        </FilterField>
      ) : null}
      {shown.has("reason") ? (
        <FilterField label={t("priority:filter.reason")} htmlFor={`${id}-reason`}>
          <MultiSelect
            id={`${id}-reason`}
            size="small"
            label={t("priority:filter.reason")}
            testId="findings-filter-reason"
            options={PRIORITY_REASON_CODES.map((value) => ({
              value,
              label: t(`priority:reason.${value}.label`),
            }))}
            selected={filters.priority_reason}
            onChange={(next) =>
              onChange({ priority_reason: next as PriorityReasonCode[] })
            }
          />
        </FilterField>
      ) : null}
      <MoreFiltersMenu
        availableFilters={offered}
        activeFilterIds={shown}
        onSelect={toggleSecondary}
        testId="findings-more-filters"
      />
    </div>
  );
}

interface Selection {
  selected: Map<string, SecurityFindingItem>;
  onToggle: (item: SecurityFindingItem) => void;
  onToggleAll: (items: SecurityFindingItem[]) => void;
}

/** A finding the bulk change can name: in the workflow, of the baseline source. */
function selectable(item: SecurityFindingItem): boolean {
  return item.status !== null && !item.secondary_source;
}

function FindingsTable({
  projectId,
  query,
  showPriority,
  label,
  testId,
  emptyKey,
  selection,
  onOpen,
}: {
  projectId: string;
  query: ReturnType<typeof useFindings>;
  showPriority: boolean;
  label: string;
  testId: string;
  emptyKey: string;
  selection: Selection | null;
  onOpen: (id: string) => void;
}) {
  const { t } = useTranslation(["devsecops", "priority"]);
  // A priority recomputed between two page loads can move a finding across the
  // cursor, so a later page may repeat it. The first copy is kept.
  const items = useMemo(() => {
    const seen = new Set<string>();
    return (query.data?.pages.flatMap((page) => page.items) ?? []).filter(
      (item) => {
        if (seen.has(item.id)) return false;
        seen.add(item.id);
        return true;
      },
    );
  }, [query.data]);
  const choosable = items.filter(selectable);
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  const [explained, setExplained] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  // Rows that expanded are taller than 40 px; Virtuoso reports the real
  // height, so a short list grows to show an opened row instead of hiding it
  // behind a scroll bar.
  const [listHeight, setListHeight] = useState<number | null>(null);
  const baseId = useId();

  function flip(set: ReadonlySet<string>, id: string): Set<string> {
    const next = new Set(set);
    if (next.has(id)) next.delete(id);
    else next.add(id);
    return next;
  }

  if (query.isLoading) {
    return (
      <div
        className="space-y-2"
        aria-busy="true"
        data-testid={`${testId}-loading`}
      >
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-10 w-full" />
      </div>
    );
  }
  if (query.isError) {
    return (
      <Notice tone="error" data-testid={`${testId}-error`}>
        {findingErrorMessage(query.error, t, "findings.load_failed")}
      </Notice>
    );
  }
  if (items.length === 0) {
    return (
      <p
        className="rounded-md border bg-card p-4 text-sm text-muted-foreground"
        data-testid={`${testId}-empty`}
      >
        {t(emptyKey)}
      </p>
    );
  }
  const allChosen =
    selection != null &&
    choosable.length > 0 &&
    choosable.every((item) => selection.selected.has(item.id));
  return (
    <div
      className="overflow-x-auto rounded-md border bg-card"
      role="table"
      aria-label={label}
      data-testid={testId}
      data-loaded={items.length}
    >
      {/* Wide enough for the fixed columns, their gaps and padding (1104 px)
          plus the rule column's minimum; the priority column adds its 176 px
          and a gap. Below it the rule column, whose basis is zero, was
          squeezed to no width and its open button hidden. */}
      <div className={showPriority ? "min-w-[1464px]" : "min-w-[1276px]"}>
        <div
          className="flex items-center gap-3 border-b bg-muted/30 px-3 text-xs font-semibold text-muted-foreground"
          style={{ height: "32px" }}
          role="row"
          aria-rowindex={1}
        >
          <span className="w-6 shrink-0" role="columnheader">
            {selection ? (
              <Checkbox
                checked={allChosen}
                disabled={choosable.length === 0}
                onChange={() => selection.onToggleAll(choosable)}
                aria-label={t("findings.table.select_all")}
                data-testid={`${testId}-select-all`}
              />
            ) : (
              <span className="sr-only">{t("findings.table.select")}</span>
            )}
          </span>
          {showPriority ? (
            <span className="w-44 shrink-0" role="columnheader">
              {t("priority:column")}
            </span>
          ) : null}
          <span className="w-28 shrink-0" role="columnheader">
            {t("findings.table.severity")}
          </span>
          <span className="min-w-40 flex-1" role="columnheader">
            {t("findings.table.rule")}
          </span>
          <span className="w-28 shrink-0" role="columnheader">
            {t("findings.table.check")}
          </span>
          <span className="w-28 shrink-0" role="columnheader">
            {t("findings.table.source")}
          </span>
          <span className="w-56 shrink-0" role="columnheader">
            {t("findings.table.location")}
          </span>
          <span className="w-40 shrink-0" role="columnheader">
            {t("findings.table.status")}
          </span>
          <span className="w-32 shrink-0" role="columnheader">
            {t("findings.table.assignee")}
          </span>
          <span className="w-28 shrink-0" role="columnheader">
            {t("findings.table.last_seen")}
          </span>
        </div>
        <Virtuoso
          components={VIRTUOSO_TABLE_BODY}
          data={items}
          style={{
            height: `min(${listHeight ?? Math.max(items.length, 1) * 40}px, calc(100vh - 360px))`,
          }}
          totalListHeightChanged={setListHeight}
          endReached={() => {
            if (query.hasNextPage && !query.isFetchingNextPage) {
              void query.fetchNextPage();
            }
          }}
          itemContent={(index, item) => (
            <FindingRow
              projectId={projectId}
              item={item}
              rowIndex={index}
              selection={selection}
              onOpen={() => onOpen(item.id)}
              expanded={expanded.has(item.id)}
              onToggle={() => setExpanded((prev) => flip(prev, item.id))}
              detailsId={`${baseId}-details-${item.id}`}
              showPriority={showPriority}
              explained={explained.has(item.id)}
              onExplain={() => setExplained((prev) => flip(prev, item.id))}
            />
          )}
        />
      </div>
      {query.isFetchingNextPage ? <Skeleton className="m-2 h-8" /> : null}
    </div>
  );
}

function FindingRow({
  projectId,
  item,
  rowIndex,
  selection,
  onOpen,
  expanded,
  onToggle,
  detailsId,
  showPriority,
  explained,
  onExplain,
}: {
  projectId: string;
  item: SecurityFindingItem;
  rowIndex: number;
  selection: Selection | null;
  onOpen: () => void;
  expanded: boolean;
  onToggle: () => void;
  detailsId: string;
  showPriority: boolean;
  /** The priority explanation under the row is open. */
  explained: boolean;
  onExplain: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const location = item.location_uri
    ? `${item.location_uri}${item.start_line ? `:${item.start_line}` : ""}`
    : (item.package_purl ?? "");
  const expandable = isPackageFinding(item);
  const verdict = verdictBesideStatus(item);
  // In the vocabulary's order, whatever order the server listed them in.
  const sources = OBSERVED_BY_VALUES.filter((source) =>
    (item.observed_by ?? []).includes(source),
  );
  return (
    <>
      <div
        role="row"
        aria-rowindex={rowIndex + 2}
        className="flex items-center gap-3 border-b px-3 text-sm hover:bg-muted/50"
        style={{ height: "var(--table-row)" }}
        data-testid="finding-row"
        data-finding-id={item.id}
        data-status={item.status ?? "none"}
        data-effective-status={item.effective_status ?? "none"}
        data-excepted={String(item.active_exception_id !== null)}
        data-severity={item.severity}
        data-check={item.check_type}
        data-source={sources.join(",")}
        data-verdict-cut-over={String(item.verdict_cut_over === true)}
        data-expanded={expandable ? String(expanded) : undefined}
      >
        <span className="w-6 shrink-0" role="cell">
          {selection && selectable(item) ? (
            <Checkbox
              checked={selection.selected.has(item.id)}
              onChange={() => selection.onToggle(item)}
              aria-label={t("findings.table.select_row", {
                rule: item.rule_id,
              })}
              data-testid="finding-row-select"
            />
          ) : null}
        </span>
        {showPriority ? (
          <span className="flex w-44 min-w-0 shrink-0" role="cell">
            <PriorityCell
              fields={item}
              expanded={explained}
              onToggle={onExplain}
              controls={`${detailsId}-priority`}
              subject={item.rule_id}
            />
          </span>
        ) : null}
        <span className="w-28 shrink-0" role="cell">
          <SeverityBadge severity={item.severity} />
        </span>
        <span
          className="flex min-w-40 flex-1 items-center gap-1 truncate"
          role="cell"
        >
          {expandable ? (
            <button
              type="button"
              onClick={onToggle}
              aria-expanded={expanded}
              aria-controls={expanded ? detailsId : undefined}
              aria-label={t(
                expanded
                  ? "findings.package.collapse"
                  : "findings.package.expand",
                { rule: item.rule_id },
              )}
              className="inline-flex h-6 w-6 shrink-0 items-center justify-center rounded-sm text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              data-testid="finding-row-expand"
            >
              {expanded ? (
                <ChevronDownIcon size={16} />
              ) : (
                <ChevronRightIcon size={16} />
              )}
            </button>
          ) : null}
          <button
            type="button"
            onClick={onOpen}
            title={item.rule_id}
            className="max-w-full truncate rounded-sm text-left font-mono text-xs hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1"
            data-testid="finding-row-open"
          >
            {item.rule_id}
          </button>
          {item.secret ? (
            <span className="ml-2 text-xs text-muted-foreground">
              {t("findings.table.secret")}
            </span>
          ) : null}
        </span>
        <span className="w-28 shrink-0 truncate text-xs" role="cell">
          {t(`check.${item.check_type}`)}
        </span>
        <span
          className="w-28 shrink-0 truncate text-xs"
          role="cell"
          data-testid="finding-row-source"
        >
          {sources.map((source) => t(`findings.source.${source}`)).join(", ")}
        </span>
        <span
          className="w-56 shrink-0 truncate font-mono text-xs"
          role="cell"
          title={location}
        >
          {location}
        </span>
        <span className="flex w-40 shrink-0 items-center gap-1" role="cell">
          {item.status ? (
            <>
              <VulnerabilityStatusBadge status={item.status} />
              {verdict !== null ? (
                <span
                  className="inline-flex items-center"
                  title={t("findings.package.verdict_differs", {
                    status: t(
                      `project_detail:vulnerabilities.status.${verdict}`,
                    ),
                  })}
                  data-testid="finding-row-verdict-differs"
                  data-verdict={verdict}
                >
                  <PersonIcon
                    size={12}
                    aria-hidden
                    className="text-muted-foreground"
                  />
                  <span className="sr-only">
                    {t("findings.package.verdict_differs", {
                      status: t(
                        `project_detail:vulnerabilities.status.${verdict}`,
                      ),
                    })}
                  </span>
                </span>
              ) : null}
              {item.active_exception_id !== null ? (
                <Badge
                  variant="outline"
                  title={t("findings.exceptions.finding.covered", {
                    date: item.exception_expires_on ?? "",
                  })}
                  data-testid="finding-row-excepted"
                >
                  {t("findings.table.excepted")}
                </Badge>
              ) : null}
            </>
          ) : (
            <span className="text-xs text-muted-foreground">
              {item.secondary_source
                ? t("findings.table.secondary")
                : t("findings.status_none")}
            </span>
          )}
        </span>
        <span className="w-32 shrink-0 truncate text-xs" role="cell">
          {item.assignee_display_name ??
            (item.assignee_user_id ? t("findings.assignment.unnamed") : "")}
        </span>
        <span className="w-28 shrink-0 text-xs" role="cell">
          <RelativeTime value={item.last_seen_at} />
        </span>
      </div>
      {showPriority && explained && item.priority_tier ? (
        <div
          role="row"
          className="border-b bg-muted/20"
          data-testid="priority-row-expansion"
        >
          <div role="cell" aria-colspan={10}>
            <PriorityDetails
              id={`${detailsId}-priority`}
              fields={item}
              services={item.service_priorities ?? []}
              className="max-w-3xl"
            />
          </div>
        </div>
      ) : null}
      {expandable && expanded ? (
        <div
          role="row"
          className="border-b bg-muted/20"
          data-testid="finding-row-expansion"
        >
          <div role="cell" aria-colspan={showPriority ? 10 : 9}>
            <FindingPackageDetails
              projectId={projectId}
              finding={item}
              id={detailsId}
            />
          </div>
        </div>
      ) : null}
    </>
  );
}
