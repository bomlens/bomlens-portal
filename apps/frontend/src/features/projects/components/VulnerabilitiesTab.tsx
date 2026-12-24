// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  ChevronDownIcon,
  ChevronRightIcon,
  HistoryIcon,
  PackageIcon,
  PersonIcon,
  ShieldCheckIcon,
} from "@primer/octicons-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";
import { Virtuoso } from "react-virtuoso";

import { EmptyState } from "@/components/EmptyState";
import { PriorityCell, PriorityDetails } from "@/features/priority/Priority";
import {
  usePriorityAnswered,
  usePriorityAnsweredOff,
  usePriorityEnabled,
} from "@/features/priority/usePriorityEnabled";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { CopyButton } from "@/components/primer/copy-button";
import { DistributionBar } from "@/components/primer/DistributionBar";
import { severitySegments } from "@/components/primer/distributionSegments";
import {
  ROW_ACTIONS_ROW_CLASS,
  RowActions,
} from "@/components/primer/RowActions";
import { Skeleton } from "@/components/primer/Skeleton";
import { VIRTUOSO_TABLE_BODY } from "@/components/primer/virtuoso-table-body";
import {
  ariaSortFor,
  type SortState,
  SortableColumnHeader,
} from "@/components/primer/sortable-column-header";
import {
  type ColumnsPickerColumn,
  loadInitialVisibility,
  saveVisibility,
} from "@/components/filters/ColumnsPicker";
import type { LicenseCategoryName } from "@/features/projects/api/projectDetailApi";
import { useProjectOverview } from "@/features/projects/api/useProjectOverview";
import { useUpgradeClusters } from "@/features/projects/api/useUpgradeClusters";
import { useVulnerabilities } from "@/features/projects/api/useVulnerabilities";
import type {
  AssigneeFilter,
  ReachabilityFilter,
  SlaFilter,
  SlaStatus,
  SortOrder,
  UpgradeCluster,
  VulnFindingStatus,
  VulnSegment,
  VulnSeverity,
  VulnerabilityListItem,
  VulnerabilitySortKey,
} from "@/features/projects/api/vulnerabilitiesApi";
import {
  SLA_STATUS_VALUES,
  VULN_SEGMENT_VALUES,
} from "@/features/projects/api/vulnerabilitiesApi";
import { exportProjectVulnerabilitiesCsv } from "@/features/projects/api/vulnerabilitiesApi";
import { BULK_TRANSITION_MAX } from "@/features/projects/api/vulnerabilitiesApi";
import { KevBadge } from "@/features/projects/components/KevBadge";
import { ReachabilityBadge } from "@/features/projects/components/ReachabilityBadge";
import { AssigneeBadge } from "@/features/projects/components/AssigneeBadge";
import { PersonDueDate, SlaBadge } from "@/features/projects/components/SlaBadge";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";
import { VulnerabilitiesRemediationPanel } from "@/features/projects/components/VulnerabilitiesRemediationPanel";
import { UpgradeClusterList } from "@/features/projects/components/UpgradeClusterList";
import {
  VulnerabilitiesToolbar,
  type VulnerabilitiesExtraFilter,
  type VulnerabilitiesGroupByMode,
} from "@/features/projects/components/VulnerabilitiesToolbar";
import { VulnerabilityBulkActionBar } from "@/features/projects/components/VulnerabilityBulkActionBar";
import { VulnerabilityDrawer } from "@/features/projects/components/VulnerabilityDrawer";
import { VulnerabilityStatusBadge } from "@/features/projects/components/VulnerabilityStatusBadge";
import {
  EPSS_EMPTY,
  epssPercentileLabel,
  formatEpssScore,
} from "@/features/projects/lib/epss";
import { differingVerdict } from "@/features/projects/lib/verdictView";
import {
  VULN_DEFAULT_HIDDEN_COLUMNS,
  VULN_PRIORITY_HIDDEN_COLUMNS,
  renderedColumnCount,
  vulnTrackMinWidth,
} from "@/features/projects/lib/vulnColumnLayout";
import {
  ALL_VULNERABILITY_STATUSES,
  canWriteFindings,
  type TriageRole,
} from "@/features/projects/lib/vulnerabilityTransitions";
import {
  VULNERABILITIES_SEARCH_PARAM,
  readTabSearchParam,
  writeTabSearchParam,
} from "@/features/projects/components/tabSearchParam";
import { problemMessage } from "@/lib/problemMessage";
import RelativeTime from "@/components/RelativeTime";
import {
  effectiveColumns,
  useEmptyColumns,
  usePinnedColumns,
  type EmptyColumnRule,
} from "@/hooks/useEmptyColumns";
import { toggleSingleValue } from "@/lib/searchParamsToggle";
import { cn } from "@/lib/utils";
import { useAuthStore } from "@/stores/authStore";

/**
 * VulnerabilitiesTab — Phase 3 PR #11.
 *
 * Virtualized vulnerability findings table + drawer for the project detail
 * page. Mirrors the structure of `ComponentsTab`:
 *
 *   - `useVulnerabilities` is an infinite offset query keyed on the entire
 *     filter tuple. Filter or sort changes naturally invalidate the cached
 *     pages and refetch from offset 0.
 *   - Search input is debounced 300ms before it hits the query.
 *   - Filters, sort, and the selected drawer finding id are mirrored into
 *     URL search params (deep-link + reload survival). The drawer key is
 *     `?vuln=<finding_id>` so it doesn't collide with ComponentsTab's
 *     `?drawer=<component_id>` (PR #10).
 *   - Virtuoso renders fixed 40px rows (CLAUDE.md compact density).
 *
 * Pagination is offset/limit rather than cursor, and infinite rather than
 * paged. It was a single page for a while, because PATCH writes a full detail
 * payload back into the cache and one page needed no reconciliation. The
 * result was a table whose 101st row could not be reached by any means the UI
 * offered: `?page=` was written but never incremented, and no control existed
 * to change it.
 */

const PAGE_SIZE = 100;


/**
 * W9 #52 — column-picker catalog for the Vulnerabilities table. `cve_id` and
 * `severity` are required because they identify the row + carry the primary
 * triage signal; users would lose the table's information density if either
 * were hidden. The other columns are user-toggleable and persisted under
 * `VULN_COLUMNS_STORAGE_KEY`.
 *
 * The label string keys map to the existing `vulnerabilities.column.*` i18n
 * entries — no new translation work required for the column names themselves.
 */
const VULN_COLUMNS_STORAGE_KEY = "column-visibility:vulnerabilities";
const VULN_PINNED_STORAGE_KEY = "column-pinned:vulnerabilities";
/** Reachability drops out while no loaded finding has a verdict. */
const EMPTY_COLUMN_RULES: readonly EmptyColumnRule<VulnerabilityListItem>[] = [
  { id: "reachable", hasValue: (v) => v.reachable != null },
];

export function getVulnColumnsCatalog(
  t: (key: string) => string,
): ColumnsPickerColumn[] {
  return [
    { id: "cve_id", label: t("vulnerabilities.column.cve_id"), required: true },
    // Stage 3 (unit 3-11). The tab offers it only while the server computes
    // priorities (PRIORITY_STORAGE_ENABLED).
    { id: "priority", label: t("vulnerabilities.column.priority") },
    // M-27 — Title (source: `summary`) + Discovered (source: `discovered_at`)
    // are toggleable columns. `loadInitialVisibility` semantics apply: fresh
    // users see them (no stored set → all visible); users with a persisted
    // visibility set keep their stored selection (the new ids are absent from
    // the stored array → hidden until toggled on via the ColumnsPicker).
    { id: "title", label: t("vulnerabilities.column.title") },
    { id: "component", label: t("vulnerabilities.column.component") },
    {
      id: "severity",
      label: t("vulnerabilities.column.severity"),
      required: true,
    },
    { id: "cvss", label: t("vulnerabilities.column.cvss") },
    { id: "epss", label: t("vulnerabilities.column.epss") },
    { id: "reachable", label: t("vulnerabilities.column.reachable") },
    // X1 SLA/aging — due date + server-computed state badge. Default-visible
    // for fresh users (loadInitialVisibility: no stored set → all visible);
    // users with a persisted visibility set see it after toggling it on.
    { id: "sla_due", label: t("vulnerabilities.column.sla_due") },
    { id: "status", label: t("vulnerabilities.column.status") },
    // ER28b - who owns the finding. Display only, and NOT sortable: the
    // "can this person act" half comes from a correlated subquery that is
    // evaluated above the LIMIT, so sorting or filtering on it would move the
    // evaluation below the LIMIT and run it once per table row instead of once
    // per visible row. Ownership filtering uses the assignee_user_id column
    // through the toolbar instead.
    { id: "assignee", label: t("vulnerabilities.column.assignee") },
    { id: "discovered", label: t("vulnerabilities.column.discovered") },
  ];
}

const VALID_SEVERITY = new Set<VulnSeverity>([
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
]);

const VALID_STATUS = new Set<VulnFindingStatus>(ALL_VULNERABILITY_STATUSES);

const VALID_SORT = new Set<VulnerabilitySortKey>([
  "priority",
  "severity",
  "cvss",
  "status",
  "discovered_at",
  "epss",
  "reachable",
  "sla_due",
]);

/**
 * KEV feature — the DEFAULT sort is the composite `priority` ranking
 * (KEV → severity → EPSS). It replaces the previous "severity desc" default;
 * `parseSort` still falls back here for absent / invalid URL values, so a
 * hand-edited `?sort=` can never wedge the list.
 */
const DEFAULT_SORT: VulnerabilitySortKey = "priority";

const VALID_REACHABLE = new Set<ReachabilityFilter>([
  "true",
  "false",
  "unknown",
]);

const VALID_LICENSE = new Set<LicenseCategoryName>([
  "forbidden",
  "conditional",
  "allowed",
  "unknown",
]);

function parseList<T extends string>(
  raw: string | null,
  valid: Set<T>,
): T[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((v) => v.trim())
    .filter((v): v is T => valid.has(v as T));
}

function parseSort(raw: string | null): VulnerabilitySortKey {
  if (raw && VALID_SORT.has(raw as VulnerabilitySortKey)) {
    return raw as VulnerabilitySortKey;
  }
  return DEFAULT_SORT;
}

function parseOrder(raw: string | null): SortOrder {
  return raw === "asc" ? "asc" : "desc";
}

/**
 * Parse the `min_epss` URL param into a [0, 1] threshold, or `null` for "no
 * threshold". Out-of-range / non-numeric values fall back to null so a hand
 * edited URL can't wedge the filter.
 */
function parseMinEpss(raw: string | null): number | null {
  if (raw == null || raw.length === 0) return null;
  const n = Number.parseFloat(raw);
  if (!Number.isFinite(n) || n < 0 || n > 1) return null;
  return n;
}

/**
 * Parse the `reachable` URL param into one of the three legal tokens, or `null`
 * for "no filter". A hand-edited URL with anything else (or the empty string)
 * falls back to null so the filter can't get wedged into an invalid value the
 * backend would 422 on.
 */
function parseReachable(raw: string | null): ReachabilityFilter | null {
  if (raw && VALID_REACHABLE.has(raw as ReachabilityFilter)) {
    return raw as ReachabilityFilter;
  }
  return null;
}

const VALID_SLA = new Set<SlaFilter>(SLA_STATUS_VALUES);

/**
 * Parse the `sla` URL param into one of the three legal tokens, or `null`
 * for "no filter" — same defensive narrowing as `parseReachable` so a
 * hand-edited URL can't wedge the filter into a value the backend 422s on.
 */
const VALID_ASSIGNEE = new Set<AssigneeFilter>(["me", "unassigned", "inactive"]);

/** `?assignee=me|unassigned|inactive`, same single-token shape as `sla`. */
function parseAssignee(raw: string | null): AssigneeFilter | null {
  if (raw && VALID_ASSIGNEE.has(raw as AssigneeFilter)) {
    return raw as AssigneeFilter;
  }
  return null;
}

const VALID_SEGMENT = new Set<VulnSegment>(VULN_SEGMENT_VALUES);

/** `?segment=`, one of the strip's tokens; anything else is "All". */
function parseSegment(raw: string | null): VulnSegment | null {
  if (raw && VALID_SEGMENT.has(raw as VulnSegment)) {
    return raw as VulnSegment;
  }
  return null;
}

function parseSla(raw: string | null): SlaFilter | null {
  if (raw && VALID_SLA.has(raw as SlaFilter)) {
    return raw as SlaFilter;
  }
  return null;
}

export interface VulnerabilitiesTabProps {
  projectId: string;
  /** Used to build the PDF report download filename fallback (G2). */
  projectName?: string | null;
  /**
   * Pinned snapshot scan id (feature #28). When set, the list reflects that
   * historical scan instead of the latest succeeded one. Omit → latest.
   */
  scanId?: string;
  /**
   * Historical (read-only) snapshot mode (feature #28). When `true`, all
   * write controls that mutate the *current* findings — VEX import and the
   * per-finding status transition — are disabled with a tooltip; editing an
   * old snapshot's findings would be wrong. Read paths are unaffected.
   */
  readOnly?: boolean;
  /**
   * Starts a scan from the empty state. Omitted when the caller cannot scan
   * (no permission, read-only demo, historical snapshot), and the empty state
   * then explains without offering a button that would fail.
   */
  onScan?: () => void;
}

export function VulnerabilitiesTab({
  projectId,
  projectName,
  scanId,
  readOnly = false,
  onScan,
}: VulnerabilitiesTabProps) {
  const { t } = useTranslation("project_detail");
  const [searchParams, setSearchParams] = useSearchParams();

  // W9-#53 — group-by mode. Local UI state (NOT URL-persisted): switching
  // tabs unmounts the tab and resets this to the default flat list. "upgrade"
  // swaps the paginated findings table for whole-project upgrade clusters.
  const [groupBy, setGroupBy] = useState<VulnerabilitiesGroupByMode>("flat");
  // The distribution is tall and the toolbar filters by severity too, so it
  // starts collapsed; the choice is remembered per browser.
  const [distributionOpen, setDistributionOpen] = useState<boolean>(() => {
    try {
      return window.localStorage.getItem("vulnerabilities-distribution-open") === "1";
    } catch {
      return false;
    }
  });
  function toggleDistribution() {
    setDistributionOpen((prev) => {
      const next = !prev;
      try {
        window.localStorage.setItem("vulnerabilities-distribution-open", next ? "1" : "0");
      } catch {
        /* private mode: the choice just isn't remembered */
      }
      return next;
    });
  }

  // ----- filter state, hydrated from URL on first render -------------------
  const [search, setSearch] = useState(() =>
    readTabSearchParam(searchParams, VULNERABILITIES_SEARCH_PARAM),
  );
  const [debouncedSearch, setDebouncedSearch] = useState(search);
  const [severity, setSeverity] = useState<VulnSeverity[]>(() =>
    parseList<VulnSeverity>(searchParams.get("severity"), VALID_SEVERITY),
  );
  const [status, setStatus] = useState<VulnFindingStatus[]>(() =>
    parseList<VulnFindingStatus>(searchParams.get("status"), VALID_STATUS),
  );
  const [sort, setSort] = useState<VulnerabilitySortKey>(() =>
    parseSort(searchParams.get("sort")),
  );
  const [order, setOrder] = useState<SortOrder>(() =>
    parseOrder(searchParams.get("order")),
  );
  const [minEpss, setMinEpss] = useState<number | null>(() =>
    parseMinEpss(searchParams.get("min_epss")),
  );
  // v2.3 r2 — tri-state reachability filter. URL flag `reachable=true|false|unknown`.
  const [reachable, setReachable] = useState<ReachabilityFilter | null>(() =>
    parseReachable(searchParams.get("reachable")),
  );
  // X1 — SLA status filter. URL flag `sla=overdue|imminent|ok` (single value,
  // same inline-select pattern as `reachable`).
  // ER28b - read once here; the rows receive it as a prop.
  const currentUserId = useAuthStore((state) => state.user?.id ?? null);
  const [sla, setSla] = useState<SlaFilter | null>(() =>
    parseSla(searchParams.get("sla")),
  );
  // ER28b - ownership filter, `?assignee=me|unassigned`. Two tokens, not a
  // user id: a developer can only assign to themselves.
  const [assignee, setAssignee] = useState<AssigneeFilter | null>(() =>
    parseAssignee(searchParams.get("assignee")),
  );
  // W2 #33 — License-risk multi-select. Mirrors the Components tab's pattern:
  // CSV-encoded in `?license_category=`, the same `parseList` helper, and the
  // same four `LicenseCategoryName` tokens so a triager can pivot between
  // tabs without re-learning the facet.
  const [licenseCategory, setLicenseCategory] = useState<LicenseCategoryName[]>(
    () =>
      parseList<LicenseCategoryName>(
        searchParams.get("license_category"),
        VALID_LICENSE,
      ),
  );
  // v2.1 A3 — "suppressed via VEX" inline filter. URL flag `vex_suppressed=1`.
  // The backend has no `analysis_source` query param yet, so we narrow the
  // current page client-side (sufficient for the triage workflow: a reviewer
  // wants to eyeball what a just-uploaded VEX document changed on this page).
  const [vexSuppressedOnly, setVexSuppressedOnly] = useState<boolean>(
    () => searchParams.get("vex_suppressed") === "1",
  );
  // The segment strip ("All | Fix available | ...") and the KEV deadline
  // filter the Overview tab's count opens (`?kev_due=1`).
  const [segment, setSegment] = useState<VulnSegment | null>(() =>
    parseSegment(searchParams.get("segment")),
  );
  const [kevDue, setKevDue] = useState<boolean>(
    () => searchParams.get("kev_due") === "1",
  );

  // W9 #52 — "+ Add filter" mount-on-demand facets. We seed the set from the
  // current URL state so a deep-linked `?license_category=` auto-mounts the
  // matching MultiSelect (the user already has a non-empty selection, so the
  // facet should be visible, not hidden).
  const [mountedExtraFilters, setMountedExtraFilters] = useState<
    Set<VulnerabilitiesExtraFilter>
  >(() => {
    const next = new Set<VulnerabilitiesExtraFilter>();
    const licParam = searchParams.get("license_category");
    if (licParam && licParam.length > 0) next.add("license_category");
    return next;
  });
  const mountExtraFilter = (filter: VulnerabilitiesExtraFilter) => {
    setMountedExtraFilters((prev) => {
      if (prev.has(filter)) return prev;
      const next = new Set(prev);
      next.add(filter);
      return next;
    });
  };
  const unmountExtraFilter = (filter: VulnerabilitiesExtraFilter) => {
    setMountedExtraFilters((prev) => {
      if (!prev.has(filter)) return prev;
      const next = new Set(prev);
      next.delete(filter);
      return next;
    });
  };

  // W9 #52 — column-picker catalog + visibility. Hydrated from localStorage so
  // the user's last preference survives reload; required ids are forced into
  // the set by `loadInitialVisibility`.
  // Every column, the priority one included, so a fresh user's stored set
  // holds it whatever `/v1/about` has said by the time the set is built.
  const columnsCatalog = useMemo(
    () => getVulnColumnsCatalog((k) => t(k)),
    [t],
  );
  // Rows whose priority explanation is open.
  const [explained, setExplained] = useState<ReadonlySet<string>>(
    () => new Set(),
  );
  function toggleExplained(findingId: string) {
    setExplained((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) next.delete(findingId);
      else next.add(findingId);
      return next;
    });
  }
  // The columns follow the priority switch, so the table is not drawn until
  // `/v1/about` has answered (a failed request counts, as off).
  const priorityOn = usePriorityEnabled();
  const priorityAnsweredOff = usePriorityAnsweredOff();
  const switchSettled = usePriorityAnswered();
  const offeredColumns = useMemo(
    () =>
      priorityOn
        ? columnsCatalog
        : columnsCatalog.filter((column) => column.id !== "priority"),
    [columnsCatalog, priorityOn],
  );
  // Whether this browser holds a column choice of its own.
  const [hasStoredColumns, setHasStoredColumns] = useState(
    () => window.localStorage?.getItem(VULN_COLUMNS_STORAGE_KEY) != null,
  );
  const [storedColumns, setChosenColumns] = useState<Set<string>>(() => {
    const stored =
      typeof window !== "undefined" &&
      window.localStorage?.getItem(VULN_COLUMNS_STORAGE_KEY) != null;
    const all = loadInitialVisibility(VULN_COLUMNS_STORAGE_KEY, columnsCatalog);
    if (stored) return all;
    for (const id of VULN_DEFAULT_HIDDEN_COLUMNS) all.delete(id);
    return all;
  });
  // What the reader chose, or for a fresh user the default of this deployment.
  const chosenColumns = useMemo(() => {
    if (!priorityOn || hasStoredColumns) return storedColumns;
    const next = new Set(storedColumns);
    for (const id of VULN_PRIORITY_HIDDEN_COLUMNS) next.delete(id);
    return next;
  }, [storedColumns, priorityOn, hasStoredColumns]);

  // W2 #33b — bulk-selection state. Single-page only (D-bulk): we clear the
  // set on page / filter / sort / scanId change because the row population
  // shifts under selection. Persisting across pages would require a server-
  // side "all matching" token which is out of scope for this PR.
  const [selectedIds, setSelectedIds] = useState<Set<string>>(() => new Set());
  function toggleSelection(findingId: string, checked: boolean) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (checked) {
        // Hard cap matches the backend's `BULK_TRANSITION_MAX` so the UI
        // can never queue an oversize selection that would 422 on submit.
        if (next.size >= BULK_TRANSITION_MAX) return prev;
        next.add(findingId);
      } else {
        next.delete(findingId);
      }
      return next;
    });
  }
  function clearSelection() {
    setSelectedIds((prev) => (prev.size === 0 ? prev : new Set()));
  }

  /**
   * Whether anything is narrowing the list. Drives which empty state the user
   * gets: filtered-to-nothing, or nothing to show at all.
   */
  const hasNarrowingFilters =
    debouncedSearch.trim().length > 0 ||
    severity.length > 0 ||
    status.length > 0 ||
    minEpss != null ||
    reachable != null ||
    sla != null ||
    licenseCategory.length > 0 ||
    assignee != null ||
    segment != null ||
    kevDue ||
    vexSuppressedOnly;

  function clearAllFilters() {
    setSearch("");
    setDebouncedSearch("");
    setSeverity([]);
    setStatus([]);
    setMinEpss(null);
    setReachable(null);
    setSla(null);
    setAssignee(null);
    setLicenseCategory([]);
    setVexSuppressedOnly(false);
    setSegment(null);
    setKevDue(false);
    setMountedExtraFilters(new Set());
  }

  // The element the table scrolls in; Virtuoso pages against it.
  const [scrollParent, setScrollParent] = useState<HTMLDivElement | null>(
    null,
  );

  // Drawer state — `?vuln=<finding_id>` so reload restores the selection.
  const drawerId = searchParams.get("vuln");
  const drawerOpen = drawerId != null && drawerId.length > 0;

  /**
   * Opening the drawer pushes a history entry, so Back closes it instead of
   * leaving the tab. It used to replace, which meant Back threw away the
   * user's filters and scroll position to get out of a panel they opened by
   * clicking one row. Closing pushes too, matching PoliciesPage: Back then
   * reopens what was just closed, which is what a browser is expected to do.
   */
  function setDrawerVuln(findingId: string | null) {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (findingId) {
          next.set("vuln", findingId);
        } else {
          next.delete("vuln");
        }
        return next;
      },
      { replace: false },
    );
  }

  // Debounce the search input → 300ms before a network call.
  const debounceRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  useEffect(() => {
    if (debounceRef.current) clearTimeout(debounceRef.current);
    debounceRef.current = setTimeout(() => {
      setDebouncedSearch(search);
    }, 300);
    return () => {
      if (debounceRef.current) clearTimeout(debounceRef.current);
    };
  }, [search]);

  // Mirror filter state into URL params for deep-linking + reload-survival.
  // We omit defaults so canonical URLs stay short.
  useEffect(() => {
    setSearchParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        writeTabSearchParam(next, VULNERABILITIES_SEARCH_PARAM, debouncedSearch);
        if (severity.length) next.set("severity", severity.join(","));
        else next.delete("severity");
        if (status.length) next.set("status", status.join(","));
        else next.delete("status");
        if (sort !== DEFAULT_SORT) next.set("sort", sort);
        else next.delete("sort");
        if (order !== "desc") next.set("order", order);
        else next.delete("order");
        if (minEpss != null) next.set("min_epss", String(minEpss));
        else next.delete("min_epss");
        if (reachable != null) next.set("reachable", reachable);
        else next.delete("reachable");
        if (sla != null) next.set("sla", sla);
        else next.delete("sla");
        if (assignee != null) next.set("assignee", assignee);
        else next.delete("assignee");
        // W2 #33 — `?license_category=forbidden,conditional,...`. Empty array
        // drops the key entirely so the default URL stays clean.
        if (licenseCategory.length)
          next.set("license_category", licenseCategory.join(","));
        else next.delete("license_category");
        if (vexSuppressedOnly) next.set("vex_suppressed", "1");
        else next.delete("vex_suppressed");
        if (segment) next.set("segment", segment);
        else next.delete("segment");
        if (kevDue) next.set("kev_due", "1");
        else next.delete("kev_due");
        // No `page`: the table is infinite now, and the parameter it used to
        // write was never incremented by anything, so it only ever described
        // a position the user could not reach.
        next.delete("page");
        return next;
      },
      { replace: true },
    );
  }, [
    debouncedSearch,
    severity,
    status,
    sort,
    order,
    minEpss,
    reachable,
    sla,
    assignee,
    licenseCategory,
    vexSuppressedOnly,
    segment,
    kevDue,
    setSearchParams,
  ]);

  const filters = useMemo(
    () => ({
      search: debouncedSearch,
      severity,
      status,
      sort,
      order,
      min_epss: minEpss,
      reachable,
      sla,
      assignee,
      segment,
      kev_due: kevDue,
      license_category: licenseCategory,
      limit: PAGE_SIZE,
      scanId,
    }),
    [
      debouncedSearch,
      severity,
      status,
      sort,
      order,
      minEpss,
      reachable,
      sla,
      assignee,
      segment,
      kevDue,
      licenseCategory,
      scanId,
    ],
  );

  // W9-#53 — exactly one of {flat list, upgrade clusters} runs at a time.
  // The flat query is gated off in "upgrade" mode and vice-versa, threading
  // the same `scanId` snapshot anchor.
  const vulnerabilities = useVulnerabilities(projectId, filters, {
    enabled: groupBy === "flat",
  });
  const listLoading = vulnerabilities.isLoading || !switchSettled;
  const upgradeClusters = useUpgradeClusters(projectId, {
    scanId,
    enabled: groupBy === "upgrade",
  });
  const clusters = upgradeClusters.data?.clusters ?? [];

  // W2 #33b — drop selection when the row set shifts. Refs to the filter
  // tuple change atomically with the query key, so this fires exactly when
  // the table is about to repopulate from a different rowset.
  const severityKey = severity.join(",");
  const statusKey = status.join(",");
  const licenseKey = licenseCategory.join(",");
  useEffect(() => {
    clearSelection();
  }, [
    debouncedSearch,
    severityKey,
    statusKey,
    sort,
    order,
    minEpss,
    reachable,
    sla,
    assignee,
    segment,
    kevDue,
    licenseKey,
    scanId,
  ]);

  // BUG-005: the suppression gate must use the project-team-scoped role, not
  // the global JWT role. The overview query carries `current_user_role`; this
  // shares the `["projects", projectId, "overview"]` key with the page-level
  // fetch so TanStack Query dedupes it (no extra request). Default to the
  // least-privileged `developer` until it resolves.
  const overview = useProjectOverview(projectId);
  const projectRole: TriageRole =
    overview.data?.current_user_role ?? "developer";
  // A viewer of the group cannot change findings, so there is nothing to
  // select rows for: the bulk bar would only offer a change the server
  // refuses. Same role rule as the drawer's transition buttons.
  const viewerGated = !canWriteFindings(projectRole);
  const selectionDisabled = readOnly || viewerGated;
  const selectionTitle =
    !readOnly && viewerGated ? t("vulnerabilities.viewer_gated") : undefined;

  const pages = vulnerabilities.data?.pages;
  const total = pages?.[0]?.total ?? 0;

  const fetchedItems: VulnerabilityListItem[] = useMemo(
    () => (pages ?? []).flatMap((p) => p.items),
    [pages],
  );

  // Reachability drops out while every loaded finding is "unknown", unless the
  // user switched it on in the Columns menu (the menu keeps the user's own
  // choice, `chosenColumns`; the table renders `visibleColumns`).
  const { pinned: pinnedColumns, notePicked } = usePinnedColumns(
    VULN_PINNED_STORAGE_KEY,
  );
  const emptyColumns = useEmptyColumns(
    fetchedItems,
    EMPTY_COLUMN_RULES,
    projectId,
  );
  const visibleColumns = useMemo(() => {
    const columns = new Set(
      effectiveColumns(chosenColumns, emptyColumns, pinnedColumns),
    );
    if (!priorityOn) columns.delete("priority");
    return columns;
  }, [chosenColumns, emptyColumns, pinnedColumns, priorityOn]);

  // Client-side narrowing for the "suppressed via VEX" filter. A finding counts
  // as VEX-suppressed when its last status mutation came from a VEX import.
  const items: VulnerabilityListItem[] = useMemo(
    () =>
      vexSuppressedOnly
        ? fetchedItems.filter((it) => it.analysis_source === "vex_import")
        : fetchedItems,
    [fetchedItems, vexSuppressedOnly],
  );

  // What the summary band counts. Without the VEX filter the server's total is
  // the honest number: rows beyond those loaded exist and are reachable by
  // scrolling. With it, the narrowing happens here, over loaded rows only, so
  // the server total would describe a different set than the one on screen -
  // it used to say "1,240" above four visible rows.
  const shownTotal = vexSuppressedOnly ? items.length : total;

  /**
   * The VEX filter narrows rows here rather than on the server, so an empty
   * list does not mean an empty result: the suppressed findings may sit in a
   * page nobody has asked for yet. Scrolling is the only thing that requests
   * the next page, and there is nothing to scroll when no row rendered, so
   * the empty state has to offer the load itself.
   */
  const moreToSearch =
    items.length === 0 &&
    fetchedItems.length > 0 &&
    Boolean(vulnerabilities.hasNextPage);

  // M-28 — current statuses of the selected rows. Selection is single-page
  // (D-bulk) and cleared on any row-set shift, so every selected id is
  // guaranteed to be present in `items`. The bulk action bar intersects the
  // legal next states across these so a mixed selection can never queue a
  // transition the server would reject per-row.
  const selectedStatuses = useMemo<VulnFindingStatus[]>(
    () =>
      items.filter((it) => selectedIds.has(it.id)).map((it) => it.status),
    [items, selectedIds],
  );

  // W4-B #19 — SortableColumnHeader state derived from the existing
  // `sort` + `order` state. The default surface state is now the composite
  // "priority" ranking (KEV → severity → EPSS), which is NOT a table column,
  // so it maps to the un-sorted header bucket: a column header's cycle
  // returns to the priority default rather than being stuck on asc/desc.
  const currentSort: SortState | null = useMemo(() => {
    if (sort === "priority") return null;
    return { key: sort, order };
  }, [sort, order]);

  function handleSortChange(next: SortState | null) {
    if (!next) {
      setSort(DEFAULT_SORT);
      setOrder("desc");
      return;
    }
    setSort(next.key as VulnerabilitySortKey);
    setOrder(next.order);
  }

  // KEV feature — the toolbar's sort select shares the same `sort` state as
  // the column headers (single source of truth): picking a key here resets
  // the direction to the key's natural "most urgent first". For every key
  // that is desc, EXCEPT `sla_due` (X1): the soonest / most-overdue due date
  // is the smallest value, so urgent-first is asc (backend sorts NULLS LAST
  // in both directions, so no-SLA rows never float to the top).
  function handleSortKeyChange(next: VulnerabilitySortKey) {
    setSort(next);
    setOrder(next === "sla_due" ? "asc" : "desc");
  }

  // Finding-level severity distribution from the vulnerabilities list endpoint
  // (W6 follow-up — Overview's severity_distribution is component-scoped, so
  // the previous "Info=1" segment came from the worst-CVE-severity of one
  // component, not from a finding actually tagged Info, and clicking it
  // produced "0 of 0 findings"). The list query carries this distribution
  // alongside the page items, ignoring the active filters so the card stays
  // stable as the page rows narrow. The `unknown` bucket lands in the chart's
  // `none` slot with a relabeled legend ("Unknown") so we don't fork the
  // chart component for one extra bucket.
  // Every page repeats the same whole-project distribution, so the first one
  // is as good as any and does not shift as more pages load.
  const rawDistribution = pages?.[0]?.severity_distribution ?? {};
  const distributionHasAny = Object.values(rawDistribution).some(
    (v) => (v ?? 0) > 0,
  );
  // The segment strip's counts describe server rows. The VEX filter narrows
  // in the browser, so with it on they would count rows the screen hides.
  const segmentCounts = vexSuppressedOnly
    ? undefined
    : pages?.[0]?.segment_counts;
  // The single severity the screen is filtered to, which the distribution
  // legend shows as pressed.
  const selectedSeverity = severity.length === 1 ? severity[0] : null;

  return (
    <div data-testid="vulnerabilities-tab" className="flex flex-1 flex-col">
      <VulnerabilitiesToolbar
        // B5: the same object the list query is keyed on, so the file and
        // the screen cannot be filtered differently.
        onExportCsv={() =>
          exportProjectVulnerabilitiesCsv(projectId, {
            ...filters,
            // The hook's filter object spells "no threshold" as null; the
            // client's params spell it as absent. Same meaning, and the
            // query builder drops it either way.
            min_epss: filters.min_epss ?? undefined,
            reachable: filters.reachable ?? undefined,
            sla: filters.sla ?? undefined,
            assignee: filters.assignee ?? undefined,
            segment: filters.segment ?? undefined,
          })
        }
        groupBy={groupBy}
        onGroupByChange={setGroupBy}
        search={search}
        onSearchChange={setSearch}
        sort={sort}
        onSortKeyChange={handleSortKeyChange}
        status={status}
        onStatusChange={(next) => {
          setStatus(next);
        }}
        minEpss={minEpss}
        onMinEpssChange={(next) => {
          setMinEpss(next);
        }}
        reachable={reachable}
        onReachableChange={(next) => {
          setReachable(next);
        }}
        sla={sla}
        onSlaChange={(next) => {
          setSla(next);
        }}
        assignee={assignee}
        onAssigneeChange={(next) => {
          setAssignee(next);
        }}
        vexSuppressedOnly={vexSuppressedOnly}
        onVexSuppressedOnlyChange={(next) => {
          setVexSuppressedOnly(next);
        }}
        projectId={projectId}
        projectName={projectName}
        projectRole={projectRole}
        readOnly={readOnly}
        severity={severity}
        onSeverityChange={(next) => {
          setSeverity(next);
        }}
        licenseCategory={licenseCategory}
        onLicenseCategoryChange={(next) => {
          setLicenseCategory(next);
        }}
        mountedExtraFilters={mountedExtraFilters}
        onMountExtraFilter={mountExtraFilter}
        onUnmountExtraFilter={unmountExtraFilter}
        columnsCatalog={offeredColumns}
        columnsDisabled={!switchSettled}
        visibleColumns={chosenColumns}
        onVisibleColumnsChange={(next) => {
          notePicked(chosenColumns, next);
          const saved = new Set(next);
          // While the switch is off the menu has no Priority entry, so it is
          // not stored as chosen: it would later push a table the reader had
          // sized without it past the pane. A choice made while on is kept.
          // Only an answer of "off" counts: while the answer is unknown the
          // selection keeps Priority, so a late "on" shows the column.
          if (
            priorityAnsweredOff &&
            !(hasStoredColumns && storedColumns.has("priority"))
          ) {
            saved.delete("priority");
          }
          saveVisibility(VULN_COLUMNS_STORAGE_KEY, saved);
          setHasStoredColumns(true);
          setChosenColumns(saved);
        }}
        segment={segment}
        onSegmentChange={setSegment}
        segmentCounts={segmentCounts}
        kevDue={kevDue}
        onKevDueChange={setKevDue}
        onClearAll={clearAllFilters}
      />

      {groupBy === "flat" ? (
        <>
      {distributionHasAny ? (
        <div
          className="border-b border-border/60 px-6 py-2"
          data-testid="vulnerabilities-distribution"
        >
          <button
            type="button"
            onClick={toggleDistribution}
            aria-expanded={distributionOpen}
            data-testid="vulnerabilities-distribution-toggle"
            className="inline-flex h-7 items-center gap-1 rounded-md text-xs text-muted-foreground hover:text-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {distributionOpen ? (
              <ChevronDownIcon size={16} />
            ) : (
              <ChevronRightIcon size={16} />
            )}
            {t("components.distribution_toggle")}
          </button>
          {distributionOpen ? (
            // Every scanned finding by severity, whatever the filters, so the
            // reader can see what a filter leaves out. A legend entry filters
            // the table to that severity; choosing it again clears it.
            <DistributionBar
              className="max-w-3xl pb-2 pt-1"
              label={t("overview.severity_card.title")}
              segments={severitySegments(
                rawDistribution,
                (key) => t(`severity.${key}`),
                {
                  onSelect: (key) =>
                    setSeverity((prev) =>
                      toggleSingleValue(prev, key as VulnSeverity),
                    ),
                  selected: selectedSeverity,
                },
              )}
              footer={
                <p className="text-xs text-muted-foreground">
                  {t("overview.severity_card.subtitle_findings")}
                </p>
              }
              data-testid="vulnerabilities-severity-distribution"
            />
          ) : null}
        </div>
      ) : null}

      <div
        // W11-C polish — summary band lands on the same px-6 gutter the table
        // header / rows use, with the softer border-border/60 divider so the
        // band reads as part of the table stack rather than a heavy seam.
        className="flex items-center justify-between border-b border-border/60 px-6 py-2 text-xs text-muted-foreground"
        data-testid="vulnerabilities-summary"
        data-total={shownTotal}
        data-loaded={items.length}
      >
        <span>
          {vexSuppressedOnly
            ? t(
                vulnerabilities.hasNextPage
                  ? "vulnerabilities.summary_vex_suppressed_more"
                  : "vulnerabilities.summary_vex_suppressed",
                {
                  shown: items.length,
                  scanned: fetchedItems.length,
                },
              )
            : t("vulnerabilities.summary", {
                loaded: items.length,
                total,
              })}
        </span>
      </div>

      <VulnerabilityBulkActionBar
        projectId={projectId}
        selectedIds={Array.from(selectedIds)}
        selectedStatuses={selectedStatuses}
        projectRole={projectRole}
        readOnly={readOnly}
        onCleared={clearSelection}
      />

      {vulnerabilities.isError ? (
        <div className="px-6 py-6">
          <Alert variant="destructive" data-testid="vulnerabilities-error">
            <AlertDescription>
              {problemMessage(vulnerabilities.error, t, {
                action: "vulnerabilities.errors.load_failed",
              })}
            </AlertDescription>
          </Alert>
        </div>
      ) : null}

      {listLoading && !vulnerabilities.isError ? (
        <div
          className="flex flex-col gap-2 px-4 py-3"
          data-testid="vulnerabilities-loading"
          aria-busy="true"
        >
          {Array.from({ length: 6 }).map((_, i) => (
            <Skeleton key={i} className="h-10 w-full" />
          ))}
        </div>
      ) : null}

      {!listLoading &&
      !vulnerabilities.isError &&
      items.length === 0 ? (
        <EmptyState
          data-testid="vulnerabilities-empty"
          className="m-6"
          icon={<ShieldCheckIcon />}
          title={
            moreToSearch
              ? t("vulnerabilities.empty.partial_title")
              : hasNarrowingFilters
                ? t("vulnerabilities.empty.filtered_title")
                : t("vulnerabilities.empty.title")
          }
          description={
            moreToSearch
              ? t("vulnerabilities.empty.partial_subtitle", {
                  scanned: fetchedItems.length,
                })
              : hasNarrowingFilters
                ? t("vulnerabilities.empty.filtered_subtitle")
                : t("vulnerabilities.empty.subtitle")
          }
          // Two different empty states wearing one label until now. Zero rows
          // because a filter excluded them wants the filter cleared; zero rows
          // because nothing has been scanned wants a scan. Offering "run a
          // scan" to someone with a severity filter on sends them to do work
          // that will not change what they see.
          action={
            moreToSearch ? (
              <Button
                variant="outline"
                size="sm"
                onClick={() => void vulnerabilities.fetchNextPage()}
                disabled={vulnerabilities.isFetchingNextPage}
                data-testid="vulnerabilities-empty-load-more"
              >
                {t("vulnerabilities.empty.load_more")}
              </Button>
            ) : hasNarrowingFilters ? (
              <Button
                variant="outline"
                size="sm"
                onClick={clearAllFilters}
                data-testid="vulnerabilities-empty-clear-filters"
              >
                {t("vulnerabilities.empty.clear_filters")}
              </Button>
            ) : onScan ? (
              <Button
                size="sm"
                onClick={onScan}
                data-testid="vulnerabilities-empty-scan"
              >
                {t("vulnerabilities.empty.run_scan")}
              </Button>
            ) : undefined
          }
        />
      ) : null}

      {!listLoading &&
      !vulnerabilities.isError &&
      items.length > 0 ? (
        // User-test follow-up — the row needs a pinned inner width to render
        // every cell without the flex-1 Component column collapsing the
        // fixed-width cells' visible position. Same pattern ComponentsTab
        // uses: pin the inner width and let the outer wrapper scroll
        // horizontally instead of column-hiding.
        //
        // G0-5 — the floor was 1250 px and the columns had outgrown it three
        // times (Title w-56, Discovered w-28, SLA due w-36 were each added
        // without raising it). The header, being a plain flex row, absorbed
        // the shortfall by shrinking its cells; the rows, whose inner button
        // had `min-width: auto`, refused to and overflowed the track instead.
        // The two disagreed by 327 px at the last column — "Discovered" sat
        // above the SLA values — and the misalignment is visible in the
        // committed 1440 px baseline, so it shipped.
        //
        // The floor below is the sum of the declared widths of the columns
        // that are showing, computed by `vulnTrackMinWidth`. It used to be a
        // fixed 1740 px for every column, which made the default set scroll
        // at 1440 px even after columns were hidden.
        // `tests/e2e/tableColumnAlignment.spec.ts` fails if a column's class
        // and its entry in VULN_COLUMN_WIDTH_PX (lib/vulnColumnLayout) drift; that check is
        // the reason a stale floor cannot silently return.
        //
        // DA-3: one scroll area for both axes, so the header row stays at
        // the top and the select and CVE cells stay at the left while the
        // rest scrolls under them (BomLens components-table.css). Virtuoso
        // scrolls this element instead of one of its own; a scroller of its
        // own would sit between the cells and this area, and a sticky cell
        // sticks to its nearest scroller.
        <div
          ref={setScrollParent}
          className="overflow-auto"
          style={{ height: "calc(100vh - var(--layout-header) - 280px)" }}
          data-testid="vulnerabilities-scroll"
        >
          <div
            className="flex flex-col"
            style={{ minWidth: vulnTrackMinWidth(visibleColumns) }}
            data-testid="vulnerabilities-track"
            // G0-5 backlog — this is the table. Before it, the header and the
            // rows were flex `div`s with no relationship a screen reader could
            // use: no way to move by column, and nowhere valid to put
            // `aria-sort`, which is why that attribute had been sitting on a
            // button doing nothing.
            //
            // `aria-rowcount` is the size of the RESULT SET, not of the DOM.
            // Under virtualization those differ by design, and the whole point
            // of the attribute is to let assistive technology say "row 40 of
            // 64" while only a dozen rows exist.
            role="table"
            aria-label={t("vulnerabilities.table_aria", {
              defaultValue: "Vulnerability findings",
            })}
            aria-rowcount={total + 1}
          >
            <VulnerabilitiesTableHeader
              allSelected={
                items.length > 0 &&
                items.every((it) => selectedIds.has(it.id))
              }
              someSelected={
                items.some((it) => selectedIds.has(it.id)) &&
                !items.every((it) => selectedIds.has(it.id))
              }
              disabled={selectionDisabled}
              disabledTitle={selectionTitle}
              currentSort={currentSort}
              onSortChange={handleSortChange}
              visibleColumns={visibleColumns}
              onToggleAll={(checked) => {
                if (checked) {
                  // Select-all is single-page (D-bulk). Truncate to the cap if
                  // the page is larger than what one bulk call can carry.
                  const pageIds = items
                    .slice(0, BULK_TRANSITION_MAX)
                    .map((it) => it.id);
                  setSelectedIds(new Set(pageIds));
                } else {
                  clearSelection();
                }
              }}
            />
            <div
              data-testid="vulnerabilities-virtual"
              data-total={shownTotal}
              data-loaded={items.length}
            >
              <Virtuoso
                components={VIRTUOSO_TABLE_BODY}
                customScrollParent={scrollParent ?? undefined}
                data={items}
                endReached={() => {
                  if (
                    vulnerabilities.hasNextPage &&
                    !vulnerabilities.isFetchingNextPage
                  ) {
                    void vulnerabilities.fetchNextPage();
                  }
                }}
                itemContent={(index, item) => (
                  <VulnerabilityRow
                    vulnerability={item}
                    rowIndex={index}
                    selected={selectedIds.has(item.id)}
                    selectionDisabled={selectionDisabled}
                    selectionTitle={selectionTitle}
                    visibleColumns={visibleColumns}
                    currentUserId={currentUserId}
                    onToggleSelected={(checked) =>
                      toggleSelection(item.id, checked)
                    }
                    onSelect={() => setDrawerVuln(item.id)}
                    explained={explained.has(item.id)}
                    onExplain={() => toggleExplained(item.id)}
                  />
                )}
              />
            </div>
          </div>
        </div>
      ) : null}
        </>
      ) : (
        <UpgradeClustersSection
          query={upgradeClusters}
          clusters={clusters}
          totalFindings={upgradeClusters.data?.total_findings ?? 0}
          totalClusters={upgradeClusters.data?.total_clusters ?? 0}
          truncated={upgradeClusters.data?.truncated ?? false}
          onOpenFinding={setDrawerVuln}
        />
      )}

      <VulnerabilityDrawer
        open={drawerOpen}
        findingId={drawerId}
        projectId={projectId}
        // The raw role: the drawer reads a missing one as `developer` for the
        // triage buttons, but offers no exception request until it is known.
        projectRole={overview.data?.current_user_role}
        readOnly={readOnly}
        onOpenChange={(open) => {
          if (!open) setDrawerVuln(null);
        }}
      />

      {/* W4-C #22 — Remediation slot. The collapsible panel keeps the table
          above as the primary surface while exposing the npm dry-run preview
          and team-admin PR creation in one place. Skip in historical mode so
          a user looking at an old snapshot can't queue a PR against a
          stale findings set. */}
      {!readOnly ? (
        <VulnerabilitiesRemediationPanel projectId={projectId} />
      ) : null}
    </div>
  );
}

/**
 * The left part of a row that stays in view when the table scrolls sideways:
 * the select box and the CVE id. It reaches over the row's 24 px left padding
 * with an opaque background, so the scrolled cells pass under it. Callers add
 * the background, which follows the row's hover and selection.
 */
const STICKY_LEAD_CLASS =
  "sticky left-0 z-[1] -ml-6 flex shrink-0 items-center gap-3 self-stretch pl-6";

interface UpgradeClustersSectionProps {
  query: { isLoading: boolean; isError: boolean; error: unknown };
  clusters: UpgradeCluster[];
  totalFindings: number;
  /**
   * Totals for the whole scan, which is not the same as the list once the
   * list is a page. The summary counts these, never `clusters.length`.
   */
  totalClusters: number;
  truncated: boolean;
  onOpenFinding: (findingId: string) => void;
}

/**
 * W9-#53 — grouped ("By upgrade") view. Owns the same loading / error / empty
 * chrome the flat list uses (skeletons, destructive alert, EmptyState) plus a
 * summary band reading "Upgrades: N · Findings they resolve: M", then hands the sorted
 * clusters to {@link UpgradeClusterList}. Clicking a finding inside a cluster
 * opens the SAME shared drawer via `onOpenFinding`.
 */
function UpgradeClustersSection({
  query,
  clusters,
  totalFindings,
  totalClusters,
  truncated,
  onOpenFinding,
}: UpgradeClustersSectionProps) {
  const { t } = useTranslation("project_detail");

  if (query.isLoading) {
    return (
      <div
        className="flex flex-col gap-2 px-4 py-3"
        data-testid="vulnerabilities-upgrade-loading"
      >
        {Array.from({ length: 6 }).map((_, i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    );
  }

  if (query.isError) {
    return (
      <div className="px-6 py-6">
        <Alert variant="destructive" data-testid="vulnerabilities-upgrade-error">
          <AlertDescription>
            {problemMessage(query.error, t, {
              action: "vulnerabilities.errors.load_failed",
            })}
          </AlertDescription>
        </Alert>
      </div>
    );
  }

  if (clusters.length === 0) {
    return (
      <EmptyState
        data-testid="vulnerabilities-upgrade-empty"
        className="m-6"
        icon={<PackageIcon />}
        title={t("vulnerabilities.upgrade_cluster.empty.title")}
        description={t("vulnerabilities.upgrade_cluster.empty.subtitle")}
      />
    );
  }

  return (
    <div className="flex flex-1 flex-col">
      <div
        className="flex items-center justify-between border-b border-border/60 px-6 py-2 text-xs text-muted-foreground"
        data-testid="vulnerabilities-upgrade-summary"
        data-clusters={totalClusters}
        data-findings={totalFindings}
        data-shown={clusters.length}
        data-truncated={truncated ? "true" : "false"}
      >
        <span>
          {truncated
            ? t("vulnerabilities.upgrade_cluster.summary_truncated", {
                shown: clusters.length,
                clusters: totalClusters,
                findings: totalFindings,
              })
            : t("vulnerabilities.upgrade_cluster.summary_count", {
                clusters: totalClusters,
                findings: totalFindings,
              })}
        </span>
      </div>
      <UpgradeClusterList clusters={clusters} onOpenFinding={onOpenFinding} />
    </div>
  );
}

interface VulnerabilitiesTableHeaderProps {
  allSelected: boolean;
  someSelected: boolean;
  disabled?: boolean;
  /** Why selection is off, when the reason is the role (shown on hover). */
  disabledTitle?: string;
  currentSort: SortState | null;
  onSortChange: (next: SortState | null) => void;
  /**
   * W9 #52 — column ids the user has chosen to show. `cve_id` + `severity`
   * are always present (the ColumnsPicker disables their checkboxes); other
   * columns are conditionally rendered.
   */
  visibleColumns: Set<string>;
  onToggleAll: (checked: boolean) => void;
}

function VulnerabilitiesTableHeader({
  allSelected,
  someSelected,
  disabled = false,
  disabledTitle,
  currentSort,
  onSortChange,
  visibleColumns,
  onToggleAll,
}: VulnerabilitiesTableHeaderProps) {
  const { t } = useTranslation("project_detail");
  return (
    <div
      // W11-C polish — table header lands on the px-6 gutter shared by
      // distribution cards / summary band / rows (Vercel deployments-1 axis).
      // Background uses the canonical --muted token (no /30 opacity hack),
      // border-bottom softened via /60 so the seam reads as part of the
      // table chrome, and tracking-wider matches the SortableColumnHeader
      // chip typography. Height stays 32 px (compact identity).
      //
      // G0-5 — `gap-3`, not `gap-2`. The rows put `gap-3` between their cells
      // and the header put `gap-2`, so every column after the first drifted a
      // further 4 px from its data — 36 px of the total misalignment came from
      // this one character. The gutter is now the same value in all three
      // places that use it (here, the row container, the row's inner button).
      className="sticky top-0 z-[2] flex items-center gap-3 border-b border-border/60 bg-muted px-6 text-xs font-semibold text-muted-foreground"
      style={{ height: "32px" }}
      data-testid="vulnerabilities-header"
      // The header row of the table declared on the track above. `table` may
      // own a `row` directly, so this needs no `rowgroup` wrapper; the body
      // does need one, because Virtuoso puts its own elements in between.
      role="row"
      aria-rowindex={1}
    >
      {/* The fixed part: the select box and the CVE id stay at the left
          edge while the other columns scroll. It covers the row's left
          padding too, so nothing shows through beside it. */}
      <div
        className={cn(STICKY_LEAD_CLASS, "bg-muted")}
        data-testid="vulnerabilities-header-fixed"
      >
      <span className="w-4" role="columnheader" title={disabledTitle}>
        <Checkbox
          data-testid="vulnerabilities-select-all"
          aria-label={t("vulnerabilities.bulk.select_all_aria")}
          checked={allSelected}
          // Mixed state when some (but not all) rows on the page are selected.
          indeterminate={someSelected && !allSelected}
          onChange={(e) => onToggleAll(e.currentTarget.checked)}
          disabled={disabled}
        />
      </span>
      {/* User-test follow-up — column order: CVE / Component / Severity /
          CVSS / EPSS / Reachability / Status. The Summary column was
          dropped from the row (drawer carries the full summary); the
          row's last column is now Status. Component is sortable.
          W11-C — non-sortable CVE label inherits the strip's typography
          (semibold, muted) from the parent, so the cell needs
          no extra class. */}
      <span className="w-44" role="columnheader">
        {t("vulnerabilities.column.cve_id")}
      </span>
      </div>
      {/* M-27 — Title column (source: list `summary`). Not sortable: the
          backend exposes no summary sort key, so the header is a plain label
          like CVE. */}
      {visibleColumns.has("priority") ? (
        <span
          className="w-44"
          data-testid="vulnerabilities-header-cell-priority"
          role="columnheader"
        >
          {t("vulnerabilities.column.priority")}
        </span>
      ) : null}
      {visibleColumns.has("title") ? (
        <span
          className="w-56"
          data-testid="vulnerabilities-header-cell-title"
          role="columnheader"
        >
          {t("vulnerabilities.column.title")}
        </span>
      ) : null}
      {visibleColumns.has("component") ? (
        <span
          className="flex-1 min-w-[200px]"
          data-testid="vulnerabilities-header-cell-component"
          role="columnheader"
          aria-sort={ariaSortFor("component", currentSort)}
        >
          <SortableColumnHeader
            column="component"
            label={t("vulnerabilities.column.component")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-component"
          />
        </span>
      ) : null}
      <span
        className="w-24"
        role="columnheader"
        aria-sort={ariaSortFor("severity", currentSort)}
      >
        <SortableColumnHeader
          column="severity"
          label={t("vulnerabilities.column.severity")}
          currentSort={currentSort}
          onSort={onSortChange}
          testId="vulnerabilities-sort-header-severity"
        />
      </span>
      {visibleColumns.has("cvss") ? (
        <span
          className="w-14 text-right"
          data-testid="vulnerabilities-header-cell-cvss"
          role="columnheader"
          aria-sort={ariaSortFor("cvss", currentSort)}
        >
          <SortableColumnHeader
            column="cvss"
            label={t("vulnerabilities.column.cvss")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-cvss"
          />
        </span>
      ) : null}
      {visibleColumns.has("epss") ? (
        <span
          className="w-16 text-right"
          data-testid="vulnerabilities-header-cell-epss"
          role="columnheader"
          aria-sort={ariaSortFor("epss", currentSort)}
          title={t("vulnerabilities.epss.tooltip", {
            defaultValue:
              "EPSS — probability this CVE is exploited in the wild within 30 days. Complements CVSS (severity).",
          })}
        >
          <SortableColumnHeader
            column="epss"
            label={t("vulnerabilities.column.epss", { defaultValue: "EPSS" })}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-epss"
          />
        </span>
      ) : null}
      {visibleColumns.has("reachable") ? (
        <span
          className="w-28"
          data-testid="vulnerabilities-header-cell-reachable"
          role="columnheader"
          aria-sort={ariaSortFor("reachable", currentSort)}
        >
          <SortableColumnHeader
            column="reachable"
            label={t("vulnerabilities.column.reachable")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-reachable"
          />
        </span>
      ) : null}
      {/* X1 — SLA due column (source: `sla_due_date` + `sla_status`).
          Sortable via the backend's `sla_due` key: asc = most urgent first,
          rows without an SLA always last (NULLS LAST). */}
      {visibleColumns.has("sla_due") ? (
        <span
          className="w-44"
          data-testid="vulnerabilities-header-cell-sla-due"
          role="columnheader"
          aria-sort={ariaSortFor("sla_due", currentSort)}
        >
          <SortableColumnHeader
            column="sla_due"
            label={t("vulnerabilities.column.sla_due")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-sla-due"
          />
        </span>
      ) : null}
      {/* ER28b: Owner column (source: `assignee_user_id`). Display only,
          not sortable: see the catalog entry above for why sorting this
          column would move a correlated-subquery evaluation below the
          LIMIT. Order matches the row: right after SLA due, before
          Status. */}
      {visibleColumns.has("assignee") ? (
        <span
          className="w-32"
          data-testid="vulnerabilities-header-cell-assignee"
          role="columnheader"
        >
          {t("vulnerabilities.column.assignee")}
        </span>
      ) : null}
      {visibleColumns.has("status") ? (
        <span
          className="w-32"
          data-testid="vulnerabilities-header-cell-status"
          role="columnheader"
          aria-sort={ariaSortFor("status", currentSort)}
        >
          <SortableColumnHeader
            column="status"
            label={t("vulnerabilities.column.status")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-status"
          />
        </span>
      ) : null}
      {/* M-27 — Discovered column (source: `discovered_at`). The sort key
          `discovered_at` was already in VALID_SORT — the header just wires
          it to the existing SortableColumnHeader cycle. */}
      {visibleColumns.has("discovered") ? (
        <span
          className="w-28"
          data-testid="vulnerabilities-header-cell-discovered"
          role="columnheader"
          aria-sort={ariaSortFor("discovered_at", currentSort)}
        >
          <SortableColumnHeader
            column="discovered_at"
            label={t("vulnerabilities.column.discovered")}
            currentSort={currentSort}
            onSort={onSortChange}
            testId="vulnerabilities-sort-header-discovered"
          />
        </span>
      ) : null}
    </div>
  );
}

interface VulnerabilityRowProps {
  vulnerability: VulnerabilityListItem;
  rowIndex: number;
  selected: boolean;
  selectionDisabled?: boolean;
  /** Why selection is off, when the reason is the role (shown on hover). */
  selectionTitle?: string;
  /** W9 #52 — controlled by the ColumnsPicker. See `VULN_COLUMNS_STORAGE_KEY`. */
  visibleColumns: Set<string>;
  /**
   * The signed-in user, so a row they own reads as "assigned to you".
   *
   * Threaded down rather than read from the store here: rows are virtualized,
   * and a store subscription per row buys nothing when every row wants the
   * same value.
   */
  currentUserId: string | null;
  onToggleSelected: (checked: boolean) => void;
  onSelect: () => void;
  /** The priority explanation under the row is open. */
  explained: boolean;
  onExplain: () => void;
}

function VulnerabilityRow({
  vulnerability,
  rowIndex,
  selected,
  selectionDisabled = false,
  selectionTitle,
  visibleColumns,
  currentUserId,
  onToggleSelected,
  onSelect,
  explained,
  onExplain,
}: VulnerabilityRowProps) {
  const { t } = useTranslation("project_detail");
  const detailsId = `vulnerability-priority-${vulnerability.id}`;
  return (
    <>
    <div
      data-testid="vulnerability-row"
      data-finding-id={vulnerability.id}
      data-cve-id={vulnerability.cve_id}
      data-row-index={rowIndex}
      data-selected={selected ? "true" : "false"}
      // G0-5 backlog — a real row in a real table.
      //
      // `aria-rowindex` is 1-based and counts the header, so the first data
      // row is 2. It is the index in the WHOLE result set, not in the rendered
      // window: that is the point of the attribute under virtualization —
      // "row 40 of 64" stays true while only a dozen rows exist in the DOM.
      //
      // The click moved here from the button that used to wrap most of the
      // cells. That button could not stay: a `row` owns `cell`s, and a button
      // spanning nine of them is not one. The keyboard path lives in the CVE
      // cell now, which is a cell a `row` can legitimately own.
      role="row"
      aria-rowindex={rowIndex + 2}
      onClick={onSelect}
      className={cn(
        // W11-C polish — Vercel deployments-1 row tone. The row sits on
        // bg-card so it reads as a white surface against the off-white
        // canvas; hover lifts the `--accent` muted tint via the Linear
        // motion tokens. Border softened to /60 so the seam stays light at
        // 40 px density. Selected state uses the same accent token (no /30
        // opacity hack) so the visual carries on to dark mode forward-compat.
        // G0-5 — `gap-3` here too, so the checkbox-to-CVE gutter matches the
        // header's. See the header's note on the 4 px-per-column drift.
        ROW_ACTIONS_ROW_CLASS,
        "flex w-full items-center gap-3 border-b border-border/60 bg-card px-6 text-left text-sm transition-colors duration-fast ease-out-soft hover:bg-accent",
        selected ? "bg-accent" : undefined,
      )}
      style={{ height: "var(--table-row)" }}
    >
      <div
        className={cn(
          STICKY_LEAD_CLASS,
          "bg-card group-hover/row:bg-accent",
          selected ? "bg-accent" : undefined,
        )}
      >
      <span
        className="w-4"
        role="cell"
        data-testid="vulnerability-row-checkbox-cell"
        title={selectionTitle}
      >
        <Checkbox
          data-testid="vulnerability-row-checkbox"
          aria-label={`select-${vulnerability.cve_id}`}
          checked={selected}
          disabled={selectionDisabled}
          onChange={(e) => onToggleSelected(e.currentTarget.checked)}
          onClick={(e) => {
            // Stop the row body's click handler from also opening the drawer
            // when the user is just toggling selection.
            e.stopPropagation();
          }}
        />
      </span>
      {/* Column order matches the header above:
          CVE / Component / Severity / CVSS / EPSS / Reachability /
          Summary / Status. License lives in the drawer only — user-test
          feedback flagged the row license column as noise.
          W9 #52 — each optional cell is gated on `visibleColumns`; required
          ids (`cve_id`, `severity`) always render. */}
      {/* KEV feature — the CVE cell pairs the id with a compact KEV badge
          when the CVE sits in the CISA catalog. The badge carries its own
          "KEV" text label (color is never the only signal); the due date
          rides on its tooltip so the 40px row stays quiet. */}
      <span
        className="flex w-44 min-w-0 items-center gap-1.5"
        role="cell"
        data-testid="vulnerability-row-cve"
        data-kev={vulnerability.kev ? "true" : "false"}
      >
        {/* G0-5 — the keyboard path into the drawer. It used to be a button
            wrapping nine cells, which a `row` cannot own; here it is one
            control in the identifier cell. `stopPropagation` keeps the row's own click from
            firing a second time on top of this one. */}
        <button
          type="button"
          data-testid="vulnerability-row-open"
          onClick={(e) => {
            e.stopPropagation();
            onSelect();
          }}
          title={vulnerability.cve_id}
          className="truncate rounded-sm font-mono text-xs hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1"
        >
          {vulnerability.cve_id}
        </button>
        <KevBadge
          kev={vulnerability.kev}
          dueDate={vulnerability.kev_due_date}
          className="shrink-0 px-1.5 py-0 text-xs"
        />
        <RowActions className="ml-auto shrink-0">
          <CopyButton
            value={vulnerability.cve_id}
            label={t("vulnerabilities.column.cve_id")}
            data-testid="vulnerability-row-copy-cve"
          />
        </RowActions>
      </span>
      </div>
      {visibleColumns.has("priority") ? (
        <span className="flex w-44 min-w-0" role="cell">
          <PriorityCell
            fields={vulnerability}
            expanded={explained}
            onToggle={onExplain}
            controls={detailsId}
            subject={vulnerability.cve_id}
          />
        </span>
      ) : null}
      {visibleColumns.has("title") ? (
        <TitleCell summary={vulnerability.summary} />
      ) : null}
      {visibleColumns.has("component") ? (
        <ComponentColumnCell
          name={vulnerability.affected_component_name}
          version={vulnerability.affected_component_version}
          count={vulnerability.affected_component_count}
        />
      ) : null}
      <span className="w-24" role="cell">
        <SeverityBadge severity={vulnerability.severity} />
      </span>
      {visibleColumns.has("cvss") ? (
        <span
          className="w-14 text-right font-mono text-xs tabular-nums"
          role="cell"
          data-testid="vulnerability-row-cvss"
        >
          {vulnerability.cvss_score != null
            ? vulnerability.cvss_score.toFixed(1)
            : "—"}
        </span>
      ) : null}
      {visibleColumns.has("epss") ? (
        <EpssCell
          score={vulnerability.epss_score}
          percentile={vulnerability.epss_percentile}
        />
      ) : null}
      {visibleColumns.has("reachable") ? (
        <span
          className="flex w-28 items-center"
          role="cell"
          data-testid="vulnerability-row-reachability"
          data-reachable={
            vulnerability.reachable == null
              ? "unknown"
              : String(vulnerability.reachable)
          }
        >
          <ReachabilityBadge
            reachable={vulnerability.reachable}
            source={vulnerability.reachability_source}
          />
        </span>
      ) : null}
      {visibleColumns.has("sla_due") ? (
        <SlaDueCell
          status={vulnerability.sla_status}
          dueDate={vulnerability.sla_due_date}
          dueSource={vulnerability.due_source}
          manualDueOn={vulnerability.manual_due_on ?? null}
        />
      ) : null}
      {visibleColumns.has("assignee") ? (
        <span
          className="flex w-32 items-center"
          role="cell"
          data-testid="vulnerability-row-assignee"
        >
          <AssigneeBadge
            assigneeUserId={vulnerability.assignee_user_id}
            assigneeIsActive={vulnerability.assignee_is_active}
            currentUserId={currentUserId}
          />
        </span>
      ) : null}
      {visibleColumns.has("status") ? (
        <span className="flex w-32 items-center gap-1" role="cell">
          <VulnerabilityStatusBadge status={vulnerability.status} />
          <LifecycleMarkers vulnerability={vulnerability} />
          {vulnerability.analysis_source === "vex_import" ? (
            <VexProvenanceMarker />
          ) : null}
        </span>
      ) : null}
      {visibleColumns.has("discovered") ? (
        <DiscoveredCell discoveredAt={vulnerability.discovered_at} />
      ) : null}
    </div>
    {visibleColumns.has("priority") &&
    explained &&
    vulnerability.priority_tier ? (
      // A continuation of the row above, so it carries that row's index; the
      // count stays the size of the result set.
      <div
        role="row"
        aria-rowindex={rowIndex + 2}
        className="border-b border-border/60 bg-muted/20"
        data-testid="priority-row-expansion"
      >
        <div role="cell" aria-colspan={renderedColumnCount(visibleColumns)}>
          {/* Stays in view while the table scrolls sideways. */}
          <PriorityDetails
            id={detailsId}
            fields={vulnerability}
            className="sticky left-0 max-w-3xl px-6"
          />
        </div>
      </div>
    ) : null}
    </>
  );
}

interface TitleCellProps {
  /** Advisory summary from the list payload — may be null on sparse CVEs. */
  summary: string | null;
}

/**
 * Title table cell (M-27) — renders the finding's advisory `summary` as a
 * single truncated line at 40px density. The full text is folded into the
 * `title` tooltip; a null summary renders the same em-dash placeholder the
 * CVSS / EPSS cells use, never an empty gap.
 */
function TitleCell({ summary }: TitleCellProps) {
  const hasSummary = summary != null && summary.length > 0;
  return (
    <span
      className={cn(
        "w-56 truncate text-xs",
        hasSummary ? "text-foreground" : "text-muted-foreground",
      )}
      role="cell"
      data-testid="vulnerability-row-title"
      title={hasSummary ? summary : undefined}
    >
      {hasSummary ? summary : "—"}
    </span>
  );
}

interface DiscoveredCellProps {
  /** ISO-8601 instant the finding was first persisted. Always on the wire. */
  discoveredAt: string;
}

/**
 * Discovered table cell (M-27) — relative timestamp via the shared
 * `RelativeTime` component (same pattern across the product), which renders a
 * semantic `<time>` carrying the absolute instant in its `title` tooltip for
 * auditors. The outer span keeps the `data-discovered-at` harness hook.
 */
function DiscoveredCell({ discoveredAt }: DiscoveredCellProps) {
  const { i18n } = useTranslation("project_detail");
  return (
    <span
      className="w-28 truncate text-xs text-muted-foreground"
      role="cell"
      data-testid="vulnerability-row-discovered"
      data-discovered-at={discoveredAt}
    >
      {/* B3: `resolvedLanguage`, as every other call site. `language` keeps
          the raw tag, so `ko-KR` falling back to `ko` formats differently
          here than in the row beside it. */}
      <RelativeTime value={discoveredAt} locale={i18n.resolvedLanguage} />
    </span>
  );
}

interface SlaDueCellProps {
  /** Server-computed SLA state — rendered verbatim, never recomputed. */
  status: SlaStatus | null;
  /** SLA due instant (ISO-8601) or `null` when the severity has no SLA. */
  dueDate: string | null;
  /** Which deadline governs; `manual` shows the person's deadline label. */
  dueSource?: "sla" | "manual" | null;
  /**
   * A date a person set on a finding without an SLA deadline (the server's
   * `manual_due_on`): shown with its own label instead of the placeholder,
   * never with the SLA badge.
   */
  manualDueOn?: string | null;
}

/**
 * SLA due table cell (X1). Renders the {@link SlaBadge} with the due date
 * inline (state label + date — the column IS the deadline, so hiding the
 * date behind a tooltip would defeat it). Findings without an SLA
 * (info / unknown severity → `sla_status === null`) render the same em-dash
 * placeholder the CVSS / EPSS cells use, never an empty gap.
 */
function SlaDueCell({
  status,
  dueDate,
  dueSource = null,
  manualDueOn = null,
}: SlaDueCellProps) {
  const { t } = useTranslation("project_detail");
  return (
    <span
      className="flex w-44 min-w-0 items-center"
      role="cell"
      data-testid="vulnerability-row-sla"
      data-sla-status={status ?? "none"}
    >
      {status != null ? (
        <SlaBadge
          status={status}
          dueDate={dueDate}
          dueSource={dueSource}
          showDueDate
          bareDueDate
        />
      ) : manualDueOn != null ? (
        <PersonDueDate date={manualDueOn} compact />
      ) : (
        <span
          className="font-mono text-xs text-muted-foreground"
          title={t("vulnerabilities.sla.empty")}
        >
          —
        </span>
      )}
    </span>
  );
}

interface EpssCellProps {
  score: number | null;
  percentile: number | null;
}

/**
 * EPSS table cell. Renders the score as a one-decimal percentage in the mono
 * accent font and folds the percentile ("Top N%") into the title tooltip so
 * the compact 40px row stays narrow. A missing score renders the em-dash
 * placeholder — never "0%".
 */
function EpssCell({ score, percentile }: EpssCellProps) {
  const { t } = useTranslation("project_detail");
  const formattedScore = formatEpssScore(score);
  const percentileLabel = epssPercentileLabel(percentile);
  const formattedPercentile = percentileLabel
    ? t(percentileLabel.key, percentileLabel.params)
    : null;

  if (formattedScore == null) {
    return (
      <span
        className="w-16 text-right font-mono text-xs tabular-nums text-muted-foreground"
        role="cell"
        data-testid="vulnerability-row-epss"
        data-epss-empty="true"
        title={t("vulnerabilities.epss.empty", {
          defaultValue: "No EPSS data for this CVE",
        })}
      >
        {EPSS_EMPTY}
      </span>
    );
  }

  // Percentile becomes the tooltip — "97.3% · Top 9%" — so triagers can read
  // the rank without widening the column.
  const tooltip =
    formattedPercentile != null
      ? t("vulnerabilities.epss.cell_tooltip", {
          score: formattedScore,
          percentile: formattedPercentile,
          defaultValue: "{{score}} · {{percentile}} most likely to be exploited",
        })
      : formattedScore;

  return (
    <span
      className="w-16 text-right font-mono text-xs tabular-nums"
      role="cell"
      data-testid="vulnerability-row-epss"
      data-epss-score={score ?? undefined}
      title={tooltip}
    >
      {formattedScore}
    </span>
  );
}

interface ComponentColumnCellProps {
  /** Pinned cv name. Backend may return null on legacy rows (cv deleted). */
  name: string | null;
  /** Pinned cv version string. */
  version: string | null;
  /**
   * Distinct cvs affected by this CVE in the scan (the row is one of them).
   * Drives the `+N-1` suffix when the CVE bundles more than one cv.
   */
  count: number;
}

/**
 * Component@Version cell — replaces the old standalone "Affected count"
 * column. Renders the FK-pinned cv as `name@version` in the mono accent so
 * package names stand out, then appends `+N-1` when the CVE touches more
 * cvs (the drawer still carries the full list via `affected_components`).
 * A row missing both name and version renders the localized dash so empty
 * cells are obvious — never the bare string "null@null".
 *
 * The count badge stays inline (not stacked) so the column doubles as
 * "Affected": triagers reading the list see at a glance whether the CVE
 * touches one or many packages without opening the drawer.
 */
function ComponentColumnCell({ name, version, count }: ComponentColumnCellProps) {
  const { t } = useTranslation("project_detail");
  const hasIdentity = name != null && version != null;
  const label = hasIdentity
    ? `${name}@${version}`
    : t("components.license.unknown_dash");
  const remainder = Math.max(0, count - 1);
  // tabular-nums on the suffix keeps "+9" / "+99" aligned across rows.
  return (
    <span
      className="flex flex-1 min-w-[200px] items-center gap-1 truncate"
      role="cell"
      data-testid="vulnerability-row-component"
      data-component-name={name ?? ""}
      data-component-version={version ?? ""}
      data-affected-count={count}
      title={hasIdentity ? label : undefined}
    >
      <span
        className={cn(
          "truncate font-mono text-xs",
          hasIdentity ? "text-foreground" : "text-muted-foreground",
        )}
      >
        {label}
      </span>
      {remainder > 0 ? (
        <span
          className="shrink-0 rounded bg-muted px-1 text-xs tabular-nums text-muted-foreground"
          data-testid="vulnerability-row-component-more"
          title={t("vulnerabilities.column.affected_more_count_tooltip", {
            count: remainder,
            defaultValue:
              "{{count}} more components also affected (see drawer)",
          })}
        >
          {t("vulnerabilities.column.affected_more_count", {
            count: remainder,
            defaultValue: "+{{count}}",
          })}
        </span>
      ) : null}
    </span>
  );
}

/**
 * Small "VEX" marker shown beside a finding's status badge when the status was
 * driven by a VEX import (`analysis_source === "vex_import"`). An outlined
 * label with the literal word "VEX", neutral like other data labels.
 */
/**
 * Stage 2b: what the current view adds beside the status in a 40 px row. A
 * person icon when the person's verdict differs from the status (the default
 * branch resolved a finding a person had called exploitable), a history icon
 * when the finding came back after it was resolved. Icons only, so the
 * column keeps its width; the words ride on the tooltip and for screen
 * readers. A past scan's row has neither (its status is the person's verdict,
 * and the lifecycle is not read there).
 */
function LifecycleMarkers({ vulnerability }: { vulnerability: VulnerabilityListItem }) {
  const { t } = useTranslation("project_detail");
  const verdict = differingVerdict(vulnerability);
  const reopened = vulnerability.reopened_count ?? 0;
  if (verdict == null && reopened === 0) return null;
  const verdictText =
    verdict != null
      ? t("vulnerabilities.lifecycle.verdict_marker", {
          status: t(`vulnerabilities.status.${verdict}`),
        })
      : null;
  const reopenedText =
    reopened > 0 ? t("vulnerabilities.lifecycle.reopened", { count: reopened }) : null;
  return (
    <span className="inline-flex shrink-0 items-center gap-0.5 text-muted-foreground">
      {verdictText != null ? (
        <span
          data-testid="vulnerability-row-person-verdict"
          data-verdict={verdict ?? undefined}
          title={verdictText}
          className="inline-flex items-center"
        >
          <PersonIcon size={12} aria-hidden />
          <span className="sr-only">{verdictText}</span>
        </span>
      ) : null}
      {reopenedText != null ? (
        <span
          data-testid="vulnerability-row-reopened"
          data-reopened-count={reopened}
          title={reopenedText}
          className="inline-flex items-center"
        >
          <HistoryIcon size={12} aria-hidden />
          <span className="sr-only">{reopenedText}</span>
        </span>
      ) : null}
    </span>
  );
}

function VexProvenanceMarker() {
  const { t } = useTranslation("project_detail");
  return (
    <span
      data-testid="vulnerability-row-vex-marker"
      className="rounded-sm border px-1 text-xs font-semibold text-foreground"
      title={t("vulnerabilities.vex.marker_tooltip")}
    >
      {t("vulnerabilities.vex.marker")}
    </span>
  );
}
