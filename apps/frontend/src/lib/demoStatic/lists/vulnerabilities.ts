// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * GET /v1/projects/{project_id}/vulnerabilities, after
 * `list_project_vulnerabilities` in apps/backend/services/vulnerability_service.py.
 */
import {
  Unsupported,
  byInstant,
  byNumber,
  boolParam,
  byText,
  derivedIds,
  enumParam,
  ilikeContains,
  intParam,
  onlyParams,
  sortRows,
  type Query,
  type Row,
  type SortKey,
} from "@/lib/demoStatic/lists/core";
import type { ListContext, ListHandler } from "@/lib/demoStatic/lists/types";

const SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"];
const STATUSES = [
  "new",
  "analyzing",
  "exploitable",
  "not_affected",
  "false_positive",
  "fixed",
  "suppressed",
];
const LICENSE_CATEGORIES = ["unknown", "allowed", "conditional", "forbidden"];
const SEGMENTS = ["fix_available", "no_fix", "kev", "critical_high"] as const;
type Segment = (typeof SEGMENTS)[number];

/** `_segment_where`: the predicate one segment adds. */
function inSegment(row: Row, segment: Segment): boolean {
  switch (segment) {
    case "fix_available":
      return row.fixed_version != null;
    case "no_fix":
      return row.fixed_version == null;
    case "kev":
      return row.kev === true;
    case "critical_high":
      return row.severity === "critical" || row.severity === "high";
  }
}

const SORTS = [
  "severity",
  "cvss",
  "status",
  "discovered_at",
  "epss",
  "reachable",
  "component",
  "priority",
  "sla_due",
] as const;

/** `_severity_rank_case`: anything else is 0. */
function severityRank(row: Row): number {
  switch (row.severity) {
    case "critical":
      return 5;
    case "high":
      return 4;
    case "medium":
      return 3;
    case "low":
      return 2;
    case "info":
    case "unknown":
      return 1;
    default:
      return 0;
  }
}

function reachRank(row: Row): number {
  if (row.reachable === true) return 2;
  if (row.reachable === null || row.reachable === undefined) return 1;
  return 0;
}

/** A repeated filter with unknown values dropped; `[]` means "matches nothing". */
function cleaned(
  query: Query,
  key: string,
  allowed: string[],
): string[] | null {
  const values = query.all(key);
  if (values.length === 0) return null;
  return values.filter((v) => allowed.includes(v));
}

function sortKeys(sort: (typeof SORTS)[number], desc: boolean): SortKey[] {
  const severityDesc: SortKey = {
    value: severityRank,
    compare: byNumber,
    desc: true,
  };
  switch (sort) {
    case "severity":
      return [{ value: severityRank, compare: byNumber, desc }];
    case "priority":
      return [
        { value: (r) => (r.kev === true ? 1 : 0), compare: byNumber, desc },
        severityDesc,
        {
          value: (r) => r.epss_score,
          compare: byNumber,
          desc: true,
          nulls: "last",
        },
      ];
    case "reachable":
      return [{ value: reachRank, compare: byNumber, desc }, severityDesc];
    case "cvss":
      return [
        {
          value: (r) => r.cvss_score,
          compare: byNumber,
          desc,
          nulls: desc ? "last" : "first",
        },
      ];
    case "epss":
      return [
        { value: (r) => r.epss_score, compare: byNumber, desc, nulls: "last" },
      ];
    case "sla_due":
      return [
        {
          value: (r) => r.sla_due_date,
          compare: byInstant,
          desc,
          nulls: "last",
        },
      ];
    case "status":
      return [{ value: (r) => r.status, compare: byText, desc }];
    case "component":
      return [
        { value: (r) => r.affected_component_name, compare: byText, desc },
      ];
    case "discovered_at":
      return [{ value: (r) => r.discovered_at, compare: byInstant, desc }];
  }
}

function answer(full: Row, query: Query, ctx: ListContext): Row {
  // A bundle captured before the list counted its segments holds no
  // `segment_counts`; the server it was captured from sent none, so neither
  // does this.
  const counted = (counts: Row | undefined): Row =>
    full.segment_counts === undefined ? {} : { segment_counts: counts };
  onlyParams(query, [
    "limit",
    "offset",
    "search",
    "severity",
    "status",
    "license_category",
    "min_epss",
    "reachable",
    "sla",
    "assignee",
    "segment",
    "kev_due",
    "sort",
    "order",
  ]);
  const limit = intParam(query, "limit", 50, { min: 1, max: 500 });
  const offset = intParam(query, "offset", 0, { min: 0 });
  const search = query.get("search");
  if (search !== undefined && search.length > 255)
    throw new Unsupported("search");
  const minEpssRaw = query.get("min_epss");
  const minEpss = minEpssRaw === undefined ? undefined : Number(minEpssRaw);
  if (minEpss !== undefined && !(minEpss >= 0 && minEpss <= 1)) {
    throw new Unsupported("min_epss");
  }
  const reachable = enumParam(query, "reachable", ["true", "false", "unknown"]);
  const sla = enumParam(query, "sla", ["overdue", "imminent", "ok"]);
  const assignee = enumParam(query, "assignee", [
    "me",
    "unassigned",
    "inactive",
  ]);
  const segment = enumParam(query, "segment", SEGMENTS);
  const kevDue = boolParam(query, "kev_due") ?? false;
  const sort = enumParam(query, "sort", SORTS) ?? "severity";
  const order = enumParam(query, "order", ["asc", "desc"]) ?? "desc";

  const empty = {
    items: [],
    total: 0,
    limit,
    offset,
    severity_distribution: {},
    ...counted({ all: 0, ...Object.fromEntries(SEGMENTS.map((s) => [s, 0])) }),
  };
  const all = (full.items as Row[]) ?? [];
  // No succeeded scan: the server returns before reading any filter.
  // Its counts are the full list's own: empty without a scan, zeros for a
  // scan that found nothing.
  if (all.length === 0)
    return { ...empty, ...counted(full.segment_counts as Row | undefined) };
  const severity = cleaned(query, "severity", SEVERITIES);
  if (severity?.length === 0) return empty;
  const status = cleaned(query, "status", STATUSES);
  if (status?.length === 0) return empty;
  const license = cleaned(query, "license_category", LICENSE_CATEGORIES);
  if (license?.length === 0) return empty;

  let rows = all;
  if (search) {
    const term = search.trim();
    rows = rows.filter(
      (r) =>
        ilikeContains(r.cve_id, term) ||
        ilikeContains(r.summary, term) ||
        ilikeContains(r.affected_component_name, term),
    );
  }
  if (severity)
    rows = rows.filter((r) => severity.includes(String(r.severity)));
  if (status) rows = rows.filter((r) => status.includes(String(r.status)));
  if (license) {
    rows = rows.filter((r) =>
      license.includes(String(r.component_license_category)),
    );
  }
  if (minEpss !== undefined) {
    rows = rows.filter(
      (r) => typeof r.epss_score === "number" && r.epss_score >= minEpss,
    );
  }
  if (reachable === "true") rows = rows.filter((r) => r.reachable === true);
  if (reachable === "false") rows = rows.filter((r) => r.reachable === false);
  if (reachable === "unknown") rows = rows.filter((r) => r.reachable == null);
  if (assignee === "me") {
    if (ctx.userId === null)
      throw new Unsupported("assignee=me without a user");
    rows = rows.filter((r) => r.assignee_user_id === ctx.userId);
  }
  if (assignee === "unassigned")
    rows = rows.filter((r) => r.assignee_user_id == null);
  if (assignee === "inactive")
    rows = rows.filter((r) => r.assignee_is_active === false);
  if (sla) rows = rows.filter((r) => r.sla_status === sla);
  if (kevDue) {
    // Open KEV findings due by the end of the window: decided by the clock,
    // so the capture stored the server's ids (`derived` in lists.json).
    const ids = derivedIds(full, "kev_due=1");
    rows = rows.filter((r) => ids.has(r.id as string));
  }
  // Counted over every filter above, the segment itself excepted.
  const segmentCounts: Record<string, number> = { all: rows.length };
  for (const s of SEGMENTS) {
    segmentCounts[s] = rows.filter((r) => inSegment(r, s)).length;
  }
  if (segment) rows = rows.filter((r) => inSegment(r, segment));

  const sorted = sortRows(rows, [
    ...sortKeys(sort, order === "desc"),
    { value: (r) => r.cve_id, compare: byText },
    { value: (r) => r.id, compare: byText },
  ]);
  return {
    items: sorted.slice(offset, offset + limit),
    total: sorted.length,
    limit,
    offset,
    // Over the whole snapshot, whatever the filters (the service's own note).
    severity_distribution: full.severity_distribution,
    ...counted(segmentCounts),
  };
}

export const projectVulnerabilities: ListHandler = {
  name: "project-vulnerabilities",
  answer,
};
