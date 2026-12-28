// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The administration lists: users (admin_user_service), groups
 * (admin_team_service), audit log (admin_audit_service) and scans
 * (admin_scan_service). Each pages with `page`/`page_size` and orders by a
 * time column descending, then the id descending.
 */
import {
  NO_OUTCOME,
  WEBHOOK_OUTCOMES,
  WEBHOOK_PROVIDERS,
} from "@/features/admin/webhooks/api/adminWebhooksApi";
import {
  Refused,
  Unsupported,
  boolParam,
  byInstant,
  byText,
  enumParam,
  ilikeContains,
  instant,
  intParam,
  onlyParams,
  sortRows,
  type Query,
  type Row,
} from "@/lib/demoStatic/lists/core";
import { keysetPage } from "@/lib/demoStatic/lists/securityFindings";
import type {
  ListContext,
  ListHandler,
} from "@/lib/demoStatic/lists/types";

const PAGE_MAX = 1_000_000;
/** `instant()` counts microseconds. */
const MICROSECONDS_PER_DAY = 86_400 * 1_000_000;

function paging(query: Query, size = 50): { page: number; pageSize: number } {
  return {
    page: intParam(query, "page", 1, { min: 1, max: PAGE_MAX }),
    pageSize: intParam(query, "page_size", size, { min: 1, max: 200 }),
  };
}

function newestFirst(rows: Row[], time: (r: Row) => unknown): Row[] {
  return sortRows(rows, [
    { value: time, compare: byInstant, desc: true },
    { value: (r) => r.id, compare: byText, desc: true },
  ]);
}

function slice(rows: Row[], page: number, pageSize: number): Row[] {
  const start = (page - 1) * pageSize;
  return rows.slice(start, start + pageSize);
}

function searchTerm(query: Query, key: string): string | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (raw.length > 255) throw new Unsupported(key);
  const term = raw.trim();
  return term.length > 0 ? term : undefined;
}

function users(full: Row, query: Query, ctx: ListContext): Row {
  onlyParams(query, [
    "page",
    "page_size",
    "role",
    "active",
    "search",
    "activity",
    "unused_days",
  ]);
  const { page, pageSize } = paging(query);
  const role = enumParam(query, "role", [
    "super_admin",
    "group_admin",
    "developer",
    "viewer",
  ]);
  // The other roles filter on membership rows the list does not carry
  // (a developer membership somewhere, whatever the row's own role says).
  if (role !== undefined && role !== "super_admin")
    throw new Unsupported(`role=${role}`);
  const active = boolParam(query, "active");
  const term = searchTerm(query, "search");
  const activity = enumParam(query, "activity", ["unused", "never"]);
  // The server answers 422 for a period without `activity=unused`.
  if (query.get("unused_days") !== undefined && activity !== "unused")
    throw new Unsupported("unused_days");
  let rows = (full.items as Row[]) ?? [];
  // A bundle from before the field cannot answer either filter.
  if (activity && rows.some((r) => !("last_activity_at" in r)))
    throw new Unsupported("activity");
  if (activity === "never")
    rows = rows.filter((r) => r.last_activity_at === null);
  if (activity === "unused") {
    const cutoff = unusedCutoff(query, ctx);
    rows = rows.filter((r) => {
      const at = instant(r.last_activity_at);
      return at !== null && at < cutoff;
    });
  }
  if (active !== undefined) rows = rows.filter((r) => r.is_active === active);
  if (role === "super_admin")
    rows = rows.filter((r) => r.is_superuser === true);
  if (term)
    rows = rows.filter(
      (r) => ilikeContains(r.email, term) || ilikeContains(r.full_name, term),
    );
  // `unused` lists the longest unused first.
  const sorted =
    activity === "unused"
      ? sortRows(rows, [
          { value: (r) => r.last_activity_at, compare: byInstant },
          { value: (r) => r.id, compare: byText },
        ])
      : newestFirst(rows, (r) => r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

/** The instant before which a record counts as unused, in `instant()` units. */
export function unusedCutoff(query: Query, ctx: ListContext): number {
  const days = intParam(query, "unused_days", 90, { min: 1, max: 3650 });
  const captured = ctx.capturedAt ? instant(ctx.capturedAt) : null;
  if (captured === null) throw new Unsupported("unused_days");
  return captured - days * MICROSECONDS_PER_DAY;
}

function teams(full: Row, query: Query): Row {
  onlyParams(query, ["page", "page_size", "search"]);
  const { page, pageSize } = paging(query);
  const term = searchTerm(query, "search");
  let rows = (full.items as Row[]) ?? [];
  if (term) rows = rows.filter((r) => ilikeContains(r.name, term));
  const sorted = newestFirst(rows, (r) => r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

const TARGET_TABLES_PATTERN = /^[a-z_]+$/;
const NAIVE_LOCAL = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(:\d{2}(\.\d{1,6})?)?$/;

/**
 * A `from`/`to` bound. The screen sends the `datetime-local` value with no
 * zone, and the server reads such a value as UTC (its process zone).
 */
function bound(query: Query, key: string): number | undefined {
  const raw = query.get(key);
  if (raw === undefined) return undefined;
  if (!NAIVE_LOCAL.test(raw) && instant(raw) === null)
    throw new Unsupported(key);
  const value = instant(NAIVE_LOCAL.test(raw) ? `${raw}Z` : raw);
  if (value === null) throw new Unsupported(key);
  return value;
}

/**
 * Stored names that mean one table (core/audit_vocabulary.py): asking for one
 * returns the others' rows too. Pinned to the backend through
 * tests/contracts/audit-target-tables.json.
 */
export const AUDIT_SAME_TABLES: readonly (readonly string[])[] = [
  ["groups", "teams"],
];

/** `target_id` / `request_id`, checked the way the server checks them. */
function exactId(query: Query, key: string): string | undefined {
  const raw = query.get(key);
  if (raw === undefined || raw === "") return undefined;
  const value = raw.trim();
  if ([...raw].length > 64 || value === "" || /[\0\r\n]/.test(value))
    throw new Refused(key);
  return value;
}

function audit(full: Row, query: Query): Row {
  onlyParams(query, [
    "page",
    "page_size",
    "actor_user_id",
    "target_table",
    "action",
    "action_match",
    "from",
    "to",
    "target_id",
    "request_id",
  ]);
  const { page, pageSize } = paging(query);
  const targetId = exactId(query, "target_id");
  const requestId = exactId(query, "request_id");
  const actor = query.get("actor_user_id");
  const table = query.get("target_table");
  if (table !== undefined && !TARGET_TABLES_PATTERN.test(table))
    throw new Unsupported("target_table");
  if (targetId !== undefined && table === undefined)
    throw new Refused("target_id");
  const rawAction = query.get("action");
  if (rawAction !== undefined && rawAction.length > 64)
    throw new Unsupported("action");
  const action = rawAction?.trim() || undefined;
  const match =
    enumParam(query, "action_match", ["contains", "exact"]) ?? "contains";
  // `contains` is an unescaped ILIKE, where `%` and `_` are wildcards.
  if (action && match === "contains" && /[%_\\]/.test(action))
    throw new Unsupported("action");
  const from = bound(query, "from");
  const to = bound(query, "to");
  let rows = (full.items as Row[]) ?? [];
  if (actor !== undefined)
    rows = rows.filter((r) => r.actor_user_id === actor.toLowerCase());
  if (table !== undefined) {
    const names = AUDIT_SAME_TABLES.find((g) => g.includes(table)) ?? [table];
    rows = rows.filter((r) => names.includes(String(r.target_table)));
  }
  if (targetId !== undefined)
    rows = rows.filter((r) => r.target_id === targetId);
  if (requestId !== undefined)
    rows = rows.filter((r) => r.request_id === requestId);
  if (action && match === "exact") {
    rows = rows.filter(
      (r) => String(r.action).toLowerCase() === action.toLowerCase(),
    );
  }
  if (action && match === "contains")
    rows = rows.filter((r) => ilikeContains(r.action, action));
  if (from !== undefined)
    rows = rows.filter((r) => (instant(r.created_at) ?? 0) >= from);
  if (to !== undefined)
    rows = rows.filter((r) => (instant(r.created_at) ?? 0) <= to);
  const sorted = newestFirst(rows, (r) => r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
    has_more: page * pageSize < sorted.length,
  };
}

function webhookDeliveries(full: Row, query: Query): Row {
  onlyParams(query, [
    "page",
    "page_size",
    "provider",
    "outcome",
    "project_id",
    "event_type",
    "delivery_id",
    "from",
    "to",
  ]);
  const { page, pageSize } = paging(query);
  const provider = enumParam(query, "provider", [...WEBHOOK_PROVIDERS]);
  const outcome = enumParam(query, "outcome", [
    ...WEBHOOK_OUTCOMES,
    NO_OUTCOME,
  ]);
  const projectId = query.get("project_id")?.toLowerCase();
  const exact = (key: string, max: number): string | undefined => {
    const value = query.get(key);
    // The server refuses these; the demo has no 422 to give.
    if (value !== undefined && (value === "" || value.length > max))
      throw new Unsupported(key);
    return value;
  };
  const eventType = exact("event_type", 64);
  const deliveryId = exact("delivery_id", 128);
  const from = bound(query, "from");
  const to = bound(query, "to");
  let rows = (full.items as Row[]) ?? [];
  if (provider) rows = rows.filter((r) => r.provider === provider);
  if (outcome === NO_OUTCOME)
    rows = rows.filter((r) => r.outcome === null);
  else if (outcome) rows = rows.filter((r) => r.outcome === outcome);
  if (projectId !== undefined)
    rows = rows.filter((r) => r.project_id === projectId);
  if (eventType !== undefined)
    rows = rows.filter((r) => r.event_type === eventType);
  if (deliveryId !== undefined)
    rows = rows.filter((r) => r.delivery_id === deliveryId);
  if (from !== undefined)
    rows = rows.filter((r) => (instant(r.received_at) ?? 0) >= from);
  if (to !== undefined)
    rows = rows.filter((r) => (instant(r.received_at) ?? 0) <= to);
  const sorted = newestFirst(rows, (r) => r.received_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
    has_more: page * pageSize < sorted.length,
  };
}

function scans(full: Row, query: Query): Row {
  onlyParams(query, ["page", "page_size", "status", "kind", "project"]);
  const { page, pageSize } = paging(query);
  const status = enumParam(query, "status", [
    "queued",
    "running",
    "succeeded",
    "failed",
    "cancelled",
  ]);
  const kind = enumParam(query, "kind", ["source", "container", "sbom"]);
  const term = searchTerm(query, "project");
  let rows = (full.items as Row[]) ?? [];
  if (status) rows = rows.filter((r) => r.status === status);
  if (kind) rows = rows.filter((r) => r.kind === kind);
  if (term) rows = rows.filter((r) => ilikeContains(r.project_name, term));
  const sorted = newestFirst(rows, (r) => r.started_at ?? r.created_at);
  return {
    items: slice(sorted, page, pageSize),
    total: sorted.length,
    page,
    page_size: pageSize,
  };
}

export const adminUsers: ListHandler = {
  name: "admin-users",
  answer: (f, q, ctx) => users(f, q, ctx),
};
export const adminTeams: ListHandler = {
  name: "admin-teams",
  answer: (f, q) => teams(f, q),
};
export const adminAudit: ListHandler = {
  name: "admin-audit",
  answer: (f, q) => audit(f, q),
};
export const adminWebhookDeliveries: ListHandler = {
  name: "admin-webhook-deliveries",
  answer: (f, q) => webhookDeliveries(f, q),
};
export const adminScans: ListHandler = {
  name: "admin-scans",
  answer: (f, q) => scans(f, q),
};

/** Task runs (admin_task_service): newest first, keyset paged, no total. */
function taskRuns(full: Row, query: Query): Row {
  onlyParams(query, ["schedule", "task", "celery_task_id", "outcome", "limit", "cursor"]);
  const outcome = enumParam(query, "outcome", [
    "running",
    "succeeded",
    "failed",
    "skipped",
    "retrying",
    "interrupted",
  ] as const);
  const wanted = [
    ["schedule_name", query.get("schedule")],
    ["task_name", query.get("task")],
    ["celery_task_id", query.get("celery_task_id")],
    ["outcome", outcome],
  ] as const;
  const rows = (full.items as Row[]).filter((row) =>
    wanted.every(([field, value]) => value === undefined || row[field] === value),
  );
  const page = keysetPage(newestFirst(rows, (r) => r.started_at), query, {
    fallback: 50,
    max: 100,
  });
  return {
    ...full,
    items: page.items,
    next_cursor: page.next_cursor,
    has_more: page.next_cursor !== null,
  };
}

export const adminTaskRuns: ListHandler = {
  name: "admin-task-runs",
  answer: (f, q) => taskRuns(f, q),
};
