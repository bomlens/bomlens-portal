// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The keyset lists of the findings workflow: a project's security findings
 * (security_finding_read_service.list_findings), a check's holds
 * (security_finding_hold_service.list_holds) and the finding exceptions of a
 * project or a group (finding_exception_service._page).
 *
 * The server pages these with an opaque cursor. The browser makes its own,
 * the position in its ordered rows, and only ever reads back the cursors it
 * made; the screens pass `next_cursor` back as they got it. A cursor of the
 * server's is refused (`Unsupported`), as the server refuses a malformed one.
 * The verify step compares only whether there is a next page
 * (`verify.ts`, `CURSOR_FIELDS`).
 */
import {
  Unsupported,
  boolParam,
  byInstant,
  byNumber,
  byText,
  enumParam,
  intParam,
  onlyParams,
  sortRows,
  type Query,
  type Row,
  type SortKey,
} from "@/lib/demoStatic/lists/core";
import { priorityKeys } from "@/lib/demoStatic/lists/priority";
import { uuidParam } from "@/lib/demoStatic/lists/workspace";
import type { ListContext, ListHandler } from "@/lib/demoStatic/lists/types";

const CURSOR_PREFIX = "static:";

/** `VULN_SEVERITY_VALUES`, worst first: the server ranks them 6..1. */
const SEVERITIES = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
] as const;
const CHECKS = [
  "secret_detection",
  "sast",
  "sca",
  "container",
  "iac",
  "dast",
] as const;
const FINDING_STATUSES = [
  "new",
  "analyzing",
  "exploitable",
  "not_affected",
  "false_positive",
  "suppressed",
  "fixed",
  "none",
] as const;
const SORTS = ["severity", "last_seen", "first_seen", "priority"] as const;
const TIERS = ["urgent", "high", "medium", "low"] as const;
const HOLD_STATUSES = ["open", "released", "dismissed"] as const;
const EXCEPTION_STATUSES = [
  "requested",
  "approved",
  "rejected",
  "expired",
  "revoked",
] as const;

function rank(severity: unknown): number {
  const i = SEVERITIES.indexOf(severity as (typeof SEVERITIES)[number]);
  return i === -1 ? 0 : SEVERITIES.length - i;
}

/** Every value of a repeated parameter, each one of `allowed`. */
function listParam(
  query: Query,
  key: string,
  allowed: readonly string[],
): string[] {
  const values = query.all(key);
  for (const value of values) {
    if (!allowed.includes(value)) throw new Unsupported(`${key}=${value}`);
  }
  return values;
}

/** The page of `rows` after the browser's `cursor`, and the cursor after it. */
export function keysetPage(
  rows: Row[],
  query: Query,
  bounds: { fallback: number; max: number },
): { items: Row[]; next_cursor: string | null } {
  const limit = intParam(query, "limit", bounds.fallback, {
    min: 1,
    max: bounds.max,
  });
  const cursor = query.get("cursor");
  let start = 0;
  if (cursor !== undefined) {
    if (cursor.length > 512 || !cursor.startsWith(CURSOR_PREFIX)) {
      throw new Unsupported("cursor");
    }
    const raw = cursor.slice(CURSOR_PREFIX.length);
    if (!/^\d+$/.test(raw)) throw new Unsupported("cursor");
    start = Number(raw);
  }
  const items = rows.slice(start, start + limit);
  const end = start + items.length;
  return {
    items,
    next_cursor: end < rows.length ? `${CURSOR_PREFIX}${end}` : null,
  };
}

const newestFirst = (time: string): SortKey[] => [
  { value: (r) => r[time], compare: byInstant, desc: true },
  { value: (r) => r.id, compare: byText, desc: true },
];

function findings(full: Row, query: Query, ctx: ListContext): Row {
  onlyParams(query, [
    "check_type",
    "status",
    "severity",
    "assignee",
    "pr_only",
    "include_secondary",
    "excepted",
    "priority_tier",
    "priority_reason",
    "sort",
    "limit",
    "cursor",
  ]);
  const checks = listParam(query, "check_type", CHECKS);
  const statuses = listParam(query, "status", FINDING_STATUSES);
  const severities = listParam(query, "severity", SEVERITIES);
  const assignee = query.get("assignee");
  if (assignee !== undefined && assignee !== "me" && assignee !== "none") {
    // A user id is a filter the screens never send.
    throw new Unsupported(`assignee=${assignee}`);
  }
  const prOnly = boolParam(query, "pr_only");
  const includeSecondary = boolParam(query, "include_secondary") ?? false;
  const excepted = boolParam(query, "excepted");
  const sort = enumParam(query, "sort", SORTS) ?? "severity";
  const tiers = listParam(query, "priority_tier", TIERS);
  const reasons = query.all("priority_reason");

  let rows = (full.items as Row[]) ?? [];
  // The full list is captured with include_secondary=true; the server folds
  // the secondary source away unless asked (`secondary_source` is exactly
  // that rule on each row).
  if (!includeSecondary) rows = rows.filter((r) => r.secondary_source !== true);
  if (checks.length > 0) rows = rows.filter((r) => checks.includes(String(r.check_type)));
  if (statuses.length > 0) {
    rows = rows.filter((r) =>
      r.status == null ? statuses.includes("none") : statuses.includes(String(r.status)),
    );
  }
  if (severities.length > 0) {
    rows = rows.filter((r) => severities.includes(String(r.severity)));
  }
  if (assignee === "me") rows = rows.filter((r) => r.assignee_user_id === ctx.userId);
  if (assignee === "none") rows = rows.filter((r) => r.assignee_user_id == null);
  if (prOnly !== undefined) rows = rows.filter((r) => r.pr_only === prOnly);
  if (excepted !== undefined) {
    rows = rows.filter((r) => (r.active_exception_id != null) === excepted);
  }
  if (tiers.length > 0) {
    rows = rows.filter((r) => tiers.includes(String(r.priority_tier)));
  }
  if (reasons.length > 0) {
    rows = rows.filter((r) =>
      ((r.priority_reasons as string[] | null) ?? []).some((code) =>
        reasons.includes(code),
      ),
    );
  }
  const keys: SortKey[] =
    sort === "priority"
      ? priorityKeys()
      : sort === "severity"
      ? [
          { value: (r) => rank(r.severity), compare: byNumber, desc: true },
          ...newestFirst("last_seen_at"),
        ]
      : newestFirst(sort === "last_seen" ? "last_seen_at" : "first_seen_at");
  const page = keysetPage(sortRows(rows, keys), query, { fallback: 50, max: 100 });
  return {
    ...full,
    items: page.items,
    next_cursor: page.next_cursor,
  };
}

function holds(full: Row, query: Query): Row {
  onlyParams(query, ["status", "limit", "cursor"]);
  const statuses = listParam(query, "status", HOLD_STATUSES);
  let rows = (full.items as Row[]) ?? [];
  if (statuses.length > 0) rows = rows.filter((r) => statuses.includes(String(r.status)));
  const page = keysetPage(sortRows(rows, newestFirst("created_at")), query, {
    fallback: 50,
    max: 200,
  });
  return { ...full, items: page.items, next_cursor: page.next_cursor };
}

/**
 * `security_finding_id` narrows the project list to one finding's exceptions
 * (the finding drawer asks for the one that waits); a group rule names no
 * finding, so it is not in that answer, as on the server. The group list has
 * no such parameter.
 */
function exceptions(full: Row, query: Query, byFinding: boolean): Row {
  onlyParams(
    query,
    byFinding
      ? ["status", "limit", "cursor", "security_finding_id"]
      : ["status", "limit", "cursor"],
  );
  const statuses = listParam(query, "status", EXCEPTION_STATUSES);
  const finding = byFinding ? uuidParam(query, "security_finding_id") : undefined;
  let rows = (full.items as Row[]) ?? [];
  if (statuses.length > 0) rows = rows.filter((r) => statuses.includes(String(r.status)));
  if (finding !== undefined) {
    rows = rows.filter((r) => String(r.security_finding_id ?? "").toLowerCase() === finding);
  }
  const page = keysetPage(sortRows(rows, newestFirst("requested_at")), query, {
    fallback: 50,
    max: 100,
  });
  return { ...full, items: page.items, next_cursor: page.next_cursor };
}

export const projectFindings: ListHandler = {
  name: "project-findings",
  answer: findings,
};

export const projectHolds: ListHandler = {
  name: "project-holds",
  answer: (full, query) => holds(full, query),
};

export const projectExceptions: ListHandler = {
  name: "project-exceptions",
  answer: (full, query) => exceptions(full, query, true),
};

export const groupExceptions: ListHandler = {
  name: "group-exceptions",
  answer: (full, query) => exceptions(full, query, false),
};

const PROJECT_EXCEPTIONS_PATH = /^\/v1\/projects\/[^/]+\/finding-exceptions$/;

/**
 * The project's exceptions of one finding (`security_finding_id`), as the
 * finding drawer reads them. The id is the drawer's own, so no capture holds
 * a file for that query: asking for it would only put a 404 in the browser
 * console before the list engine answers from the full list.
 */
export function asksOneFindingsExceptions(pathAndQuery: string): boolean {
  const [path, query = ""] = pathAndQuery.split("?");
  return (
    PROJECT_EXCEPTIONS_PATH.test(path) &&
    new URLSearchParams(query).has("security_finding_id")
  );
}
