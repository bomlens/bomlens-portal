/**
 * Finding exceptions in the DevSecOps Findings view (unit 2a-14c): the
 * client-side rules that mirror the backend, the refusals named per token,
 * the request form, the panel, the drawer and the `excepted` filter.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DevSecOpsTab } from "@/features/projects/devsecops/DevSecOpsTab";
import {
  EXCEPTION_ERROR_TOKENS,
  exceptionErrorKind,
  exceptionErrorMessage,
  exceptionErrorToken,
} from "@/features/projects/devsecops/exceptionErrors";
import {
  addDays,
  inForce,
  isCalendarDay,
  pathMatches,
  pathPatternProblem,
  suggestedPattern,
  utcToday,
} from "@/features/projects/devsecops/exceptionRules";
import type { FindingException } from "@/features/projects/devsecops/exceptionsApi";
import type {
  SecurityFindingDetail,
  SecurityFindingItem,
  SecurityFindingPage,
} from "@/features/projects/devsecops/findingsApi";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";
import { useAuthStore } from "@/stores/authStore";

vi.mock("react-virtuoso", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-virtuoso")>()),
  Virtuoso: <T,>({
    data,
    itemContent,
  }: {
    data: T[];
    itemContent: (index: number, item: T) => React.ReactNode;
  }) => (
    <div>
      {data.map((item, idx) => (
        <div key={idx}>{itemContent(idx, item)}</div>
      ))}
    </div>
  ),
}));

type Role = "viewer" | "developer" | "group_admin" | "super_admin";

const BASE = "https://trustedoss.dev/problems/";
const LIST = "/v1/projects/p1/findings";
const EXC = "/v1/projects/p1/finding-exceptions";
const REASON = "Only reachable from the admin console behind SSO.";
const TODAY = utcToday();

function problem(
  status: number,
  slug: string | null,
  extensions: Record<string, unknown> = {},
  retryAfterSeconds: number | null = null,
  title = "Refused",
): ProblemError {
  return new ProblemError("refused", {
    status,
    title,
    detail: "refused in English",
    problem: {
      type: slug ? `${BASE}${slug}` : "about:blank",
      title,
      status,
      detail: "refused in English",
      ...extensions,
    },
    retryAfterSeconds,
  });
}

function item(patch: Partial<SecurityFindingItem> = {}): SecurityFindingItem {
  return {
    id: "f1",
    check_type: "sast",
    tool_family: "semgrep",
    rule_id: "python.eval",
    severity: "high",
    fingerprint_basis: "resource",
    secret: false,
    location_uri: "src/admin/views.py",
    start_line: 4,
    resource_key: null,
    package_purl: null,
    package_ref: null,
    vulnerability_ref: null,
    status: "analyzing",
    effective_status: "analyzing",
    pr_only: false,
    assignee_user_id: null,
    assignee_display_name: null,
    due_on: null,
    ticket_key: null,
    ticket_url: null,
    ticket_status: null,
    ticket_resolved: null,
    first_seen_at: "2026-12-01T09:00:00Z",
    last_seen_at: "2026-12-08T09:00:00Z",
    first_detected_at: "2026-12-01T09:00:00Z",
    sla_started_at: "2026-12-01T09:00:00Z",
    resolved_at: null,
    resolution_context: null,
    reopened_count: 0,
    seen_run_count: 3,
    held: false,
    hold_reasons: [],
    no_longer_detected: null,
    active_exception_id: null,
    exception_expires_on: null,
    sla_paused: false,
    revocation_confirmed_at: null,
    secondary_source: false,
    source_switched_at: null,
    ...patch,
  };
}

function detail(patch: Partial<SecurityFindingItem> = {}): SecurityFindingDetail {
  return {
    ...item(patch),
    gate_baseline_source: null,
    first_seen_run_id: null,
    last_seen_run_id: null,
    first_seen_baseline_at: null,
    last_seen_baseline_at: null,
    last_seen_baseline_run_id: null,
    analysis_justification: null,
    analyst_user_id: null,
    analyzed_at: null,
    ticket_checked_at: null,
    ticket_check_error: null,
    revocation_confirmed_by_user_id: null,
    revocation_note: null,
    units: [],
    occurrences: [],
    occurrence_total: 0,
  };
}

function exception(id: string, patch: Partial<FindingException> = {}): FindingException {
  return {
    id,
    scope_kind: "project_rule",
    project_id: "p1",
    group_id: "g1",
    security_finding_id: null,
    check_type: "sast",
    rule_id: "python.eval",
    path_pattern: null,
    justification: REASON,
    decision_kind: "compensating_control",
    requested_by_user_id: "someone",
    approval_target_user_id: null,
    approver_user_id: "approver",
    requested_at: "2026-12-01T09:00:00Z",
    approved_at: "2026-12-02T09:00:00Z",
    expires_on: addDays(TODAY, 30),
    status: "approved",
    reject_reason: null,
    revoke_reason: null,
    closed_at: null,
    closed_by_user_id: null,
    pauses_sla: true,
    approval_id: `approval-${id}`,
    covered_finding_count: 3,
    inherited: false,
    ...patch,
  };
}

let findingsPage: SecurityFindingPage;
let details: Record<string, SecurityFindingDetail>;
let exceptionPages: Record<string, { items: FindingException[]; next_cursor: string | null }>;
let exceptionDetails: Record<string, FindingException>;
let listCalls: Record<string, unknown>[];
let exceptionCalls: Record<string, unknown>[];
let posts: Array<{ url: string; body: unknown }>;
let postAnswer: (url: string, body: unknown) => Promise<unknown>;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  useAuthStore.setState({
    user: {
      id: "me",
      email: "me@example.com",
      displayName: "Me",
      role: "developer",
      isActive: true,
      isSuperuser: false,
      teamId: "g1",
      teams: [{ id: "g1", name: "G", role: "developer" }],
    },
  });
  listCalls = [];
  exceptionCalls = [];
  posts = [];
  findingsPage = {
    items: [
      item(),
      item({
        id: "f2",
        effective_status: "suppressed",
        active_exception_id: "e1",
        exception_expires_on: addDays(TODAY, 30),
        sla_paused: true,
      }),
    ],
    next_cursor: null,
    baseline_key_missing_check_types: [],
    baseline_sources: [],
  };
  details = {
    f1: detail(),
    f2: detail({
      id: "f2",
      effective_status: "suppressed",
      active_exception_id: "e1",
      exception_expires_on: addDays(TODAY, 30),
      sla_paused: true,
    }),
  };
  exceptionPages = {
    first: { items: [exception("e1"), exception("e2", { status: "requested", approved_at: null })], next_cursor: "c2" },
    c2: { items: [exception("e3", { scope_kind: "group_rule", project_id: null, group_id: "parent", inherited: true })], next_cursor: null },
  };
  exceptionDetails = {
    e1: exception("e1"),
    e2: exception("e2", { status: "requested", approved_at: null }),
    e3: exception("e3", { scope_kind: "group_rule", project_id: null, group_id: "parent", inherited: true }),
    mine: exception("mine", { requested_by_user_id: "me" }),
    old: exception("old", { expires_on: addDays(TODAY, -1), pauses_sla: true }),
  };
  vi.spyOn(api, "get").mockImplementation(async (url: string, config?: unknown) => {
    const params = (config as { params?: Record<string, unknown> } | undefined)?.params ?? {};
    if (url === "/v1/about") {
      return { data: { product: "BomLens Portal", documents: [], features: { security_finding_states: true } } };
    }
    if (url === LIST) {
      listCalls.push(params);
      const excepted = params.excepted;
      return {
        data: {
          ...findingsPage,
          items: findingsPage.items.filter(
            (row) =>
              excepted === undefined ||
              (row.active_exception_id !== null) === (excepted === "true"),
          ),
        },
      };
    }
    if (url.startsWith(`${LIST}/`)) return { data: details[url.slice(LIST.length + 1)] };
    if (url === EXC) {
      exceptionCalls.push(params);
      const page = exceptionPages[(params.cursor as string | undefined) ?? "first"];
      // The server narrows the list to one finding when asked to.
      const only = params.security_finding_id;
      return {
        data:
          only === undefined
            ? page
            : { ...page, items: page.items.filter((row) => row.security_finding_id === only) },
      };
    }
    if (url.startsWith(`${EXC}/`)) return { data: exceptionDetails[url.slice(EXC.length + 1)] };
    if (url === "/v1/groups/g1/members") {
      return {
        data: {
          direct: [
            { user_id: "me", email: "me@example.com", full_name: "Me", role: "group_admin", is_service_account: false },
            { user_id: "a1", email: "ann@example.com", full_name: "Ann", role: "group_admin", is_service_account: false },
            { user_id: "a2", email: "bot@example.com", full_name: null, role: "group_admin", is_service_account: true },
            { user_id: "d1", email: "dev@example.com", full_name: null, role: "developer", is_service_account: false },
          ],
          inherited: [
            { user_id: "a3", email: "up@example.com", full_name: null, role: "group_admin", is_service_account: false, source_group_id: "parent", source_group_name: "Parent" },
          ],
        },
      };
    }
    if (url === "/v1/projects/p1/assignable-members") return { data: { members: [], total: 0 } };
    throw new Error(`unexpected GET ${url}`);
  });
  postAnswer = async (url, body) => {
    if (url === EXC) return { ...exception("new"), status: "requested", ...(body as object) };
    if (url.endsWith("/revoke")) {
      // The server answers the revoked exception and reads it so from then on.
      exceptionDetails.mine = {
        ...exceptionDetails.mine,
        status: "revoked",
        revoke_reason: (body as { reason: string }).reason,
      };
      return exceptionDetails.mine;
    }
    throw new Error(`unexpected POST ${url}`);
  };
  vi.spyOn(api, "post").mockImplementation(async (url: string, body?: unknown) => {
    posts.push({ url, body });
    return { data: await postAnswer(url, body) };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  useAuthStore.getState().reset();
});

function Where() {
  const location = useLocation();
  return <span data-testid="where">{location.search}</span>;
}

function renderTab(
  role: Role = "developer",
  search = "?tab=devsecops&view=findings",
  archived = false,
) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/projects/p1${search}`]}>
        <DevSecOpsTab
          projectId="p1"
          role={role}
          defaultBranch="main"
          groupId="g1"
          archived={archived}
        />
        <Where />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const where = () => screen.getByTestId("where").textContent ?? "";

/**
 * The finding drawer's section once it has read the finding's waiting
 * requests. "No request button" means something only after that read: before
 * it the button is hidden because the answer is not in yet.
 */
async function settledSection() {
  const section = await screen.findByTestId("finding-exception");
  await waitFor(() => expect(section).toHaveAttribute("data-waiting-read", "ready"));
  return section;
}

function optionValues(testId: string): string[] {
  return [...(screen.getByTestId(testId) as HTMLSelectElement).options].map((o) => o.value);
}

async function openForm(role: Role, finding = "f1") {
  renderTab(role, `?tab=devsecops&view=findings&finding=${finding}`);
  await userEvent.click(await screen.findByTestId("finding-exception-request"));
  return screen.findByTestId("exception-form");
}

async function fillValid() {
  await userEvent.type(screen.getByTestId("exception-justification"), REASON);
}

/** Bring a filter out of the "Add filter" menu. */
async function addFilter(filter: string): Promise<void> {
  await userEvent.click(screen.getByTestId("findings-more-filters"));
  await userEvent.click(
    await screen.findByTestId(`findings-more-filters-option-${filter}`),
  );
  await screen.findByTestId(`findings-filter-${filter}`);
}

describe("path pattern rules (mirror of normalize_path_pattern)", () => {
  it.each([
    ["", "path_pattern_empty"],
    ["   ", "path_pattern_empty"],
    ["a".repeat(1025), "path_pattern_too_long"],
    ["tests/\u0007x", "path_pattern_invalid"],
    ["tests/\u007fx", "path_pattern_invalid"],
    ["**/tests", "path_pattern_too_wide"],
    ["*", "path_pattern_too_wide"],
    ["/abs/path", "path_pattern_too_wide"],
    ["te?ts/x", "path_pattern_too_wide"],
    [`tests/${"?".repeat(17)}`, "path_pattern_too_complex"],
  ])("refuses %j as %s", (pattern, reason) => {
    expect(pathPatternProblem(pattern)).toBe(reason);
  });

  it.each([
    "tests/**",
    "src/gen/*.go",
    `tests/${"?".repeat(16)}`,
    "a".repeat(1024),
    "  tests/**  ",
  ])("accepts %j", (pattern) => {
    expect(pathPatternProblem(pattern)).toBeNull();
  });

  it.each([
    ["src/**/test_*.py", "src/test_a.py", true],
    ["src/**/test_*.py", "src/a/b/test_a.py", true],
    ["src/*.py", "src/a/b.py", false],
    ["src/*.py", "src/b.py", true],
    ["src/?.py", "src/ab.py", false],
    ["src/**", "src/a/b/c", true],
    ["src/a.b", "src/aXb", false],
    ["src/(x)", "src/(x)", true],
    ["tests/**", null, false],
  ])("%s covers %j: %s", (pattern, location, expected) => {
    expect(pathMatches(pattern, location)).toBe(expected);
  });

  it("suggests the directory of a location", () => {
    expect(suggestedPattern("src/admin/views.py")).toBe("src/admin/**");
    expect(suggestedPattern("setup.py")).toBe("setup.py");
    expect(suggestedPattern(null)).toBe("");
  });

  it("reads an exception in force only while approved and not past its last day", () => {
    expect(inForce({ status: "approved", expires_on: TODAY }, TODAY)).toBe(true);
    expect(inForce({ status: "approved", expires_on: addDays(TODAY, -1) }, TODAY)).toBe(false);
    expect(inForce({ status: "requested", expires_on: addDays(TODAY, 9) }, TODAY)).toBe(false);
  });
});

describe("exception refusals", () => {
  it.each([
    [problem(403, "security-check-role-insufficient", { reason: "wide_scope_needs_group_admin" }), "wide_scope_needs_group_admin"],
    [problem(409, "finding-exception-exists", { reason: "exception_exists" }), "exception_exists"],
    [problem(422, "finding-exception-expiry", { reason: "expiry_not_after_today", latest_allowed: "2027-01-01" }), "expiry_not_after_today"],
    [problem(422, "finding-exception-expiry", { reason: "expiry_beyond_cap", latest_allowed: "2027-01-01" }), "expiry_beyond_cap"],
    [problem(422, "finding-exception-invalid", { reason: "approval_target_is_requester" }), "approval_target_is_requester"],
    [problem(422, "finding-exception-invalid", { reason: "approval_target_ineligible" }), "approval_target_ineligible"],
    [problem(422, "finding-exception-invalid", { reason: "scope_fields" }), "scope_fields"],
    [problem(422, "finding-exception-invalid", { reason: "path_pattern_empty" }), "path_pattern_empty"],
    [problem(422, "finding-exception-invalid", { reason: "path_pattern_too_long" }), "path_pattern_too_long"],
    [problem(422, "finding-exception-invalid", { reason: "path_pattern_invalid" }), "path_pattern_invalid"],
    [problem(422, "finding-exception-invalid", { reason: "path_pattern_too_wide" }), "path_pattern_too_wide"],
    [problem(422, "finding-exception-invalid", { reason: "path_pattern_too_complex" }), "path_pattern_too_complex"],
    [problem(409, "finding-exception-secondary-source", { reason: "secondary_source" }), "secondary_source"],
    [problem(404, null, {}, null, "Exception Not Found"), "not_found"],
  ])("names a request refusal (%#)", (error, token) => {
    expect(exceptionErrorToken(error, "request")).toBe(token);
    const text = exceptionErrorMessage(error, i18n.t, "request");
    expect(text).toBe(i18n.t(`devsecops:findings.exceptions.errors.${token}`, { date: "2027-01-01" }));
    expect(text).not.toContain("refused in English");
  });

  it("names the cap's last day", () => {
    const error = problem(422, "finding-exception-expiry", { reason: "expiry_beyond_cap", latest_allowed: "2027-06-12" });
    expect(exceptionErrorMessage(error, i18n.t, "request")).toContain("2027-06-12");
  });

  it.each([
    [problem(409, "finding-exception-state", { reason: "not_approved", current_status: "expired" }), "not_approved"],
    [problem(403, "security-check-role-insufficient", { reason: "forbidden" }), "revoke_forbidden"],
  ])("names a revocation refusal (%#)", (error, token) => {
    expect(exceptionErrorToken(error, "revoke")).toBe(token);
  });

  it("reads a 403 forbidden as the revocation rule only on a revocation", () => {
    const error = problem(403, "security-check-role-insufficient", { reason: "forbidden" });
    expect(exceptionErrorToken(error, "request")).toBeNull();
    expect(exceptionErrorKind(error, "request")).toBe("forbidden");
  });

  it("leaves the lock and the limit to the findings sentences, with the wait", () => {
    const busy = problem(503, "security-finding-busy", { reason: "subject_busy" }, 7);
    expect(exceptionErrorToken(busy, "revoke")).toBeNull();
    expect(exceptionErrorKind(busy, "revoke")).toBe("busy");
    expect(exceptionErrorMessage(busy, i18n.t, "revoke")).toContain("7");
    const limited = problem(429, null, {}, 30);
    expect(exceptionErrorKind(limited, "request")).toBe("rate_limited");
  });

  it("does not read findings turned off as a missing exception", () => {
    const off = problem(404, "security-findings-disabled", {}, null, "Exception Not Found");
    expect(exceptionErrorToken(off, "revoke")).toBeNull();
    expect(exceptionErrorKind(off, "revoke")).toBe("disabled");
  });

  it("falls back to the generic sentence for an unknown refusal", () => {
    const error = problem(409, "something-new", { reason: "brand_new" });
    expect(exceptionErrorKind(error, "request")).toBe("other");
    expect(exceptionErrorMessage(error, i18n.t, "request")).not.toContain("findings.exceptions");
  });

  it("has a sentence for every token in both locales", async () => {
    for (const language of ["en", "ko"]) {
      await i18n.changeLanguage(language);
      for (const token of EXCEPTION_ERROR_TOKENS) {
        const key = `devsecops:findings.exceptions.errors.${token}`;
        expect(i18n.exists(key), `${language} ${key}`).toBe(true);
      }
    }
  });
});

describe("the findings list", () => {
  it("marks excepted findings and filters on them", async () => {
    renderTab("developer");
    const rows = await screen.findAllByTestId("finding-row");
    const byId = (id: string) => rows.find((row) => row.getAttribute("data-finding-id") === id)!;
    expect(byId("f1")).toHaveAttribute("data-excepted", "false");
    expect(byId("f2")).toHaveAttribute("data-excepted", "true");
    expect(byId("f2")).toHaveAttribute("data-effective-status", "suppressed");
    expect(within(byId("f2")).getByTestId("finding-row-excepted")).toHaveTextContent("Excepted");
    expect(within(byId("f1")).queryByTestId("finding-row-excepted")).toBeNull();
    expect(listCalls[0]).not.toHaveProperty("excepted");

    await addFilter("excepted");
    await userEvent.selectOptions(screen.getByTestId("findings-filter-excepted"), "true");
    await waitFor(() => expect(screen.getAllByTestId("finding-row")).toHaveLength(1));
    expect(listCalls.at(-1)).toMatchObject({ excepted: "true" });
    await userEvent.selectOptions(screen.getByTestId("findings-filter-excepted"), "false");
    await waitFor(() => expect(listCalls.at(-1)).toMatchObject({ excepted: "false" }));
    await userEvent.selectOptions(screen.getByTestId("findings-filter-excepted"), "");
    await waitFor(() => expect(listCalls.at(-1)).not.toHaveProperty("excepted"));
  });

  it("says the filtered list is empty rather than that nothing was found", async () => {
    findingsPage.items = [item()];
    renderTab("developer");
    await screen.findByTestId("finding-row");
    await addFilter("excepted");
    await userEvent.selectOptions(screen.getByTestId("findings-filter-excepted"), "true");
    expect(await screen.findByTestId("findings-table-empty")).toHaveTextContent(
      i18n.t("devsecops:findings.empty.filtered"),
    );
  });
});

describe("the findings table layout", () => {
  /** Tailwind spacing (4 px a step) of `prefix-N`, or `[Npx]`. */
  function px(classes: string[], prefix: string): number | null {
    for (const name of classes) {
      const step = new RegExp(`^${prefix}-(\\d+)$`).exec(name);
      if (step) return Number(step[1]) * 4;
      const fixed = new RegExp(`^${prefix}-\\[(\\d+)px\\]$`).exec(name);
      if (fixed) return Number(fixed[1]);
    }
    return null;
  }

  it("keeps the rule column, and so its open button, wider than nothing at the table's minimum", async () => {
    renderTab("developer");
    const row = (await screen.findAllByTestId("finding-row"))[0];
    const table = screen.getByTestId("findings-table");
    const inner = table.firstElementChild as HTMLElement;
    const tableMin = px([...inner.classList], "min-w");
    expect(tableMin).not.toBeNull();
    const header = table.querySelector('[role="row"][aria-rowindex="1"]') as HTMLElement;
    for (const line of [header, row]) {
      const classes = [...line.classList];
      const gap = px(classes, "gap")!;
      const padding = 2 * px(classes, "px")!;
      const cells = [...line.children] as HTMLElement[];
      let fixed = 0;
      let ruleMin: number | null = null;
      for (const cell of cells) {
        const own = [...cell.classList];
        if (own.includes("flex-1")) {
          ruleMin = px(own, "min-w");
          continue;
        }
        // A fixed column keeps its width instead of giving it up.
        expect(own, cell.outerHTML.slice(0, 80)).toContain("shrink-0");
        fixed += px(own, "w")!;
      }
      expect(ruleMin, "the rule column has a minimum width").toBeGreaterThanOrEqual(120);
      const needed = fixed + ruleMin! + gap * (cells.length - 1) + padding;
      expect(needed).toBeLessThanOrEqual(tableMin!);
    }
    expect(within(row).getByTestId("finding-row-open").closest('[role="cell"]')).toHaveClass("min-w-40");
  });

  it("keeps the exceptions list a table, whose columns size to their content", async () => {
    // The findings list is a flex row with fixed columns and one that takes
    // the rest; the exceptions list must not become one without the same
    // minimum widths, or its open buttons can collapse to no width.
    renderTab("developer", "?tab=devsecops&view=findings&exceptions=1");
    const list = await screen.findByTestId("exceptions-list");
    expect(list.tagName).toBe("TABLE");
    for (const button of screen.getAllByTestId("exception-row-open")) {
      expect(button.closest("td")).not.toBeNull();
      expect(button.closest("td")).not.toHaveClass("flex-1");
    }
  });
});

describe("isCalendarDay", () => {
  it("reads back only a day that exists", () => {
    for (const day of ["2028-02-29", "2027-02-28", "2026-12-31", "2026-01-01"]) {
      expect(isCalendarDay(day), day).toBe(true);
    }
    for (const day of ["2027-02-29", "2027-02-31", "2027-04-31", "2027-13-01", "2027-00-10", "2027-1-1", "", "tomorrow"]) {
      expect(isCalendarDay(day), day).toBe(false);
    }
  });
});

describe("the finding drawer", () => {
  it("names the exception that covers a finding and opens it in its own drawer", async () => {
    renderTab("developer", "?tab=devsecops&view=findings&finding=f2");
    const section = await screen.findByTestId("finding-exception");
    expect(section).toHaveAttribute("data-exception-id", "e1");
    expect(section).toHaveTextContent(addDays(TODAY, 30));
    expect(section).toHaveTextContent("Its remediation deadline is paused.");
    expect(screen.getByTestId("finding-excepted-badge")).toBeInTheDocument();
    await userEvent.click(screen.getByTestId("finding-exception-open"));
    await waitFor(() => expect(where()).toContain("exception=e1"));
    expect(where()).not.toContain("finding=");
    expect(await screen.findByTestId("exception-drawer-status")).toHaveAttribute("data-status", "approved");
  });

  it("shows a request that waits instead of offering a second one", async () => {
    exceptionPages.first.items.push(
      exception("e7", {
        scope_kind: "finding",
        security_finding_id: "f1",
        status: "requested",
        approved_at: null,
      }),
    );
    renderTab("developer", "?tab=devsecops&view=findings&finding=f1");
    expect(await screen.findByTestId("finding-exception-pending")).toBeInTheDocument();
    expect(screen.getByTestId("finding-exception")).toHaveAttribute("data-pending-exception-id", "e7");
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
    await userEvent.click(screen.getByTestId("finding-exception-open-pending"));
    await waitFor(() => expect(where()).toContain("exception=e7"));
  });

  it("names the check, the advisory and the package in the exception list", async () => {
    exceptionPages.first.items = [
      exception("e8", {
        scope_kind: "finding",
        security_finding_id: "e24709b7-0000",
        check_type: "sca",
        rule_id: null,
        subject_ref: "CVE-2024-99001",
        subject_package_purl: "pkg:npm/lodash@4.17.20",
      }),
    ];
    renderTab("developer", "?tab=devsecops&view=findings&exceptions=1");
    const row = await screen.findByTestId("exception-row-open");
    expect(row).toHaveTextContent("SCA · CVE-2024-99001 · lodash@4.17.20");
    expect(row).not.toHaveTextContent("e24709b7");
  });

  it("offers no request to a viewer, nor on a finding of the secondary source", async () => {
    renderTab("viewer", "?tab=devsecops&view=findings&finding=f1");
    expect(await settledSection()).toHaveAttribute("data-exception-id", "");
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
  });

  it("offers no request on a finding of the secondary source", async () => {
    details.f1 = detail({ secondary_source: true, status: null });
    renderTab("group_admin", "?tab=devsecops&view=findings&finding=f1");
    await settledSection();
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
  });

  it("offers no request on an archived project", async () => {
    renderTab("developer", "?tab=devsecops&view=findings&finding=f1", true);
    await settledSection();
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
  });

  it("offers a Team Admin no new exception in the panel of an archived project", async () => {
    renderTab("group_admin", "?tab=devsecops&view=findings&exceptions=1", true);
    await screen.findByTestId("exceptions-list");
    expect(screen.queryByTestId("exceptions-new")).toBeNull();
  });

  it("offers a Team Admin the new exception in the panel of a live project", async () => {
    renderTab("group_admin", "?tab=devsecops&view=findings&exceptions=1");
    expect(await screen.findByTestId("exceptions-new")).toBeInTheDocument();
  });

  it("asks the server for this finding's waiting request, once, not page after page", async () => {
    exceptionPages.first.items.push(
      exception("e7", { scope_kind: "finding", security_finding_id: "f1", status: "requested", approved_at: null }),
    );
    renderTab("developer", "?tab=devsecops&view=findings&finding=f1");
    await screen.findByTestId("finding-exception-pending");
    const asks = exceptionCalls.filter((params) => params.security_finding_id !== undefined);
    expect(asks).toEqual([{ status: "requested", security_finding_id: "f1", limit: 50 }]);
    // The first page names another cursor; it is never followed.
    expect(exceptionCalls.some((params) => params.cursor !== undefined)).toBe(false);
  });

  it("names a failed read and does not ask again until the reader does", async () => {
    const real = vi.mocked(api.get).getMockImplementation()!;
    let failing = true;
    vi.mocked(api.get).mockImplementation(async (url: string, config?: unknown) => {
      const params = (config as { params?: Record<string, unknown> } | undefined)?.params ?? {};
      if (url === EXC && params.security_finding_id !== undefined) {
        exceptionCalls.push(params);
        if (failing) throw problem(503, "security-finding-busy", {}, 4);
        return { data: { items: [], next_cursor: null } };
      }
      return real(url, config as never);
    });
    renderTab("developer", "?tab=devsecops&view=findings&finding=f1");
    expect(await screen.findByTestId("finding-exception-pending-failed")).toBeInTheDocument();
    expect(screen.getByTestId("finding-exception")).toHaveAttribute("data-waiting-read", "failed");
    // Not knowing whether a request waits, it offers none.
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
    await new Promise((resolve) => setTimeout(resolve, 150));
    expect(exceptionCalls.filter((p) => p.security_finding_id !== undefined)).toHaveLength(1);
    failing = false;
    await userEvent.click(screen.getByTestId("finding-exception-pending-retry"));
    expect(await screen.findByTestId("finding-exception-request")).toBeInTheDocument();
    expect(exceptionCalls.filter((p) => p.security_finding_id !== undefined)).toHaveLength(2);
  });

  it("says a waiting request past its last day has to be rejected first", async () => {
    exceptionPages.first.items.push(
      exception("e7", {
        scope_kind: "finding",
        security_finding_id: "f1",
        status: "requested",
        approved_at: null,
        expires_on: addDays(TODAY, -1),
      }),
    );
    renderTab("developer", "?tab=devsecops&view=findings&finding=f1");
    const waiting = await screen.findByTestId("finding-exception-pending");
    expect(waiting).toHaveAttribute("data-lapsed", "true");
    expect(waiting).toHaveTextContent("has to reject it first");
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
    expect(screen.getByTestId("finding-exception-open-pending")).toBeInTheDocument();
  });

  it("reads a waiting request that is still inside its last day as waiting", async () => {
    exceptionPages.first.items.push(
      exception("e7", { scope_kind: "finding", security_finding_id: "f1", status: "requested", approved_at: null }),
    );
    renderTab("developer", "?tab=devsecops&view=findings&finding=f1");
    const waiting = await screen.findByTestId("finding-exception-pending");
    expect(waiting).toHaveAttribute("data-lapsed", "false");
    expect(waiting).not.toHaveTextContent("reject");
  });
});

describe("the request form", () => {
  it("offers a developer one finding and a Team Admin the wider scopes", async () => {
    await openForm("developer");
    expect(optionValues("exception-scope")).toEqual(["finding"]);
    expect(screen.getByTestId("exception-scope")).toBeDisabled();
  });

  it("offers a Team Admin the finding, its rule and a path pattern", async () => {
    await openForm("group_admin");
    expect(optionValues("exception-scope")).toEqual(["finding", "project_rule", "path_pattern"]);
  });

  it("leaves the SLA running unless the requester pauses it", async () => {
    await openForm("developer");
    expect(screen.getByTestId("exception-pauses-sla")).not.toBeChecked();
    expect(screen.getByLabelText("Pause the SLA while this exception applies")).toBeInTheDocument();
  });

  it("names only the group's own Team Admins other than the requester", async () => {
    await openForm("developer");
    await waitFor(() => expect(optionValues("exception-approver")).toEqual(["", "a1"]));
  });

  it("sends a one-finding request with the named approver and the defaults", async () => {
    await openForm("developer");
    await fillValid();
    await waitFor(() => expect(optionValues("exception-approver")).toContain("a1"));
    await userEvent.selectOptions(screen.getByTestId("exception-approver"), "a1");
    await userEvent.selectOptions(screen.getByTestId("exception-decision"), "compensating_control");
    await userEvent.click(screen.getByTestId("exception-submit"));
    expect(await screen.findByTestId("exception-requested")).toBeInTheDocument();
    expect(posts).toEqual([
      {
        url: EXC,
        body: {
          scope_kind: "finding",
          security_finding_id: "f1",
          justification: REASON,
          decision_kind: "compensating_control",
          expires_on: addDays(TODAY, 90),
          pauses_sla: false,
          approval_target_user_id: "a1",
        },
      },
    ]);
  });

  it("waits for a justification of ten characters and a day after today", async () => {
    await openForm("developer");
    const submit = screen.getByTestId("exception-submit");
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByTestId("exception-justification"), "  short   ");
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByTestId("exception-justification"), "er reason");
    expect(submit).toBeEnabled();
    const expires = screen.getByTestId("exception-expires");
    await userEvent.clear(expires);
    await userEvent.type(expires, TODAY);
    expect(submit).toBeDisabled();
    await userEvent.clear(expires);
    await userEvent.type(expires, addDays(TODAY, 1));
    expect(submit).toBeEnabled();
  });

  it("refuses a day that has the form of a date but is not one, and names why", async () => {
    await openForm("developer");
    await fillValid();
    const submit = screen.getByTestId("exception-submit");
    const expires = screen.getByTestId("exception-expires");
    expect(screen.queryByTestId("exception-expires-error")).toBeNull();
    for (const bad of ["2027-02-31", "2027-13-01", "2027-00-10", "2027-04-31"]) {
      await userEvent.clear(expires);
      await userEvent.type(expires, bad);
      expect(submit).toBeDisabled();
      expect(screen.getByTestId("exception-expires-error")).toHaveAttribute("data-error", "invalid");
      expect(screen.getByTestId("exception-expires-error")).toHaveTextContent("Enter a real day");
      expect(expires).toHaveAttribute("aria-invalid", "true");
    }
    await userEvent.clear(expires);
    await userEvent.type(expires, "2028-02-29");
    expect(screen.queryByTestId("exception-expires-error")).toBeNull();
    expect(submit).toBeEnabled();
  });

  it("ties the date error to the field, besides the hint", async () => {
    await openForm("developer");
    const expires = screen.getByTestId("exception-expires");
    const hint = screen.getByText(/Write it as YYYY-MM-DD/);
    expect(expires.getAttribute("aria-describedby")).toBe(hint.id);
    await userEvent.clear(expires);
    await userEvent.type(expires, "2027-02-31");
    const error = screen.getByTestId("exception-expires-error");
    expect(error.id).not.toBe("");
    expect(expires.getAttribute("aria-describedby")?.split(" ")).toEqual([hint.id, error.id]);
    await userEvent.clear(expires);
    await userEvent.type(expires, addDays(TODAY, 5));
    expect(expires.getAttribute("aria-describedby")).toBe(hint.id);
  });

  it("names a day that is not after today, and says it in Korean on a Korean page", async () => {
    await openForm("developer");
    const expires = screen.getByTestId("exception-expires");
    await userEvent.clear(expires);
    await userEvent.type(expires, TODAY);
    expect(screen.getByTestId("exception-expires-error")).toHaveAttribute("data-error", "past");
    await i18n.changeLanguage("ko");
    expect(await screen.findByTestId("exception-expires-error")).toHaveTextContent("오늘 이후");
    await userEvent.clear(expires);
    await userEvent.type(expires, "2027-02-31");
    expect(await screen.findByTestId("exception-expires-error")).toHaveTextContent("실제로 있는 날짜");
  });

  it("names the rule of a project rule from the finding", async () => {
    await openForm("group_admin");
    await userEvent.selectOptions(screen.getByTestId("exception-scope"), "project_rule");
    expect(screen.getByTestId("exception-rule")).toHaveValue("python.eval");
    expect(screen.getByTestId("exception-check")).toHaveValue("sast");
    expect(optionValues("exception-check")).not.toContain("");
    await fillValid();
    await userEvent.click(screen.getByTestId("exception-submit"));
    await screen.findByTestId("exception-requested");
    expect(posts[0].body).toEqual({
      scope_kind: "project_rule",
      check_type: "sast",
      rule_id: "python.eval",
      justification: REASON,
      decision_kind: "accept",
      expires_on: addDays(TODAY, 90),
      pauses_sla: false,
    });
  });

  it("refuses a project rule without a rule", async () => {
    await openForm("group_admin");
    await userEvent.selectOptions(screen.getByTestId("exception-scope"), "project_rule");
    await fillValid();
    await userEvent.clear(screen.getByTestId("exception-rule"));
    expect(screen.getByTestId("exception-submit")).toBeDisabled();
  });

  it("checks a path pattern as it is typed and says whether it covers the finding", async () => {
    await openForm("group_admin");
    await userEvent.selectOptions(screen.getByTestId("exception-scope"), "path_pattern");
    const path = screen.getByTestId("exception-path");
    expect(path).toHaveValue("src/admin/**");
    expect(screen.getByTestId("exception-path-match")).toHaveAttribute("data-matches", "true");
    expect(screen.getByTestId("exception-rule")).toHaveValue("");
    await fillValid();

    await userEvent.clear(path);
    await userEvent.type(path, "**/tests");
    const error = screen.getByTestId("exception-path-error");
    expect(error).toHaveAttribute("data-error", "path_pattern_too_wide");
    expect(error).toHaveTextContent(i18n.t("devsecops:findings.exceptions.path_errors.path_pattern_too_wide"));
    expect(screen.getByTestId("exception-submit")).toBeDisabled();

    await userEvent.clear(path);
    await userEvent.type(path, "lib/x.py");
    expect(screen.getByTestId("exception-path-match")).toHaveAttribute("data-matches", "false");
    expect(screen.getByTestId("exception-submit")).toBeEnabled();
  });

  it("sends a path pattern for every check, and a rule only with a check", async () => {
    await openForm("group_admin");
    await userEvent.selectOptions(screen.getByTestId("exception-scope"), "path_pattern");
    await fillValid();
    await userEvent.selectOptions(screen.getByTestId("exception-check"), "");
    await userEvent.type(screen.getByTestId("exception-rule"), "python.eval");
    expect(screen.getByTestId("exception-submit")).toBeDisabled();
    expect(screen.getByText(i18n.t("devsecops:findings.exceptions.form.rule_needs_check"))).toBeInTheDocument();
    await userEvent.clear(screen.getByTestId("exception-rule"));
    await userEvent.click(screen.getByTestId("exception-pauses-sla"));
    await userEvent.click(screen.getByTestId("exception-submit"));
    await screen.findByTestId("exception-requested");
    expect(posts[0].body).toEqual({
      scope_kind: "path_pattern",
      path_pattern: "src/admin/**",
      justification: REASON,
      decision_kind: "accept",
      expires_on: addDays(TODAY, 90),
      pauses_sla: true,
    });
  });

  it("names the server's refusal in the reader's language and keeps the form", async () => {
    postAnswer = async () => {
      throw problem(422, "finding-exception-expiry", { reason: "expiry_beyond_cap", latest_allowed: "2027-06-12" });
    };
    await openForm("developer");
    await fillValid();
    await userEvent.click(screen.getByTestId("exception-submit"));
    const error = await screen.findByTestId("exception-error");
    expect(error).toHaveAttribute("data-error", "expiry_beyond_cap");
    expect(error).toHaveTextContent("2027-06-12");
    expect(error).not.toHaveTextContent("refused in English");
    expect(screen.getByTestId("exception-form")).toBeInTheDocument();
  });

  it("closes on cancel", async () => {
    await openForm("developer");
    await userEvent.click(screen.getByText("Cancel"));
    expect(screen.queryByTestId("exception-form")).toBeNull();
    expect(screen.getByTestId("finding-exception-request")).toBeInTheDocument();
  });
});

describe("the exception panel", () => {
  it("opens through the URL, asks requested and approved first and pages by cursor", async () => {
    renderTab("developer");
    await screen.findAllByTestId("finding-row");
    const toggle = screen.getByTestId("findings-exceptions-toggle");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(toggle);
    await screen.findByTestId("exceptions-list");
    expect(where()).toContain("exceptions=1");
    expect(exceptionCalls[0]).toEqual({ limit: 50, status: ["requested", "approved"] });
    expect(screen.getAllByTestId("exception-row")).toHaveLength(2);
    await userEvent.click(screen.getByTestId("exceptions-load-more"));
    await waitFor(() => expect(screen.getAllByTestId("exception-row")).toHaveLength(3));
    expect(exceptionCalls.at(-1)).toMatchObject({ cursor: "c2" });
    expect(screen.queryByTestId("exceptions-load-more")).toBeNull();
    const inherited = screen.getAllByTestId("exception-row").at(-1)!;
    expect(inherited).toHaveAttribute("data-inherited", "true");
    expect(inherited).toHaveTextContent("From a group");

    await userEvent.click(toggle);
    await waitFor(() => expect(where()).not.toContain("exceptions="));
  });

  it("offers rule requests to a Team Admin only, without the one-finding scope", async () => {
    renderTab("developer", "?tab=devsecops&view=findings&exceptions=1");
    await screen.findByTestId("exceptions-list");
    expect(screen.queryByTestId("exceptions-new")).toBeNull();
    expect(screen.getByTestId("exceptions-read-only")).toBeInTheDocument();
  });

  it("lets a Team Admin ask for a rule from the panel", async () => {
    renderTab("group_admin", "?tab=devsecops&view=findings&exceptions=1");
    await screen.findByTestId("exceptions-list");
    await userEvent.click(screen.getByTestId("exceptions-new"));
    expect(optionValues("exception-scope")).toEqual(["project_rule", "path_pattern"]);
    expect(screen.getByTestId("exception-rule")).toHaveValue("");
    expect(screen.getByTestId("exception-check")).toHaveValue("secret_detection");
  });

  it("says when no exception is in the chosen statuses, and when the list fails", async () => {
    exceptionPages.first = { items: [], next_cursor: null };
    renderTab("developer", "?tab=devsecops&view=findings&exceptions=1");
    expect(await screen.findByTestId("exceptions-empty")).toBeInTheDocument();
  });

  it("names a failed load", async () => {
    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url === "/v1/about") return { data: { features: { security_finding_states: true } } };
      if (url === EXC) throw problem(503, "security-finding-busy", {}, 4);
      if (url === LIST) return { data: findingsPage };
      throw new Error(`unexpected GET ${url}`);
    });
    renderTab("developer", "?tab=devsecops&view=findings&exceptions=1");
    expect(await screen.findByTestId("exceptions-error")).toHaveTextContent("4");
  });

  it("opens a row in the drawer and keeps it in the URL", async () => {
    renderTab("developer", "?tab=devsecops&view=findings&exceptions=1");
    await screen.findByTestId("exceptions-list");
    await userEvent.click(within(screen.getAllByTestId("exception-row")[1]).getByTestId("exception-row-open"));
    await waitFor(() => expect(where()).toContain("exception=e2"));
    const status = await screen.findByTestId("exception-drawer-status");
    expect(status).toHaveAttribute("data-status", "requested");
    expect(status).toHaveAttribute("data-in-force", "false");
    expect(screen.getByTestId("exception-waiting")).toBeInTheDocument();
  });
});

describe("the exception drawer", () => {
  async function openDrawer(id: string, role: Role = "developer") {
    renderTab(role, `?tab=devsecops&view=findings&exception=${id}`);
    return screen.findByTestId("exception-drawer-status");
  }

  it("shows what an approved exception covers and that the deadline is paused", async () => {
    const status = await openDrawer("e1");
    expect(status).toHaveAttribute("data-in-force", "true");
    expect(screen.getByTestId("exception-covered")).toHaveAttribute("data-count", "3");
    expect(screen.getByTestId("exception-sla-paused")).toBeInTheDocument();
    expect(screen.queryByTestId("exception-inherited")).toBeNull();
  });

  it("says why a requested or approved exception covers no finding", async () => {
    exceptionDetails.e2 = exception("e2", { status: "requested", approved_at: null, covered_finding_count: 0 });
    await openDrawer("e2");
    expect(screen.getByTestId("exception-covered-why")).toHaveAttribute("data-reason", "requested");
    expect(screen.getByTestId("exception-covered-why")).toHaveTextContent("before the request is approved");
  });

  it("gives no reason while the exception covers findings, and names the finding it covers", async () => {
    exceptionDetails.e1 = exception("e1", {
      scope_kind: "finding",
      security_finding_id: "f1",
      subject_ref: "CVE-2024-99001",
      subject_package_purl: "pkg:npm/lodash@4.17.20",
    });
    await openDrawer("e1");
    expect(screen.queryByTestId("exception-covered-why")).toBeNull();
    expect(screen.getByTestId("exception-subject-ref")).toHaveTextContent("CVE-2024-99001");
    expect(screen.getByTestId("exception-subject-package")).toHaveTextContent("pkg:npm/lodash@4.17.20");
  });

  it.each([
    ["sca", "Advisory"],
    ["container", "Advisory"],
    ["sast", "Rule"],
    ["secret_detection", "Rule"],
    ["iac", "Rule"],
  ] as const)("labels the name of a %s finding as %s", async (check, label) => {
    exceptionDetails.e1 = exception("e1", {
      scope_kind: "finding",
      security_finding_id: "f1",
      check_type: check,
      rule_id: null,
      subject_ref: "NAME-1",
    });
    await openDrawer("e1");
    expect(screen.getByTestId("exception-subject-ref-label")).toHaveTextContent(label);
    expect(screen.getByTestId("exception-subject-ref")).toHaveTextContent("NAME-1");
  });

  it("says whether the exception pauses the SLA, whatever its status", async () => {
    exceptionDetails.e2 = exception("e2", { status: "requested", approved_at: null, pauses_sla: false });
    await openDrawer("e2");
    const setting = screen.getByTestId("exception-pauses-sla-setting");
    expect(setting).toHaveAttribute("data-value", "false");
    expect(setting).toHaveTextContent("Keeps running");
  });

  it("says a requested exception will pause the SLA once it applies", async () => {
    await openDrawer("e2");
    const setting = screen.getByTestId("exception-pauses-sla-setting");
    expect(setting).toHaveAttribute("data-value", "true");
    expect(setting).toHaveTextContent("Paused while it applies");
    expect(screen.queryByTestId("exception-sla-paused")).toBeNull();
  });

  it("reads an approved exception past its last day as not applying, with the clock running", async () => {
    const status = await openDrawer("old");
    expect(status).toHaveAttribute("data-status", "approved");
    expect(status).toHaveAttribute("data-in-force", "false");
    expect(screen.queryByTestId("exception-sla-paused")).toBeNull();
  });

  it("sends an inherited group rule to its group page and offers no revocation", async () => {
    await openDrawer("e3", "group_admin");
    const notice = screen.getByTestId("exception-inherited");
    expect(within(notice).getByTestId("exception-group-link")).toHaveAttribute(
      "href",
      "/groups/parent?dtab=exceptions&exception=e3",
    );
    expect(screen.queryByTestId("exception-revoke")).toBeNull();
  });

  it("lets a Team Admin revoke any approved exception and a developer only their own", async () => {
    await openDrawer("e1", "developer");
    expect(screen.queryByTestId("exception-revoke")).toBeNull();
  });

  it("offers no revocation of a requested exception", async () => {
    await openDrawer("e2", "group_admin");
    expect(screen.queryByTestId("exception-revoke")).toBeNull();
  });

  it("offers a Team Admin the revocation of an exception someone else asked for", async () => {
    await openDrawer("e1", "group_admin");
    expect(screen.getByTestId("exception-revoke")).toBeInTheDocument();
  });

  it("revokes the requester's own with a reason, and shows the answer", async () => {
    await openDrawer("mine", "developer");
    await userEvent.click(screen.getByTestId("exception-revoke"));
    const submit = screen.getByTestId("exception-revoke-submit");
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByTestId("exception-revoke-reason"), "   ");
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByTestId("exception-revoke-reason"), "The console moved.");
    await userEvent.click(submit);
    await waitFor(() =>
      expect(screen.getByTestId("exception-drawer-status")).toHaveAttribute("data-status", "revoked"),
    );
    expect(posts).toEqual([
      { url: `${EXC}/mine/revoke`, body: { reason: "The console moved." } },
    ]);
    expect(screen.queryByTestId("exception-revoke-form")).toBeNull();
  });

  it.each([
    [problem(503, "security-finding-busy", { reason: "subject_busy" }, 5), "busy", "5"],
    [problem(409, "finding-exception-state", { reason: "not_approved", current_status: "expired" }), "not_approved", "Only an approved exception"],
    [problem(403, "security-check-role-insufficient", { reason: "forbidden" }), "revoke_forbidden", "Only a Team Admin"],
  ])("names a refused revocation (%#)", async (error, token, text) => {
    postAnswer = async () => {
      throw error;
    };
    await openDrawer("mine", "developer");
    await userEvent.click(screen.getByTestId("exception-revoke"));
    await userEvent.type(screen.getByTestId("exception-revoke-reason"), "The console moved.");
    await userEvent.click(screen.getByTestId("exception-revoke-submit"));
    const notice = await screen.findByTestId("exception-revoke-error");
    expect(notice).toHaveAttribute("data-error", token);
    expect(notice).toHaveTextContent(text);
  });

  it("goes from a one-finding exception to its finding", async () => {
    exceptionDetails.e1 = exception("e1", { scope_kind: "finding", security_finding_id: "f2", rule_id: null });
    await openDrawer("e1");
    await userEvent.click(screen.getByTestId("exception-open-finding"));
    await waitFor(() => expect(where()).toContain("finding=f2"));
    expect(where()).not.toContain("exception=");
  });

  it("closes and leaves the URL", async () => {
    await openDrawer("e1");
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(where()).not.toContain("exception="));
  });

  it("drops the exception from the URL when the view changes", async () => {
    await openDrawer("e1");
    await userEvent.keyboard("{Escape}");
    renderTab("developer", "?tab=devsecops&view=findings&exception=e1&exceptions=1");
    await screen.findAllByTestId("exception-drawer-status");
    await userEvent.click(screen.getAllByTestId("devsecops-view-posture").at(-1)!);
    await waitFor(() => {
      const all = screen.getAllByTestId("where").map((node) => node.textContent ?? "");
      expect(all.at(-1)).not.toContain("exception");
    });
  });
});
