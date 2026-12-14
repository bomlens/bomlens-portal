import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DevSecOpsTab } from "@/features/projects/devsecops/DevSecOpsTab";
import type {
  SecurityFindingDetail,
  SecurityFindingItem,
  SecurityFindingPage,
} from "@/features/projects/devsecops/findingsApi";
import type {
  HoldDecisionResponse,
  HoldResult,
  SecurityFindingHold,
} from "@/features/projects/devsecops/holdsApi";
import { holdErrorKind, holdErrorMessage } from "@/features/projects/devsecops/holdErrors";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

// Virtuoso renders no rows in jsdom; the findings list is not under test here.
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
const HOLDS = "/v1/projects/p1/security-checks/sast/holds";
const REASON = "The legacy service was deleted.";

function problem(
  status: number,
  slug: string,
  extensions: Record<string, unknown> = {},
  retryAfterSeconds: number | null = null,
): ProblemError {
  return new ProblemError("refused", {
    status,
    title: "Refused",
    detail: "refused in English",
    problem: {
      type: `${BASE}${slug}`,
      title: "Refused",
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
    location_uri: "legacy/app.py",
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

function detail(): SecurityFindingDetail {
  return {
    ...item({ held: true, hold_reasons: ["drop"] }),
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
    units: [
      {
        unit_id: "u1",
        tool_family: "semgrep",
        scan_target: "legacy/",
        state: "held",
        hold_reason: "drop",
        hold_id: "h1",
        evidence_run_id: null,
        changed_at: "2026-12-08T09:00:00Z",
        unit_current_run_id: null,
        unit_retired_at: null,
      },
      {
        unit_id: "u2",
        tool_family: "semgrep",
        scan_target: "",
        state: "absent",
        hold_reason: null,
        hold_id: null,
        evidence_run_id: null,
        changed_at: "2026-12-08T09:00:00Z",
        unit_current_run_id: null,
        unit_retired_at: "2026-12-09T09:00:00Z",
      },
    ],
    occurrences: [],
    occurrence_total: 0,
  };
}

function hold(id: string, patch: Partial<SecurityFindingHold> = {}): SecurityFindingHold {
  return {
    id,
    check_type: "sast",
    unit: { unit_id: "u1", tool_family: "semgrep", scan_target: "legacy/", retired_at: null },
    run_id: `run-${id}`,
    run_received_at: "2026-12-10T08:00:00Z",
    reason: "drop",
    status: "open",
    finding_count: 21,
    held_count: 20,
    pending_approval_id: null,
    designator_known: true,
    decided_by_user_id: null,
    decided_at: null,
    created_at: "2026-12-10T08:00:05Z",
    ...patch,
  };
}

function result(id: string, patch: Partial<HoldResult> = {}): HoldResult {
  return {
    hold_id: id,
    success: true,
    status_code: 200,
    error: null,
    detail: null,
    hold_status: "released",
    released_count: 0,
    resolved_count: 0,
    returned_count: 0,
    skipped_finding_ids: [],
    ...patch,
  };
}

function refused(id: string, status_code: number, error: string): HoldResult {
  return result(id, { success: false, status_code, error, hold_status: "open" });
}

function decision(action: "release" | "dismiss", rows: HoldResult[]): HoldDecisionResponse {
  const succeeded = rows.filter((row) => row.success).length;
  return { action, total: rows.length, succeeded, failed: rows.length - succeeded, results: rows };
}

let findingsPage: SecurityFindingPage;
let holdPages: Record<string, { items: SecurityFindingHold[]; next_cursor: string | null }>;
let holdCalls: Record<string, unknown>[];

beforeEach(async () => {
  await i18n.changeLanguage("en");
  holdCalls = [];
  findingsPage = {
    items: [item({ held: true, hold_reasons: ["drop"] })],
    next_cursor: null,
    baseline_key_missing_check_types: [],
    baseline_sources: [],
  };
  holdPages = {
    first: { items: [hold("h1"), hold("h2")], next_cursor: "c2" },
    c2: { items: [hold("h3")], next_cursor: null },
  };
  vi.spyOn(api, "get").mockImplementation(async (url: string, config?: unknown) => {
    const params = (config as { params?: Record<string, unknown> } | undefined)?.params ?? {};
    if (url === "/v1/about") {
      return { data: { product: "BomLens Portal", documents: [], features: { security_finding_states: true } } };
    }
    if (url === LIST) return { data: findingsPage };
    if (url === `${LIST}/f1`) return { data: detail() };
    if (url.endsWith("/holds")) {
      holdCalls.push({ url, ...params });
      return { data: holdPages[(params.cursor as string | undefined) ?? "first"] };
    }
    if (url === "/v1/projects/p1/assignable-members") return { data: { members: [], total: 0 } };
    if (url === "/v1/projects/p1/security-checks") {
      return { data: { project_id: "p1", applied_window_days: 30, maturity: { level: 1, missing_for_next_level: [], not_applicable_in_level: [], next_level_decided: true }, gates: [] } };
    }
    throw new Error(`unexpected GET ${url}`);
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function Where() {
  const location = useLocation();
  return <span data-testid="where">{location.search}</span>;
}

function renderTab(role: Role = "group_admin", search = "?tab=devsecops&view=findings") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/projects/p1${search}`]}>
        <DevSecOpsTab projectId="p1" role={role} defaultBranch="main" />
        <Where />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const where = () => screen.getByTestId("where").textContent ?? "";

async function openPanel(role: Role = "group_admin") {
  renderTab(role, "?tab=devsecops&view=findings&holds=sast");
  return screen.findByTestId("holds-list");
}

function row(id: string) {
  return screen
    .getAllByTestId("hold-row")
    .find((el) => el.getAttribute("data-hold-id") === id)!;
}

async function choose(ids: string[]) {
  for (const id of ids) {
    await userEvent.click(within(row(id)).getByTestId("hold-row-select"));
  }
}

describe("the baseline key banner", () => {
  it("names the checks no key can resolve and sends a Group Admin to the CI view", async () => {
    findingsPage.baseline_key_missing_check_types = ["iac", "sast"];
    renderTab("group_admin");
    const banner = await screen.findByTestId("findings-baseline-key-banner");
    expect(banner).toHaveAttribute("data-checks", "iac,sast");
    expect(banner).toHaveTextContent("IaC, SAST: uploads arrived");
    await userEvent.click(screen.getByTestId("findings-baseline-key-open-ci"));
    await waitFor(() => expect(where()).toContain("view=ci"));
    expect(where()).not.toContain("holds=");
  });

  it("asks anyone else to find a Group Admin", async () => {
    findingsPage.baseline_key_missing_check_types = ["iac"];
    renderTab("developer");
    const banner = await screen.findByTestId("findings-baseline-key-banner");
    expect(banner).toHaveTextContent("Ask a Group Admin");
    expect(screen.queryByTestId("findings-baseline-key-open-ci")).toBeNull();
  });

  it("is absent when every check has a key", async () => {
    renderTab("group_admin");
    await screen.findByTestId("finding-row");
    expect(screen.queryByTestId("findings-baseline-key-banner")).toBeNull();
  });
});

describe("the hold panel", () => {
  it("opens on the check of a held finding, keeps it in the URL and asks open holds", async () => {
    renderTab("group_admin");
    await screen.findByTestId("finding-row");
    const toggle = screen.getByTestId("findings-holds-toggle");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    await userEvent.click(toggle);
    await screen.findByTestId("holds-list");
    expect(where()).toContain("holds=sast");
    expect(holdCalls[0]).toEqual({ url: HOLDS, limit: 50, status: ["open"] });

    await userEvent.click(screen.getByTestId("findings-holds-toggle"));
    await waitFor(() => expect(where()).not.toContain("holds="));
    expect(screen.queryByTestId("holds-list")).toBeNull();
  });

  it("opens on the first check when no finding is held", async () => {
    findingsPage.items = [item({ check_type: "iac" })];
    renderTab("group_admin");
    await screen.findByTestId("finding-row");
    await userEvent.click(screen.getByTestId("findings-holds-toggle"));
    await waitFor(() => expect(where()).toContain("holds=secret_detection"));
  });

  it("switches the check and pages with the cursor", async () => {
    await openPanel();
    expect(screen.getAllByTestId("hold-row")).toHaveLength(2);
    await userEvent.click(screen.getByTestId("holds-load-more"));
    await waitFor(() => expect(screen.getAllByTestId("hold-row")).toHaveLength(3));
    expect(holdCalls.at(-1)).toMatchObject({ cursor: "c2" });
    expect(screen.queryByTestId("holds-load-more")).toBeNull();

    await userEvent.selectOptions(screen.getByTestId("holds-check"), "iac");
    await waitFor(() => expect(where()).toContain("holds=iac"));
    await waitFor(() =>
      expect(holdCalls.at(-1)).toMatchObject({ url: "/v1/projects/p1/security-checks/iac/holds" }),
    );
  });

  it("asks every status when the filter is cleared", async () => {
    await openPanel();
    await userEvent.click(screen.getByTestId("holds-filter-status"));
    const open = (await screen.findAllByTestId("holds-filter-status-option")).find(
      (el) => el.getAttribute("data-value") === "open",
    )!;
    await userEvent.click(open);
    await waitFor(() => expect(holdCalls.at(-1)).toEqual({ url: HOLDS, limit: 50 }));
  });

  it("says when the check has no holds", async () => {
    holdPages.first = { items: [], next_cursor: null };
    renderTab("group_admin", "?tab=devsecops&view=findings&holds=sast");
    expect(await screen.findByTestId("holds-empty")).toBeInTheDocument();
  });

  it("names the wait when the list fails while busy", async () => {
    vi.mocked(api.get).mockImplementation(async (url: string) => {
      if (url === "/v1/about") return { data: { features: { security_finding_states: true } } };
      if (url === LIST) return { data: findingsPage };
      if (url.endsWith("/holds")) throw problem(429, "rate-limited", {}, 12);
      throw new Error(`unexpected GET ${url}`);
    });
    renderTab("group_admin", "?tab=devsecops&view=findings&holds=sast");
    expect(await screen.findByTestId("holds-load-error")).toHaveTextContent("12 seconds");
  });

  it("shows each hold's target, reason, status, counts and notes", async () => {
    holdPages.first = {
      items: [
        hold("h1", { pending_approval_id: "a1", designator_known: false }),
        hold("h2", {
          status: "released",
          held_count: 0,
          decided_at: "2026-12-11T08:00:00Z",
          unit: { unit_id: "u2", tool_family: null, scan_target: "", retired_at: "2026-12-11T08:00:00Z" },
          reason: "unit_retired",
        }),
      ],
      next_cursor: null,
    };
    await openPanel();
    const first = row("h1");
    expect(first).toHaveTextContent("semgrep / legacy/");
    expect(first).toHaveTextContent("many findings disappeared at once");
    expect(first).toHaveTextContent("Open");
    expect(first).toHaveTextContent("20 of 21");
    expect(within(first).getByTestId("hold-note-pending")).toBeInTheDocument();
    expect(within(first).getByTestId("hold-note-designator")).toHaveTextContent(
      "only a super admin can release it",
    );
    const second = row("h2");
    expect(second).toHaveTextContent("whole repository");
    expect(second).toHaveTextContent("Released");
    expect(within(second).getByTestId("hold-note-retired")).toBeInTheDocument();
    expect(within(second).getByTestId("hold-note-decided")).toBeInTheDocument();
    // A closed hold is not chosen, and a retired target is not retired again.
    expect(within(second).queryByTestId("hold-row-select")).toBeNull();
    expect(within(second).queryByTestId("hold-row-retire")).toBeNull();
  });

  it("tells a super admin they may release a hold whose designator is unknown", async () => {
    holdPages.first = { items: [hold("h1", { designator_known: false })], next_cursor: null };
    await openPanel("super_admin");
    expect(within(row("h1")).getByTestId("hold-note-designator")).toHaveTextContent(
      "a super admin who did not make the key releases it",
    );
    await choose(["h1"]);
    expect(screen.queryByTestId("holds-bar-super-only")).toBeNull();
  });

  it.each<Role>(["viewer", "developer"])("is read-only for a %s", async (role) => {
    await openPanel(role);
    expect(screen.getByTestId("holds-read-only")).toBeInTheDocument();
    expect(screen.queryByTestId("hold-row-select")).toBeNull();
    expect(screen.queryByTestId("holds-select-all")).toBeNull();
    expect(screen.queryByTestId("hold-row-retire")).toBeNull();
  });
});

describe("deciding holds", () => {
  it("needs ten characters after trimming, and sends the trimmed justification", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({
      data: decision("release", [result("h1", { released_count: 5, resolved_count: 5 })]),
    });
    await openPanel();
    await choose(["h1"]);
    expect(screen.getByTestId("holds-bar")).toHaveAttribute("data-selected", "1");
    const box = screen.getByTestId("holds-justification");
    await userEvent.type(box, "   short     ");
    expect(screen.getByTestId("holds-release")).toBeDisabled();
    expect(screen.getByTestId("holds-dismiss")).toBeDisabled();
    await userEvent.clear(box);
    await userEvent.type(box, `  ${REASON}  `);
    await userEvent.click(screen.getByTestId("holds-release"));
    expect(post).toHaveBeenCalledWith(`${HOLDS}:release`, {
      hold_ids: ["h1"],
      justification: REASON,
    });
    const outcome = await screen.findByTestId("holds-result");
    expect(outcome).toHaveAttribute("data-action", "release");
    expect(outcome).toHaveTextContent("Released 1 of 1 holds.");
    expect(outcome).toHaveTextContent("Findings resolved: 5.");
    // The selection and the justification are cleared once answered.
    expect(screen.queryByTestId("holds-bar")).toBeNull();
  });

  it("selects every open hold with the header box, and the bar's clear empties it", async () => {
    await openPanel();
    await userEvent.click(screen.getByTestId("holds-select-all"));
    expect(screen.getByTestId("holds-bar")).toHaveAttribute("data-selected", "2");
    await userEvent.click(screen.getByTestId("holds-select-all"));
    expect(screen.queryByTestId("holds-bar")).toBeNull();
    await choose(["h1"]);
    await userEvent.click(within(screen.getByTestId("holds-bar")).getByText("Clear the selection"));
    expect(screen.queryByTestId("holds-bar")).toBeNull();
  });

  it("refuses more than fifty holds at once", async () => {
    holdPages.first = {
      items: Array.from({ length: 51 }, (_, i) => hold(`h${i}`)),
      next_cursor: null,
    };
    await openPanel();
    await userEvent.click(screen.getByTestId("holds-select-all"));
    await userEvent.type(screen.getByTestId("holds-justification"), REASON);
    expect(screen.getByTestId("holds-bar")).toHaveTextContent("Select at most 50 holds at once.");
    expect(screen.getByTestId("holds-release")).toBeDisabled();
  });

  it("warns before a dismissal closes waiting requests and about super-admin-only holds", async () => {
    holdPages.first = {
      items: [hold("h1", { pending_approval_id: "a1" }), hold("h2", { designator_known: false })],
      next_cursor: null,
    };
    await openPanel();
    await choose(["h1", "h2"]);
    expect(screen.getByTestId("holds-bar-pending")).toHaveTextContent(
      "Selected holds with a release request waiting: 1",
    );
    expect(screen.getByTestId("holds-bar-super-only")).toHaveTextContent(
      "only a super admin can release: 1",
    );
  });

  it("reports what each release did and each refusal in words", async () => {
    holdPages.first = {
      items: ["h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9", "h10"].map((id) => hold(id)),
      next_cursor: null,
    };
    vi.spyOn(api, "post").mockResolvedValue({
      data: decision("release", [
        result("h1", { released_count: 6, resolved_count: 4, skipped_finding_ids: ["x1", "x2"] }),
        refused("h2", 403, "designator_unknown"),
        refused("h3", 403, "baseline_key_holder"),
        refused("h4", 403, "target_retirer"),
        refused("h5", 409, "hold_closed"),
        refused("h6", 409, "secondary_source"),
        refused("h7", 409, "findings_have_open_requests"),
        refused("h8", 404, "not_found"),
        refused("h9", 409, "something_new"),
        result("h10", { hold_status: "open", released_count: 1, resolved_count: 1, skipped_finding_ids: ["x3"] }),
      ]),
    });
    await openPanel();
    await userEvent.click(screen.getByTestId("holds-select-all"));
    await userEvent.type(screen.getByTestId("holds-justification"), REASON);
    await userEvent.click(screen.getByTestId("holds-release"));
    const outcome = await screen.findByTestId("holds-result");
    expect(outcome).toHaveAttribute("data-succeeded", "2");
    expect(outcome).toHaveAttribute("data-failed", "8");
    const line = (id: string) =>
      within(outcome)
        .getAllByTestId("hold-outcome")
        .find((el) => el.getAttribute("data-hold-id") === id)!;
    expect(line("h1")).toHaveTextContent("semgrep / legacy/ (many findings disappeared at once)");
    expect(line("h1")).toHaveTextContent("Findings resolved: 4.");
    expect(line("h1")).toHaveTextContent("another scan target still reports them: 2.");
    expect(line("h1")).toHaveTextContent("Still held for their own open request: 2.");
    expect(line("h2")).toHaveTextContent("only a super admin who did not make the key");
    expect(line("h3")).toHaveTextContent("you designated or made the baseline key");
    expect(line("h4")).toHaveTextContent("you retired this scan target");
    expect(line("h5")).toHaveTextContent("already released or dismissed");
    expect(line("h6")).toHaveTextContent("dismissing still works");
    expect(line("h7")).toHaveTextContent("decide those first");
    expect(line("h8")).toHaveTextContent("not a hold of this check");
    expect(line("h9")).toHaveAttribute("data-error", "something_new");
    expect(line("h9")).toHaveTextContent(": refused");
    expect(line("h10")).not.toHaveTextContent("another scan target");
    expect(line("h10")).toHaveTextContent("Still held for their own open request: 1.");
    for (const id of ["h1", "h2", "h3", "h4", "h5", "h6", "h7", "h8", "h9", "h10"]) {
      expect(line(id).textContent).not.toContain("refused in English");
    }
    // No request to send: nothing needed two people.
    expect(screen.queryByTestId("holds-request-releases")).toBeNull();
    await userEvent.click(within(outcome).getByText("Hide"));
    expect(screen.queryByTestId("holds-result")).toBeNull();
  });

  it("dismisses and says how many findings are open again", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({
      data: decision("dismiss", [result("h1", { hold_status: "dismissed", returned_count: 7 })]),
    });
    await openPanel();
    await choose(["h1"]);
    await userEvent.type(screen.getByTestId("holds-justification"), REASON);
    await userEvent.click(screen.getByTestId("holds-dismiss"));
    expect(post).toHaveBeenCalledWith(`${HOLDS}:dismiss`, { hold_ids: ["h1"], justification: REASON });
    const outcome = await screen.findByTestId("holds-result");
    expect(outcome).toHaveTextContent("Dismissed 1 of 1 holds.");
    expect(outcome).toHaveTextContent("Findings open again in their scan target: 7.");
  });

  it("asks a second Group Admin for the holds the policy gives to two people", async () => {
    const post = vi.spyOn(api, "post").mockImplementation(async (url: string, body?: unknown) => {
      if (url === `${HOLDS}:release`) {
        return {
          data: decision("release", [
            refused("h1", 409, "approval_required"),
            refused("h2", 409, "approval_required"),
          ]),
        };
      }
      if (url === "/v1/transition-approvals") {
        const holdId = (body as { hold_id: string }).hold_id;
        if (holdId === "h2") throw problem(409, "conflict", { reason: "already_open" });
        return { data: { id: "a1", subject_kind: "hold", hold_id: holdId, target_status: "fixed", state: "pending" } };
      }
      throw new Error(`unexpected POST ${url}`);
    });
    await openPanel();
    await choose(["h1", "h2"]);
    await userEvent.type(screen.getByTestId("holds-justification"), REASON);
    await userEvent.click(screen.getByTestId("holds-release"));
    const outcome = await screen.findByTestId("holds-result");
    expect(outcome).toHaveTextContent("needs a second Group Admin to release it");
    await userEvent.click(screen.getByTestId("holds-request-releases"));
    const sent = await screen.findByTestId("holds-requests-result");
    expect(sent).toHaveAttribute("data-sent", "1");
    expect(sent).toHaveAttribute("data-failed", "1");
    expect(post).toHaveBeenCalledWith("/v1/transition-approvals", {
      hold_id: "h1",
      target_status: "fixed",
      justification: REASON,
    });
    const refusal = within(sent).getByTestId("holds-request-refused");
    expect(refusal).toHaveAttribute("data-hold-id", "h2");
    expect(refusal).toHaveAttribute("data-error", "request_already_open");
    expect(refusal).toHaveTextContent("already waiting for a decision");
    expect(within(sent).getByRole("link")).toHaveAttribute("href", "/approvals");
  });

  it.each([
    [problem(503, "security-finding-busy", { reason: "subject_busy" }, 5), "busy", "Try again in 5 seconds"],
    [problem(429, "rate-limited", {}, 30), "rate_limited", "Try again in 30 seconds"],
    [problem(409, "security-check-project-archived"), "archived", "The project is archived"],
    [problem(403, "security-check-role-insufficient"), "forbidden", "Your role on this project"],
  ])("names a refused decision: %#", async (error, token, text) => {
    vi.spyOn(api, "post").mockRejectedValue(error);
    await openPanel();
    await choose(["h1"]);
    await userEvent.type(screen.getByTestId("holds-justification"), REASON);
    await userEvent.click(screen.getByTestId("holds-release"));
    const notice = await screen.findByTestId("holds-error");
    expect(notice).toHaveAttribute("data-error", token);
    expect(notice).toHaveTextContent(text);
  });
});

describe("retiring a scan target", () => {
  async function openDrawer(role: Role) {
    renderTab(role, "?tab=devsecops&view=findings&finding=f1");
    return screen.findByTestId("finding-units");
  }

  it("is offered to a Group Admin for an active target only", async () => {
    const units = await openDrawer("group_admin");
    const buttons = within(units).getAllByTestId("unit-retire");
    expect(buttons).toHaveLength(1);
    expect(buttons[0]).toHaveAccessibleName("Retire the scan target semgrep / legacy/");
  });

  it.each<Role>(["developer", "viewer"])("is not offered to a %s", async (role) => {
    const units = await openDrawer(role);
    expect(within(units).queryByTestId("unit-retire")).toBeNull();
  });

  it("needs a reason and says how many findings are now held", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({
      data: { units: [{ unit_id: "u1", tool_family: "semgrep", scan_target: "legacy/", retired_at: "2026-12-14T09:00:00Z" }], findings_held: 3 },
    });
    const units = await openDrawer("group_admin");
    await userEvent.click(within(units).getByTestId("unit-retire"));
    const form = screen.getByTestId("retire-form");
    expect(form).toHaveTextContent("you cannot release that hold yourself");
    await userEvent.type(screen.getByTestId("retire-reason"), "    gone    ");
    expect(screen.getByTestId("retire-submit")).toBeDisabled();
    await userEvent.clear(screen.getByTestId("retire-reason"));
    await userEvent.type(screen.getByTestId("retire-reason"), ` ${REASON} `);
    await userEvent.click(screen.getByTestId("retire-submit"));
    expect(post).toHaveBeenCalledWith("/v1/projects/p1/security-checks/sast/targets/retire", {
      unit_ids: ["u1"],
      reason: REASON,
    });
    const done = await screen.findByTestId("retire-result");
    expect(done).toHaveAttribute("data-held", "3");
    expect(done).toHaveTextContent("now held: 3");
    await userEvent.click(within(done).getByText("Close"));
    expect(screen.queryByTestId("retire-result")).toBeNull();
  });

  it("cancels without asking", async () => {
    const post = vi.spyOn(api, "post");
    const units = await openDrawer("group_admin");
    await userEvent.click(within(units).getByTestId("unit-retire"));
    await userEvent.click(within(screen.getByTestId("retire-form")).getByText("Cancel"));
    expect(screen.queryByTestId("retire-form")).toBeNull();
    expect(post).not.toHaveBeenCalled();
  });

  it.each([
    [problem(409, "security-check-target-retired", { reason: "unit_retired" }), "target_retired", "already retired"],
    [problem(404, "about:blank"), "target_not_found", "no longer in the check"],
    [problem(503, "security-finding-busy", { reason: "subject_busy" }, 5), "busy", "Try again in 5 seconds"],
    [problem(404, "security-findings-disabled"), "disabled", "turned off on this server"],
  ])("names a refused retirement: %#", async (error, token, text) => {
    vi.spyOn(api, "post").mockRejectedValue(error);
    const units = await openDrawer("group_admin");
    await userEvent.click(within(units).getByTestId("unit-retire"));
    await userEvent.type(screen.getByTestId("retire-reason"), REASON);
    await userEvent.click(screen.getByTestId("retire-submit"));
    const notice = await screen.findByTestId("retire-error");
    expect(notice).toHaveAttribute("data-error", token);
    expect(notice).toHaveTextContent(text);
  });

  it("is offered from a hold row too, in a dialog", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({
      data: { units: [], findings_held: 0 },
    });
    await openPanel();
    await userEvent.click(within(row("h1")).getByTestId("hold-row-retire"));
    const dialog = await screen.findByTestId("holds-retire-dialog");
    await userEvent.type(within(dialog).getByTestId("retire-reason"), REASON);
    await userEvent.click(within(dialog).getByTestId("retire-submit"));
    expect(post).toHaveBeenCalledWith("/v1/projects/p1/security-checks/sast/targets/retire", {
      unit_ids: ["u1"],
      reason: REASON,
    });
    expect(await within(dialog).findByTestId("retire-result")).toHaveAttribute("data-held", "0");
    await userEvent.click(within(dialog).getByText("Close"));
    await waitFor(() => expect(screen.queryByTestId("holds-retire-dialog")).toBeNull());
  });

  it("links a held target to the hold panel and closes the drawer", async () => {
    const units = await openDrawer("developer");
    await userEvent.click(within(units).getByTestId("unit-show-hold"));
    await waitFor(() => expect(where()).toContain("holds=sast"));
    expect(where()).not.toContain("finding=");
  });

  it("drops the panel from the URL when the tab leaves the findings view", async () => {
    await openPanel();
    await userEvent.click(screen.getByTestId("devsecops-view-ci"));
    await waitFor(() => expect(where()).not.toContain("holds="));
  });
});

describe("refusals of a release request", () => {
  const t = i18n.getFixedT("en", "devsecops");
  it.each([
    [problem(403, "conflict", { reason: "not_team_admin" }), "not_team_admin", "Only a Group Admin"],
    [problem(409, "conflict", { reason: "approval_not_required" }), "approval_not_required", "Release the hold directly"],
    [problem(409, "conflict", { reason: "already_open" }), "request_already_open", "already waiting"],
    [problem(409, "conflict", { reason: "subject_state" }), "hold_closed", "released or dismissed meanwhile"],
    // The type decides before the shared `subject_state` token.
    [problem(409, "security-finding-secondary-source", { reason: "subject_state" }), "secondary_source", "portal's own scan"],
    [problem(503, "conflict", { reason: "subject_busy" }, 5), "busy", "Try again in 5 seconds"],
  ])("%#: %s", (error, token, text) => {
    expect(holdErrorKind(error, "request")).toBe(token);
    expect(holdErrorMessage(error, t, "request")).toContain(text);
  });

  it("leaves a request token to the request call, and anything unknown to the fallback", () => {
    // `already_open` on a decision is not the hold request sentence.
    expect(holdErrorKind(problem(409, "conflict", { reason: "already_open" }), "decide")).toBe(
      "already_open",
    );
    expect(holdErrorKind(new Error("network"), "request")).toBe("other");
    expect(holdErrorMessage(new Error("network"), t, "request")).not.toBe("");
  });
});
