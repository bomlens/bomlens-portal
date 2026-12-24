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
import { api } from "@/lib/api";
import type { ProjectVerdictCutover } from "@/lib/projectsApi";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

// Virtuoso renders no rows in jsdom (it measures the viewport); the real
// module stays underneath so the mock follows its other exports.
vi.mock("react-virtuoso", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-virtuoso")>()),
  Virtuoso: <T,>({
    data,
    itemContent,
  }: {
    data: T[];
    itemContent: (index: number, item: T) => React.ReactNode;
  }) => (
    <div data-testid="virtuoso-stub">
      {data.map((item, idx) => (
        <div key={idx}>{itemContent(idx, item)}</div>
      ))}
    </div>
  ),
}));

const BASE = "https://trustedoss.dev/problems/";
const LIST = "/v1/projects/p1/findings";

function problem(
  status: number,
  slug: string,
  extensions: Record<string, unknown> = {},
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
    location_uri: "app/handlers.py",
    start_line: 42,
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

function detail(patch: Partial<SecurityFindingDetail> = {}): SecurityFindingDetail {
  return {
    ...item(),
    gate_baseline_source: null,
    first_seen_run_id: "r1",
    last_seen_run_id: "r2",
    first_seen_baseline_at: "2026-12-01T09:00:00Z",
    last_seen_baseline_at: "2026-12-08T09:00:00Z",
    last_seen_baseline_run_id: "r2",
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
        scan_target: "",
        state: "present",
        hold_reason: null,
        hold_id: null,
        evidence_run_id: "r2",
        changed_at: "2026-12-08T09:00:00Z",
        unit_current_run_id: "r2",
        unit_retired_at: null,
      },
    ],
    occurrences: [
      {
        run_id: "r2",
        received_at: "2026-12-08T09:00:00Z",
        executed_at: null,
        trigger: "push",
        ref: "main",
        commit_sha: "abcdef0123456789",
        scan_target: "",
        tool_name: "Semgrep",
        tool_version: "1.90.0",
        baseline_eligible: true,
        severity: "high",
        location_uri: "app/handlers.py",
        start_line: 42,
        end_line: 42,
        occurrence_count: 1,
        tool_suppressed: false,
        message: "eval on input",
      },
    ],
    occurrence_total: 1,
    ...patch,
  };
}

function page(patch: Partial<SecurityFindingPage> = {}): SecurityFindingPage {
  return {
    items: [
      item(),
      item({ id: "f2", rule_id: "secret.aws", check_type: "secret_detection", secret: true, severity: "critical", status: "new" }),
      item({ id: "f3", rule_id: "sca.lodash", check_type: "sca", status: null, secondary_source: true }),
    ],
    next_cursor: null,
    baseline_key_missing_check_types: [],
    baseline_sources: [
      { check_type: "sca", baseline_source: "self_scan", configured_source: null, secondary_total: 4 },
      { check_type: "container", baseline_source: "sarif_upload", configured_source: null, secondary_total: 0 },
    ],
    ...patch,
  };
}

/** Bring a filter out of the "Add filter" menu. */
async function addFilter(filter: string): Promise<void> {
  await userEvent.click(screen.getByTestId("findings-more-filters"));
  await userEvent.click(
    await screen.findByTestId(`findings-more-filters-option-${filter}`),
  );
  await screen.findByTestId(`findings-filter-${filter}`);
}

type Get = (url: string, config?: { params?: Record<string, unknown> }) => unknown;

let getHandler: Get;
/** What `/v1/about` says about findings, or "fail" for an error. */
let about: boolean | "fail";
let listCalls: Record<string, unknown>[];

beforeEach(async () => {
  await i18n.changeLanguage("en");
  listCalls = [];
  getHandler = (url, config) => {
    if (url === LIST) {
      listCalls.push(config?.params ?? {});
      return config?.params?.pr_only === "true"
        ? page({ items: [item({ id: "f9", rule_id: "pr.rule", status: null, pr_only: true })] })
        : page();
    }
    if (url === `${LIST}/f1`) return detail();
    if (url === `${LIST}/f2`) return detail({ id: "f2", rule_id: "secret.aws", check_type: "secret_detection", secret: true, status: "analyzing", no_longer_detected: true });
    if (url === `${LIST}/f3`)
      return detail({ id: "f3", rule_id: "sca.lodash", check_type: "sca", status: null, secondary_source: true, gate_baseline_source: "self_scan" });
    if (url === "/v1/projects/p1/assignable-members")
      return { members: [{ user_id: "u-kim", full_name: "Kim" }], total: 1 };
    if (url === "/v1/projects/p1/security-checks")
      return { project_id: "p1", applied_window_days: 30, maturity: { level: 1, missing_for_next_level: [], not_applicable_in_level: [], next_level_decided: true }, gates: [] };
    throw new Error(`unexpected GET ${url}`);
  };
  about = true;
  vi.spyOn(api, "get").mockImplementation(async (url: string, config?: unknown) => {
    if (url === "/v1/about") {
      if (about === "fail") throw problem(500, "server-error");
      return { data: { product: "BomLens Portal", documents: [], features: { security_finding_states: about } } };
    }
    const answer = getHandler(url, config as { params?: Record<string, unknown> });
    if (answer instanceof Error) throw answer;
    return { data: answer };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function Where() {
  const location = useLocation();
  return <span data-testid="where">{location.search}</span>;
}

function renderTab(
  role: "viewer" | "developer" | "group_admin" = "developer",
  search = "?tab=devsecops&view=findings",
  verdictCutover: ProjectVerdictCutover[] | null = null,
) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[`/projects/p1${search}`]}>
        <DevSecOpsTab
          projectId="p1"
          role={role}
          defaultBranch="main"
          verdictCutover={verdictCutover}
        />
        <Where />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function openDrawer(id: string) {
  const row = await screen.findByText((_, el) => el?.getAttribute("data-finding-id") === id && el.getAttribute("data-testid") === "finding-row");
  await userEvent.click(within(row).getByTestId("finding-row-open"));
  return screen.findByTestId("finding-status-form");
}

const SUMMARY = {
  project_id: "p1",
  applied_window_days: 30,
  maturity: { level: 1, missing_for_next_level: [], not_applicable_in_level: [], next_level_decided: true },
  gates: [],
};

describe("the findings sub view and the feature flag", () => {
  it("is hidden while /v1/about says findings are off, and the list is not asked", async () => {
    about = false;
    renderTab("developer", "?tab=devsecops");
    // Absence is asserted once the flag is known, not while it is on the way
    // (the sub view is hidden then too).
    await waitFor(() =>
      expect(screen.getByTestId("devsecops-tab")).toHaveAttribute("data-findings", "off"),
    );
    expect(screen.getByTestId("devsecops-view-ci")).toBeInTheDocument();
    expect(screen.queryByTestId("devsecops-view-findings")).toBeNull();
    expect(listCalls).toEqual([]);
  });

  it("is offered when /v1/about says findings are on", async () => {
    renderTab("developer", "?tab=devsecops");
    expect(await screen.findByTestId("devsecops-view-findings")).toBeInTheDocument();
    expect(screen.getByTestId("devsecops-tab")).toHaveAttribute("data-findings", "on");
  });

  it("explains itself on a direct link when the flag is off, without asking the list", async () => {
    about = false;
    renderTab();
    expect(await screen.findByTestId("findings-unavailable")).toHaveTextContent(
      "Findings are not available on this server",
    );
    expect(listCalls).toEqual([]);
  });

  it("asks the list when /v1/about failed, and reads its disabled answer", async () => {
    about = "fail";
    getHandler = (url) => {
      if (url === LIST) {
        listCalls.push({});
        return problem(404, "security-findings-disabled");
      }
      if (url === "/v1/projects/p1/security-checks") return SUMMARY;
      throw new Error(url);
    };
    renderTab();
    expect(await screen.findByTestId("findings-unavailable")).toBeInTheDocument();
    expect(listCalls.length).toBeGreaterThan(0);
  });

  it("tells a project 404 apart from the disabled feature", async () => {
    getHandler = (url) => {
      if (url === LIST) return problem(404, "security-check-project-not-found");
      throw new Error(url);
    };
    renderTab();
    expect(await screen.findByTestId("findings-table-error")).toBeInTheDocument();
    expect(screen.queryByTestId("findings-unavailable")).toBeNull();
  });
});

describe("the list", () => {
  it("sends the default query and lists rows with severity and status labels", async () => {
    renderTab();
    const rows = await screen.findAllByTestId("finding-row");
    expect(rows).toHaveLength(3);
    expect(listCalls[0]).toEqual({ sort: "severity", limit: 50, pr_only: "false" });
    expect(rows[0]).toHaveTextContent("High");
    expect(rows[0]).toHaveTextContent("Analyzing");
    // The secondary finding has no status and cannot be selected.
    expect(within(rows[2]).queryByTestId("finding-row-select")).toBeNull();
    expect(rows[2]).toHaveTextContent("Secondary source");
  });

  it("says how many secondary findings are folded and shows them on request", async () => {
    renderTab();
    const banner = await screen.findByTestId("findings-secondary-banner");
    expect(banner).toHaveAttribute("data-total", "4");
    expect(banner).toHaveTextContent("Findings of SCA uploads folded away: 4.");
    await userEvent.click(screen.getByTestId("findings-secondary-toggle"));
    await waitFor(() =>
      expect(listCalls.some((p) => p.include_secondary === "true")).toBe(true),
    );
  });

  it("narrows by severity and sort with inline filters", async () => {
    renderTab();
    await screen.findAllByTestId("finding-row");
    await userEvent.click(screen.getByTestId("findings-filter-severity"));
    const critical = (await screen.findAllByTestId("findings-filter-severity-option")).find(
      (el) => el.getAttribute("data-value") === "critical",
    )!;
    await userEvent.click(critical);
    await waitFor(() =>
      expect(listCalls.some((p) => JSON.stringify(p.severity) === '["critical"]')).toBe(true),
    );
    await userEvent.keyboard("{Escape}");
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "last_seen");
    await waitFor(() => expect(listCalls.some((p) => p.sort === "last_seen")).toBe(true));
  });

  it("lists findings only pull requests reported in their own section", async () => {
    renderTab();
    await screen.findAllByTestId("finding-row");
    await userEvent.click(screen.getByTestId("findings-pr-only-toggle"));
    const table = await screen.findByTestId("findings-pr-only-table");
    expect(table).toHaveTextContent("pr.rule");
    expect(listCalls.some((p) => p.pr_only === "true" && p.status === undefined)).toBe(true);
  });

  it("shows an empty state that names the filters", async () => {
    getHandler = (url) => {
      if (url === LIST) return page({ items: [], baseline_sources: [] });
      throw new Error(url);
    };
    renderTab();
    expect(await screen.findByTestId("findings-table-empty")).toHaveTextContent("No findings yet");
  });
});

describe("the drawer", () => {
  it("opens from a row, keeps the finding in the URL and closes", async () => {
    renderTab();
    await openDrawer("f1");
    expect(screen.getByTestId("where")).toHaveTextContent("finding=f1");
    expect(screen.getByTestId("finding-drawer-title")).toHaveTextContent("python.eval");
    expect(screen.getByTestId("finding-occurrences")).toHaveTextContent("eval on input");
  });

  it("opens from the URL alone", async () => {
    renderTab("developer", "?tab=devsecops&view=findings&finding=f3");
    expect(await screen.findByTestId("finding-gate-baseline-source")).toHaveTextContent(
      "The portal's own scan",
    );
    expect(screen.getByTestId("finding-status-secondary")).toBeInTheDocument();
    expect(screen.queryByTestId("finding-transition-analyzing")).toBeNull();
  });

  it("does not offer suppressed, and needs a reason for false positive", async () => {
    const patch = vi.spyOn(api, "patch").mockResolvedValue({
      status: 200,
      data: detail({ status: "false_positive" }),
    });
    renderTab();
    await openDrawer("f1");
    expect(screen.queryByTestId("finding-transition-suppressed")).toBeNull();
    await userEvent.click(screen.getByTestId("finding-transition-false_positive"));
    const submit = screen.getByTestId("finding-transition-submit");
    await userEvent.type(screen.getByTestId("finding-transition-justification"), "short");
    expect(submit).toBeDisabled();
    await userEvent.type(screen.getByTestId("finding-transition-justification"), " but now long enough");
    await userEvent.click(submit);
    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith(`${LIST}/f1/status`, {
        status: "false_positive",
        expected_status: "analyzing",
        justification: "short but now long enough",
        revocation_confirmed: undefined,
      }),
    );
  });

  it("asks for the revocation of a secret before fixed", async () => {
    const patch = vi.spyOn(api, "patch").mockResolvedValue({
      status: 200,
      data: detail({ id: "f2", status: "fixed", secret: true, check_type: "secret_detection" }),
    });
    renderTab();
    await openDrawer("f2");
    expect(screen.getByTestId("finding-secret-notice")).toHaveTextContent("still has to be revoked");
    await userEvent.click(screen.getByTestId("finding-transition-fixed"));
    await userEvent.type(screen.getByTestId("finding-transition-justification"), "Rotated in the console");
    expect(screen.getByTestId("finding-transition-submit")).toBeDisabled();
    await userEvent.click(screen.getByTestId("finding-transition-revoked"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith(
        `${LIST}/f2/status`,
        expect.objectContaining({ status: "fixed", revocation_confirmed: true }),
      ),
    );
  });

  it("says where a request went when the policy needs a second person (202)", async () => {
    vi.spyOn(api, "patch").mockResolvedValue({
      status: 202,
      data: { id: "a1", target_status: "fixed", state: "pending" },
    });
    renderTab();
    await openDrawer("f1");
    await userEvent.click(screen.getByTestId("finding-transition-fixed"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    const notice = await screen.findByTestId("finding-approval-requested");
    expect(notice).toHaveTextContent("needs a second person for Fixed");
    expect(within(notice).getByRole("link")).toHaveAttribute("href", "/approvals");
  });

  it.each([
    [problem(409, "security-finding-status-changed", { reason: "status_changed", current_status: "fixed" }), "status_changed", "changed this finding meanwhile"],
    [problem(409, "security-finding-secondary-source", { reason: "secondary_source" }), "secondary_source", "portal's own scan"],
    [problem(503, "security-finding-busy", { reason: "subject_busy" }), "busy", "Try again in a few seconds"],
    [problem(429, "rate-limited"), "rate_limited", "Too many changes"],
    [problem(409, "security-finding-no-status", { reason: "no_status" }), "no_status", "has no status"],
    [problem(409, "security-check-project-archived"), "archived", "archived"],
    [problem(422, "security-finding-revocation-required", { reason: "revocation_required" }), "revocation_required", "confirm the revocation"],
  ])("translates a refusal (%#: %s)", async (error, token, text) => {
    vi.spyOn(api, "patch").mockRejectedValue(error);
    renderTab();
    await openDrawer("f1");
    await userEvent.click(screen.getByTestId("finding-transition-fixed"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    const notice = await screen.findByTestId("finding-transition-error");
    expect(notice).toHaveAttribute("data-error", token);
    expect(notice).toHaveTextContent(text);
    expect(notice).not.toHaveTextContent("refused in English");
  });

  it.each([
    [503, "security-finding-busy", "busy", "Try again in 7 seconds"],
    [429, "rate-limited", "rate_limited", "Try again in 7 seconds"],
  ])("names the wait the server asked for (%i)", async (status, slug, token, text) => {
    vi.spyOn(api, "patch").mockRejectedValue(
      new ProblemError("refused", {
        status,
        title: "Refused",
        detail: "refused in English",
        problem: { type: `${BASE}${slug}`, title: "Refused", status, detail: "x" },
        retryAfterSeconds: 7,
      }),
    );
    renderTab();
    await openDrawer("f1");
    await userEvent.click(screen.getByTestId("finding-transition-fixed"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    const notice = await screen.findByTestId("finding-transition-error");
    expect(notice).toHaveAttribute("data-error", token);
    expect(notice).toHaveTextContent(text);
  });

  it("offers to load the finding again after a status change by someone else", async () => {
    vi.spyOn(api, "patch").mockRejectedValue(
      problem(409, "security-finding-status-changed", { reason: "status_changed" }),
    );
    renderTab();
    await openDrawer("f1");
    await userEvent.click(screen.getByTestId("finding-transition-fixed"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    const before = vi.mocked(api.get).mock.calls.filter(([url]) => url === `${LIST}/f1`).length;
    await userEvent.click(await screen.findByTestId("finding-transition-reload"));
    await waitFor(() =>
      expect(vi.mocked(api.get).mock.calls.filter(([url]) => url === `${LIST}/f1`).length).toBe(before + 1),
    );
  });

  it("is read-only for a viewer", async () => {
    renderTab("viewer");
    await openDrawer("f1");
    expect(screen.getByTestId("finding-status-read-only")).toBeInTheDocument();
    expect(screen.queryByTestId("finding-transition-fixed")).toBeNull();
    expect(screen.queryByTestId("finding-assignment-save")).toBeNull();
    expect(screen.queryByTestId("findings-table-select-all")).toBeNull();
  });

  it("sends only the changed assignment fields and translates a refusal", async () => {
    const patch = vi
      .spyOn(api, "patch")
      .mockRejectedValueOnce(problem(422, "security-finding-invalid-assignment", { reason: "invalid_ticket_url" }))
      .mockResolvedValueOnce({ status: 200, data: detail({ assignee_user_id: "u-kim", assignee_display_name: "Kim" }) });
    renderTab();
    await openDrawer("f1");
    await userEvent.type(screen.getByTestId("finding-ticket-url"), "ftp://x");
    await userEvent.click(screen.getByTestId("finding-assignment-save"));
    expect(await screen.findByTestId("finding-assignment-error")).toHaveTextContent("http or https");
    expect(patch).toHaveBeenLastCalledWith(`${LIST}/f1/assignment`, { ticket_url: "ftp://x" });
    await userEvent.clear(screen.getByTestId("finding-ticket-url"));
    await userEvent.selectOptions(screen.getByTestId("finding-assignee-select"), "u-kim");
    await userEvent.click(screen.getByTestId("finding-assignment-save"));
    await waitFor(() =>
      expect(patch).toHaveBeenLastCalledWith(`${LIST}/f1/assignment`, { assignee_user_id: "u-kim" }),
    );
  });

  it("checks a ticket and shows the tracker's answer", async () => {
    getHandler = ((orig) => (url: string, config?: { params?: Record<string, unknown> }) =>
      url === `${LIST}/f1`
        ? detail({ ticket_url: "https://tracker.example.test/SEC-1", ticket_key: "SEC-1" })
        : orig(url, config))(getHandler);
    const post = vi.spyOn(api, "post").mockResolvedValue({
      data: { finding_id: "f1", ticket_status: "Done", ticket_resolved: true, ticket_checked_at: "2026-12-09T00:00:00Z", ticket_check_error: null },
    });
    renderTab();
    await openDrawer("f1");
    await userEvent.click(screen.getByTestId("finding-ticket-refresh"));
    expect(post).toHaveBeenCalledWith(`${LIST}/f1/ticket-status/refresh`);
    expect(await screen.findByTestId("finding-ticket-status")).toHaveTextContent("Resolved in the tracker (Done)");
  });
});

describe("bulk changes", () => {
  it("changes the selected findings and lists each refusal", async () => {
    const post = vi.spyOn(api, "post").mockResolvedValue({
      data: {
        target_status: "analyzing",
        total: 2,
        succeeded: 1,
        failed: 1,
        results: [
          { finding_id: "f1", success: true, status_code: 200, error: "already_at_target", detail: null, allowed_to: null },
          { finding_id: "f2", success: false, status_code: 422, error: "invalid_transition", detail: "x", allowed_to: ["analyzing"] },
        ],
      },
    });
    renderTab();
    await screen.findAllByTestId("finding-row");
    await userEvent.click(screen.getByTestId("findings-table-select-all"));
    expect(screen.getByTestId("findings-bulk-bar")).toHaveAttribute("data-selected", "2");
    await userEvent.selectOptions(screen.getByTestId("findings-bulk-target"), "analyzing");
    await userEvent.click(screen.getByTestId("findings-bulk-submit"));
    await waitFor(() =>
      expect(post).toHaveBeenCalledWith(`${LIST}:bulk-transition`, {
        finding_ids: ["f1", "f2"],
        target_status: "analyzing",
        justification: undefined,
        revocation_confirmed: undefined,
      }),
    );
    const result = await screen.findByTestId("findings-bulk-result");
    expect(result).toHaveTextContent("1 of 2 findings moved to Analyzing");
    const refused = within(result).getByTestId("findings-bulk-refused");
    expect(refused).toHaveAttribute("data-finding-id", "f2");
    expect(refused).toHaveTextContent("secret.aws: the workflow does not allow this change");
    expect(screen.queryByTestId("findings-bulk-bar")).toBeNull();
  });

  it("asks for the revocation when a selected secret moves to fixed", async () => {
    renderTab();
    await screen.findAllByTestId("finding-row");
    await userEvent.click(screen.getByTestId("findings-table-select-all"));
    await userEvent.selectOptions(screen.getByTestId("findings-bulk-target"), "fixed");
    expect(screen.getByTestId("findings-bulk-revoked")).toBeInTheDocument();
    expect(screen.getByTestId("findings-bulk-submit")).toBeDisabled();
  });

  it("explains a batch refused because the status needs approval", async () => {
    vi.spyOn(api, "post").mockRejectedValue(
      problem(409, "security-finding-approval-required", { reason: "approval_required" }),
    );
    renderTab();
    const rows = await screen.findAllByTestId("finding-row");
    await userEvent.click(within(rows[0]).getByTestId("finding-row-select"));
    await userEvent.selectOptions(screen.getByTestId("findings-bulk-target"), "fixed");
    await userEvent.click(screen.getByTestId("findings-bulk-submit"));
    expect(await screen.findByTestId("findings-bulk-error")).toHaveTextContent(
      "one at a time",
    );
  });
});

/** An SCA finding of the portal's own scan on a cut-over check (unit 2b-16). */
function scaItem(patch: Partial<SecurityFindingItem> = {}): SecurityFindingItem {
  return item({
    id: "s1",
    check_type: "sca",
    tool_family: null,
    rule_id: "CVE-2026-1001",
    fingerprint_basis: "package",
    location_uri: null,
    start_line: null,
    package_purl: "pkg:npm/axios",
    vulnerability_ref: "CVE-2026-1001",
    status: "fixed",
    effective_status: "fixed",
    resolved_at: "2026-12-10T09:00:00Z",
    reopened_count: 2,
    due_on: "2026-12-15",
    due_source: "manual",
    overdue: true,
    observed_by: ["portal"],
    verdict_cut_over: true,
    verdict_status: "exploitable",
    ...patch,
  });
}

const OBSERVATION = {
  vulnerability_finding_id: "vf9",
  scan_id: "scan9",
  scan_kind: "source",
  scan_status: "succeeded",
  ref: "main",
  scanned_at: "2026-12-09T09:00:00Z",
  completed_at: "2026-12-09T09:10:00Z",
  package: "pkg:npm/axios@0.21.0",
  installed_version: "0.21.0",
  fixed_version: "0.21.1",
};

function scaWorld(items: SecurityFindingItem[], detailOf: Record<string, SecurityFindingDetail>) {
  const fallback = getHandler;
  getHandler = (url, config) => {
    if (url === LIST) {
      listCalls.push(config?.params ?? {});
      return page({ items });
    }
    const id = url.startsWith(`${LIST}/`) ? url.slice(LIST.length + 1) : null;
    if (id !== null && detailOf[id]) return detailOf[id];
    return fallback(url, config);
  };
}

async function rowOf(id: string) {
  const rows = await screen.findAllByTestId("finding-row");
  const row = rows.find((el) => el.getAttribute("data-finding-id") === id);
  expect(row, id).toBeDefined();
  return row!;
}

async function expand(id: string) {
  await userEvent.click(within(await rowOf(id)).getByTestId("finding-row-expand"));
  return screen.findByTestId("finding-package-details");
}

const S2 = scaItem({
  id: "s2",
  rule_id: "CVE-2026-1002",
  package_purl: "pkg:npm/lodash",
  status: "analyzing",
  effective_status: "analyzing",
  verdict_cut_over: false,
  verdict_status: null,
  observed_by: ["portal", "sarif"],
  resolved_at: null,
  // The uploads' lifecycle: it came back once.
  reopened_count: 1,
  due_source: "sla",
  overdue: false,
});
const S3 = scaItem({
  id: "s3",
  rule_id: "CVE-2026-1003",
  // The state it had before the source changed; runs no longer move it.
  status: "new",
  effective_status: "new",
  secondary_source: true,
  verdict_status: "not_affected",
  observed_by: ["sarif"],
});

describe("SCA findings in the list (unit 2b-16)", () => {
  beforeEach(() => {
    scaWorld([item({ observed_by: ["sarif"] }), scaItem(), S2, S3], {
      s1: detail({ ...scaItem(), observations: [OBSERVATION], observation_total: 1 }),
      s2: detail({ ...S2, observations: [], observation_total: 0 }),
      s3: detail({ ...S3, observations: [], observation_total: 0 }),
    });
  });

  it("names each row's source and filters by it", async () => {
    renderTab();
    expect(within(await rowOf("f1")).getByTestId("finding-row-source")).toHaveTextContent(/^Upload$/);
    expect(within(await rowOf("s1")).getByTestId("finding-row-source")).toHaveTextContent(/^Portal scan$/);
    expect(within(await rowOf("s2")).getByTestId("finding-row-source")).toHaveTextContent(
      /^Upload, Portal scan$/,
    );
    await addFilter("source");
    await userEvent.click(screen.getByTestId("findings-filter-source"));
    const portal = (await screen.findAllByTestId("findings-filter-source-option")).find(
      (el) => el.getAttribute("data-value") === "portal",
    )!;
    await userEvent.click(portal);
    await waitFor(() =>
      expect(listCalls.some((p) => JSON.stringify(p.source) === '["portal"]')).toBe(true),
    );
    expect(listCalls[0].source).toBeUndefined();
  });

  it("expands a package row only, and folds it again", async () => {
    renderTab();
    expect(within(await rowOf("f1")).queryByTestId("finding-row-expand")).toBeNull();
    const toggle = within(await rowOf("s1")).getByTestId("finding-row-expand");
    expect(toggle).toHaveAttribute("aria-expanded", "false");
    expect(toggle).toHaveAccessibleName("Show the package details of CVE-2026-1001");
    const details = await expand("s1");
    expect(toggle).toHaveAttribute("aria-expanded", "true");
    expect(toggle).toHaveAttribute("aria-controls", details.id);
    await userEvent.click(toggle);
    expect(screen.queryByTestId("finding-package-details")).toBeNull();
    expect(toggle).toHaveAttribute("aria-expanded", "false");
  });

  it("shows the versions, both states, the deadline and the Vulnerabilities tab link", async () => {
    renderTab();
    const details = await expand("s1");
    expect(within(details).getByTestId("finding-package-purl")).toHaveTextContent("pkg:npm/axios");
    expect(await within(details).findByText("0.21.0")).toBeInTheDocument();
    expect(within(details).getByTestId("finding-package-fixed")).toHaveTextContent("0.21.1");
    expect(details).toHaveTextContent("Status from the scans");
    expect(within(details).getByTestId("finding-package-status")).toHaveTextContent("Fixed");
    const verdict = within(details).getByTestId("finding-package-verdict");
    expect(verdict).toHaveTextContent("Exploitable");
    expect(verdict).toHaveAttribute("data-differs", "true");
    expect(within(details).getByTestId("finding-package-reopened")).toHaveTextContent("2 times");
    const deadline = within(details).getByTestId("finding-package-deadline");
    expect(deadline).toHaveTextContent("2026-12-15");
    expect(within(deadline).getByTestId("finding-package-due-manual")).toHaveTextContent("Set by a person");
    expect(within(deadline).getByTestId("finding-package-overdue")).toHaveTextContent("Overdue");
    expect(within(details).getByTestId("finding-package-open-vulnerability")).toHaveAttribute(
      "href",
      "/projects/p1?tab=vulnerabilities&vuln=vf9",
    );
  });

  it("takes the versions and the link from the newest succeeded scan, not a failed re-run", async () => {
    const failed = {
      ...OBSERVATION,
      vulnerability_finding_id: "vf-failed",
      scan_id: "scan-failed",
      scan_status: "failed",
      installed_version: "9.9.9",
      fixed_version: "9.9.10",
    };
    scaWorld([scaItem()], {
      s1: detail({ ...scaItem(), observations: [failed, OBSERVATION], observation_total: 2 }),
    });
    renderTab();
    const details = await expand("s1");
    expect(await within(details).findByText("0.21.0")).toBeInTheDocument();
    expect(within(details).getByTestId("finding-package-fixed")).toHaveTextContent("0.21.1");
    expect(details).not.toHaveTextContent("9.9.9");
    expect(within(details).getByTestId("finding-package-open-vulnerability")).toHaveAttribute(
      "href",
      "/projects/p1?tab=vulnerabilities&vuln=vf9",
    );
  });

  it("shows no versions and no link when only a failed scan saw the finding", async () => {
    const failed = { ...OBSERVATION, scan_status: "failed", installed_version: "9.9.9" };
    scaWorld([scaItem()], {
      s1: detail({ ...scaItem(), observations: [failed], observation_total: 1 }),
    });
    renderTab();
    const details = await expand("s1");
    expect(await within(details).findByText(/the Vulnerabilities tab has no row/)).toBeInTheDocument();
    expect(details).not.toHaveTextContent("9.9.9");
    expect(within(details).queryByTestId("finding-package-open-vulnerability")).toBeNull();
  });

  it("shows a person's date without an SLA with its own label and no overdue mark (unit 3-01)", async () => {
    const untracked = scaItem({
      status: null,
      effective_status: null,
      pr_only: true,
      due_on: null,
      due_source: null,
      overdue: false,
      manual_due_on: "2026-12-01",
    });
    scaWorld([untracked], { s1: detail({ ...untracked, observations: [OBSERVATION] }) });
    renderTab();
    const deadline = within(await expand("s1")).getByTestId("finding-package-deadline");
    const person = within(deadline).getByTestId("finding-package-person-due");
    expect(person).toHaveAttribute("data-person-due-on", "2026-12-01");
    expect(person).toHaveTextContent("Set by a person, not an SLA: 2026-12-01");
    expect(within(deadline).queryByTestId("finding-package-due-manual")).toBeNull();
    expect(within(deadline).queryByTestId("finding-package-overdue")).toBeNull();
    expect(deadline).not.toHaveTextContent("None");
  });

  it("keeps the pause and shows a person's date beside it (unit 3-01)", async () => {
    const paused = scaItem({
      due_on: null,
      due_source: null,
      overdue: false,
      sla_paused: true,
      manual_due_on: "2027-01-05",
    });
    scaWorld([paused], { s1: detail({ ...paused, observations: [OBSERVATION] }) });
    renderTab();
    const deadline = within(await expand("s1")).getByTestId("finding-package-deadline");
    expect(deadline).toHaveTextContent("Paused by an exception");
    expect(within(deadline).getByTestId("finding-package-person-due")).toHaveAttribute(
      "data-person-due-on",
      "2027-01-05",
    );
  });

  it("marks a row whose person's verdict differs from its status", async () => {
    renderTab();
    const marker = within(await rowOf("s1")).getByTestId("finding-row-verdict-differs");
    expect(marker).toHaveAttribute("data-verdict", "exploitable");
    expect(marker).toHaveTextContent("Person's verdict: Exploitable");
    expect(within(await rowOf("s2")).queryByTestId("finding-row-verdict-differs")).toBeNull();
    // The secondary row has no state here, whatever its stored verdict says.
    expect(within(await rowOf("s3")).queryByTestId("finding-row-verdict-differs")).toBeNull();
  });

  it("shows one status, and no portal row, before a check's verdicts move", async () => {
    renderTab();
    const details = await expand("s2");
    expect(details).toHaveAttribute("data-verdict-cut-over", "false");
    expect(details).not.toHaveTextContent("Status from the scans");
    expect(within(details).getByTestId("finding-package-status")).toHaveTextContent("Analyzing");
    expect(within(details).queryByTestId("finding-package-verdict")).toBeNull();
    expect(within(details).getByTestId("finding-package-reopened")).toHaveTextContent("1 time");
    expect(within(details).getByTestId("finding-package-deadline")).not.toHaveTextContent("Set by a person");
    expect(await within(details).findByText(/the Vulnerabilities tab has no row/)).toBeInTheDocument();
    expect(within(details).getByTestId("finding-package-installed")).toHaveTextContent(
      "No portal scan reported it",
    );
  });

  it("shows no state for a finding of the secondary source", async () => {
    renderTab();
    await userEvent.click(await screen.findByTestId("findings-secondary-toggle"));
    const details = await expand("s3");
    expect(within(details).getByTestId("finding-package-secondary")).toHaveTextContent(
      "Only an upload reported it",
    );
    for (const id of [
      "finding-package-status",
      "finding-package-verdict",
      "finding-package-reopened",
      "finding-package-deadline",
    ]) {
      expect(within(details).queryByTestId(id)).toBeNull();
    }
  });

  it("changes a cut-over finding from the person's verdict, not the lifecycle", async () => {
    const patch = vi.spyOn(api, "patch").mockResolvedValue({
      status: 200,
      data: detail({ ...scaItem({ verdict_status: "exploitable" }) }),
    });
    const analyzing = scaItem({ verdict_status: "analyzing" });
    scaWorld([analyzing], { s1: detail({ ...analyzing, observations: [] }) });
    renderTab();
    await openDrawer("s1");
    expect(screen.getByTestId("finding-status-verdict-note")).toBeInTheDocument();
    expect(screen.getByTestId("finding-person-verdict")).toHaveAttribute("data-verdict", "analyzing");
    // The targets of analyzing; from the lifecycle's fixed only analyzing is.
    expect(screen.queryByTestId("finding-transition-analyzing")).toBeNull();
    await userEvent.click(screen.getByTestId("finding-transition-exploitable"));
    await userEvent.type(screen.getByTestId("finding-transition-justification"), "Reachable from the API");
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith(
        `${LIST}/s1/status`,
        expect.objectContaining({ status: "exploitable", expected_status: "analyzing" }),
      ),
    );
  });

  it("starts from new when nobody gave a verdict", async () => {
    const patch = vi.spyOn(api, "patch").mockResolvedValue({ status: 200, data: detail() });
    scaWorld([scaItem({ verdict_status: null })], {
      s1: detail({ ...scaItem({ verdict_status: null }), observations: [] }),
    });
    renderTab();
    await openDrawer("s1");
    await userEvent.click(screen.getByTestId("finding-transition-analyzing"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith(
        `${LIST}/s1/status`,
        expect.objectContaining({ status: "analyzing", expected_status: "new" }),
      ),
    );
  });

  it("takes a verdict on a cut-over row the lifecycle gives no status", async () => {
    const patch = vi.spyOn(api, "patch").mockResolvedValue({ status: 200, data: detail() });
    const prOnly = scaItem({ status: null, effective_status: null, pr_only: true, verdict_status: null });
    scaWorld([scaItem({ id: "s9" })], { s1: detail({ ...prOnly, observations: [] }) });
    renderTab("developer", "?tab=devsecops&view=findings&finding=s1");
    expect(await screen.findByTestId("finding-status-form")).toBeInTheDocument();
    expect(screen.queryByTestId("finding-status-none")).toBeNull();
    expect(screen.getByTestId("finding-person-verdict")).toHaveAttribute("data-verdict", "new");
    await userEvent.click(screen.getByTestId("finding-transition-analyzing"));
    await userEvent.click(screen.getByTestId("finding-transition-submit"));
    await waitFor(() =>
      expect(patch).toHaveBeenCalledWith(
        `${LIST}/s1/status`,
        expect.objectContaining({ status: "analyzing", expected_status: "new" }),
      ),
    );
  });

  it("keeps a finding without status outside the workflow before the cutover", async () => {
    const before = scaItem({ status: null, effective_status: null, pr_only: true, verdict_cut_over: false, verdict_status: null });
    scaWorld([scaItem({ id: "s9" })], { s1: detail({ ...before, observations: [] }) });
    renderTab("developer", "?tab=devsecops&view=findings&finding=s1");
    expect(await screen.findByTestId("finding-status-none")).toBeInTheDocument();
    expect(screen.queryByTestId("finding-status-form")).toBeNull();
  });

  it("keeps the status as the start on a check not cut over", async () => {
    renderTab();
    await openDrawer("s2");
    expect(screen.queryByTestId("finding-status-verdict-note")).toBeNull();
    expect(screen.queryByTestId("finding-person-verdict")).toBeNull();
  });
});

describe("portal findings not on the list yet (unit 2b-16)", () => {
  const cutover = (state: ProjectVerdictCutover["state"]): ProjectVerdictCutover[] => [
    { check_type: "sca", state, needs_default_branch: false },
  ];

  it("says where a self-scan check's portal findings are while its verdicts wait", async () => {
    renderTab("developer", undefined, cutover("pending"));
    const notice = await screen.findByTestId("findings-portal-elsewhere");
    expect(notice).toHaveAttribute("data-checks", "sca");
    expect(notice).toHaveTextContent("The SCA findings of the portal's own scans are on the Vulnerabilities tab");
    expect(within(notice).getByTestId("findings-portal-elsewhere-link")).toHaveAttribute(
      "href",
      "/projects/p1?tab=vulnerabilities",
    );
  });

  it.each([
    ["the check is cut over", cutover("cut_over")],
    ["the project has no portal scans", null],
  ])("says nothing when %s", async (_name, entries) => {
    renderTab("developer", undefined, entries);
    await screen.findAllByTestId("finding-row");
    expect(screen.queryByTestId("findings-portal-elsewhere")).toBeNull();
  });

  it("says nothing for a check whose uploads are the baseline", async () => {
    renderTab("developer", undefined, [
      { check_type: "container", state: "pending", needs_default_branch: false },
    ]);
    await screen.findAllByTestId("finding-row");
    expect(screen.queryByTestId("findings-portal-elsewhere")).toBeNull();
  });
});
