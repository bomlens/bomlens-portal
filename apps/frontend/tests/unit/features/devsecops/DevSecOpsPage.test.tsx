import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { DevSecOpsPage } from "@/features/devsecops/DevSecOpsPage";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { ProblemError } from "@/lib/problem";

import { dashboard } from "./fixtures";

let response: unknown;
let failWith: unknown;
const calls: { url: string; params?: Record<string, unknown> }[] = [];

beforeEach(async () => {
  await i18n.changeLanguage("en");
  response = dashboard();
  failWith = null;
  calls.length = 0;
  vi.spyOn(api, "get").mockImplementation(async (url: string, config?: { params?: Record<string, unknown> }) => {
    calls.push({ url, params: config?.params });
    if (url !== "/v1/dashboard/devsecops") throw new Error(`unexpected GET ${url}`);
    if (failWith) throw failWith;
    return { data: response };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
});

function Where() {
  const location = useLocation();
  return <span data-testid="where">{`${location.pathname}${location.search}`}</span>;
}

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/devsecops"]}>
        <Routes>
          <Route path="/devsecops" element={<DevSecOpsPage />} />
          <Route path="*" element={<Where />} />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("DevSecOps page", () => {
  it("shows skeletons while loading", async () => {
    vi.mocked(api.get).mockImplementation(() => new Promise(() => {}));
    renderPage();
    expect(screen.getByTestId("devsecops-page-loading")).toHaveAttribute("aria-busy", "true");
  });

  it("groups the matrix by team, one row per project and one state per check", async () => {
    renderPage();
    const matrix = await screen.findByTestId("devsecops-matrix");
    const payments = within(matrix).getByTestId("devsecops-team-t1");
    expect(within(payments).getByRole("rowheader", { name: /Payments/ })).toBeInTheDocument();
    expect(within(payments).getAllByRole("row")).toHaveLength(3);
    expect(within(matrix).getByTestId("devsecops-team-t2")).toHaveTextContent("mobile-bff");

    const failed = screen.getByTestId("devsecops-cell-p1-container");
    expect(failed).toHaveAttribute("data-state", "failed");
    expect(failed).toHaveTextContent("Last run failed");
    expect(screen.getByTestId("devsecops-cell-p2-sast")).toHaveTextContent("Not applicable");
    expect(screen.getByTestId("devsecops-cell-p2-dast")).toHaveTextContent("Stale");
    expect(screen.getByTestId("devsecops-cell-p1-secret_detection")).toHaveTextContent("No runs");

    const link = within(screen.getByTestId("devsecops-row-p2")).getByRole("link", { name: "ledger" });
    expect(link).toHaveAttribute("href", "/projects/p2?tab=devsecops");
  });

  it("gives every state its own icon, so no state is told by colour alone", async () => {
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    const iconOf = (testId: string) =>
      screen.getByTestId(testId).querySelector("svg")?.getAttribute("class") ?? "";
    const icons = new Set(
      [
        "devsecops-cell-p1-sca", // covered
        "devsecops-cell-p2-dast", // stale
        "devsecops-cell-p1-container", // failed
        "devsecops-cell-p1-secret_detection", // never
        "devsecops-cell-p2-sast", // not_applicable
      ].map(iconOf),
    );
    expect(icons.size).toBe(5);
    expect([...icons].every((name) => name.includes("octicon"))).toBe(true);
  });

  it("names the source and the applied window under the distribution", async () => {
    // A window other than the default, so copy that hard-codes 30 fails.
    response = dashboard({ applied_window_days: 21 });
    renderPage();
    const box = await screen.findByTestId("devsecops-distribution");
    expect(within(box).getByTestId("devsecops-distribution-source")).toHaveTextContent(
      "Source: security check runs in each project you can see.",
    );
    // The window is the server's, not a number written into the copy.
    expect(within(box).getByTestId("devsecops-distribution-limit")).toHaveTextContent(
      "A check counts as applied when a run completed within the last 21 days. Archived projects are left out.",
    );
  });

  it("splits level 3 by whether a check was declared not applicable", async () => {
    renderPage();
    const box = await screen.findByTestId("devsecops-distribution");
    expect(within(box).getByTestId("devsecops-distribution-subtitle")).toHaveTextContent(
      "Level 3 or above: 1 of 3 projects",
    );
    const level3 = screen.getByTestId("devsecops-bucket-legend-level_3");
    expect(level3).toHaveTextContent("Level 3: systematic, every check runs0");
    // A zero opens nothing.
    expect(level3).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByTestId("devsecops-bucket-legend-level_3_na")).toHaveTextContent(
      "Level 3: systematic, with checks declared not applicable1",
    );
    expect(screen.getByTestId("devsecops-bucket-level_4")).toHaveTextContent("Level 4 has no rule yet.");
    // The row of the project that reached level 3 with declarations says so.
    expect(within(screen.getByTestId("devsecops-row-p2")).getByTestId("devsecops-matrix-level")).toHaveTextContent(
      "Level 3: systematic(including 2 not applicable)",
    );
  });

  it("fills the distribution with status colours, never the accent", async () => {
    renderPage();
    await screen.findByTestId("devsecops-distribution");
    const fills = screen
      .getAllByTestId(/^devsecops-bucket-segment-/)
      .map((segment) => segment.getAttribute("style") ?? "");
    expect(fills.length).toBeGreaterThan(0);
    for (const fill of fills) expect(fill).not.toMatch(/brand/);
    expect(fills.join(" ")).toMatch(/--status-success|--muted-foreground/);
  });

  it("filters the matrix to a maturity bucket from the distribution legend", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    const bucket = screen.getByTestId("devsecops-bucket-legend-level_3_na");
    await user.click(bucket);
    expect(bucket).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("devsecops-filter-level")).toHaveValue("level_3_na");
    expect(screen.getByTestId("devsecops-row-p2")).toBeInTheDocument();
    expect(screen.queryByTestId("devsecops-row-p1")).toBeNull();
    expect(screen.queryByTestId("devsecops-row-p3")).toBeNull();

    // Choosing it again clears the filter.
    await user.click(bucket);
    expect(screen.getByTestId("devsecops-filter-level")).toHaveValue("all");
    expect(screen.getByTestId("devsecops-row-p1")).toBeInTheDocument();
  });

  it("does not let the legend filter a matrix that holds only part of the projects", async () => {
    response = dashboard({ truncated: true, project_count: 900, shown_project_count: 3 });
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    const bucket = screen.getByTestId("devsecops-bucket-legend-level_3_na");
    expect(bucket.tagName).toBe("SPAN");
    expect(screen.queryByTestId("devsecops-distribution-end")).toBeNull();
  });

  it("states the applied rate in the matrix head, with no summary cards", async () => {
    renderPage();
    const coverage = await screen.findByTestId("devsecops-matrix-coverage");
    expect(coverage).toHaveTextContent(
      "Applicable cells applied: 8 of 16 (50%). Not applicable cells left out: 2.",
    );
    for (const node of coverage.querySelectorAll("span")) {
      expect(node.className).toContain("tabular-nums");
    }
    expect(coverage.querySelectorAll("span.tabular-nums")).toHaveLength(4);
    expect(screen.queryByTestId("devsecops-card-applied")).toBeNull();
    expect(screen.queryByTestId("devsecops-card-never")).toBeNull();
  });

  it("says when no cell applies instead of a rate", async () => {
    const value = dashboard();
    value.totals = { ...value.totals, applicable_cell_count: 0, applied_cell_count: 0 };
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-matrix-coverage")).toHaveTextContent(
      "No applicable cells yet.",
    );
  });

  it("links a recent failure to the project's DevSecOps tab", async () => {
    const user = userEvent.setup();
    renderPage();
    const failure = await screen.findByTestId("devsecops-failure-r1");
    expect(failure).toHaveTextContent("Container");
    expect(failure).toHaveTextContent("Failure reported");
    expect(failure).toHaveTextContent("Trivy 0.57.1");
    await user.click(screen.getByTestId("devsecops-failure-link-r1"));
    expect(screen.getByTestId("where")).toHaveTextContent("/projects/p1?tab=devsecops");
  });

  it("asks for the longer failure window when it is picked", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-failures");
    expect(calls.at(-1)?.params).toEqual({ days: 7 });
    response = dashboard({ failure_window_days: 30, recent_failures: [], recent_failure_count: 0 });
    await user.click(screen.getByTestId("devsecops-failures-days-30"));
    await waitFor(() => expect(calls.at(-1)?.params).toEqual({ days: 30 }));
    expect(await screen.findByTestId("devsecops-failures-empty")).toHaveTextContent(
      "No failure in the last 30 days.",
    );
  });

  it("counts the failed runs in the failure box head", async () => {
    renderPage();
    const count = await screen.findByTestId("devsecops-failures-count");
    expect(count).toHaveTextContent("1 failed run in the last 7 days");
    expect(count.querySelector(".tabular-nums")).toHaveTextContent("1");
  });

  it("says how many failures the list leaves out", async () => {
    response = dashboard({ recent_failure_count: 25 });
    renderPage();
    expect(await screen.findByTestId("devsecops-failures-count")).toHaveTextContent(
      "25 failed runs in the last 7 days",
    );
    expect(await screen.findByTestId("devsecops-failures-truncated")).toHaveTextContent(
      "Showing the newest 1 of 25.",
    );
  });

  it("reports a truncated matrix above it, and the teams it cut short", async () => {
    const value = dashboard({
      truncated: true,
      team_count: 60,
      shown_team_count: 2,
      project_count: 900,
      shown_project_count: 3,
    });
    value.teams[1].project_count = 40;
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-page-truncated")).toHaveTextContent(
      "Showing 3 of 900 projects, lowest maturity first (teams shown: 2 of 60)",
    );
    expect(screen.getByTestId("devsecops-team-truncated-t2")).toHaveTextContent("Showing 1 of 40");
    expect(screen.queryByTestId("devsecops-team-truncated-t1")).toBeNull();
  });

  it("says nothing about truncation when the matrix is whole", async () => {
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    expect(screen.queryByTestId("devsecops-page-truncated")).toBeNull();
  });

  it("narrows the matrix with the inline filters", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    expect(screen.getByTestId("devsecops-matrix-count")).toHaveTextContent("3 projects");

    await user.selectOptions(screen.getByTestId("devsecops-filter-team"), "t2");
    expect(screen.queryByTestId("devsecops-team-t1")).toBeNull();
    expect(screen.getByTestId("devsecops-row-p3")).toBeInTheDocument();

    await user.selectOptions(screen.getByTestId("devsecops-filter-team"), "all");
    await user.selectOptions(screen.getByTestId("devsecops-filter-level"), "level_1");
    expect(screen.getByTestId("devsecops-row-p1")).toBeInTheDocument();
    expect(screen.queryByTestId("devsecops-row-p3")).toBeNull();

    await user.selectOptions(screen.getByTestId("devsecops-filter-level"), "all");
    await user.type(screen.getByTestId("devsecops-filter-query"), "zzz");
    expect(screen.getByTestId("devsecops-matrix-no-match")).toBeInTheDocument();
  });

  it("counts the projects each check state chip keeps, and filters to them", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    const count = (state: string) =>
      screen.getByTestId(`devsecops-state-chip-${state}`).getAttribute("data-count");
    // Projects with at least one cell in the state, not cells.
    expect(count("all")).toBe("3");
    expect(count("covered")).toBe("3");
    expect(count("stale")).toBe("1");
    expect(count("failed")).toBe("1");
    expect(count("never")).toBe("2");
    expect(count("not_applicable")).toBe("1");

    await user.click(screen.getByTestId("devsecops-state-chip-never"));
    expect(screen.getByTestId("devsecops-state-chip-never")).toHaveAttribute("aria-pressed", "true");
    // The count is the rows the chip leaves on screen.
    expect(screen.getAllByTestId(/^devsecops-row-/)).toHaveLength(2);
    expect(screen.getByTestId("devsecops-matrix-count")).toHaveTextContent("2 projects");
    expect(screen.queryByTestId("devsecops-row-p2")).toBeNull();

    await user.click(screen.getByTestId("devsecops-state-chip-all"));
    expect(screen.getAllByTestId(/^devsecops-row-/)).toHaveLength(3);
  });

  it("recounts the chips under the other filters and dims a chip with no rows", async () => {
    const user = userEvent.setup();
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    await user.selectOptions(screen.getByTestId("devsecops-filter-team"), "t2");
    expect(screen.getByTestId("devsecops-state-chip-all")).toHaveAttribute("data-count", "1");
    const stale = screen.getByTestId("devsecops-state-chip-stale");
    expect(stale).toHaveAttribute("data-count", "0");
    expect(stale).toBeDisabled();
  });

  it("shows the evidence summary with the not-a-certification notice", async () => {
    renderPage();
    const summary = await screen.findByTestId("devsecops-evidence-summary");
    const outOfScope = within(summary).getByTestId("devsecops-evidence-total-out_of_scope");
    expect(outOfScope).toHaveTextContent("Out of scope");
    expect(outOfScope).toHaveAttribute("data-count", "5");
    // Each count opens the evidence view filtered to that state.
    expect(within(outOfScope).getByRole("link")).toHaveAttribute(
      "href",
      "/devsecops/evidence?state=out_of_scope",
    );
    expect(within(summary).getByTestId("evidence-notice")).toHaveTextContent("It is not a certification.");
    expect(within(summary).getByTestId("devsecops-evidence-open")).toHaveAttribute(
      "href",
      "/devsecops/evidence",
    );
  });

  it("points to CI integration while no project has reported a run", async () => {
    const value = dashboard();
    value.totals.state_counts = { covered: 0, stale: 0, failed: 0, never: 16, not_applicable: 2 };
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-page-no-runs")).toBeInTheDocument();
    expect(screen.getByTestId("devsecops-matrix")).toBeInTheDocument();
  });

  it("does not point to CI integration once something was received", async () => {
    renderPage();
    await screen.findByTestId("devsecops-matrix");
    expect(screen.queryByTestId("devsecops-page-no-runs")).toBeNull();
  });

  it("shows an empty state when there is no project to show", async () => {
    const value = dashboard({ teams: [], team_count: 0, shown_team_count: 0, project_count: 0, shown_project_count: 0 });
    value.totals = { ...value.totals, project_count: 0 };
    response = value;
    renderPage();
    expect(await screen.findByTestId("devsecops-page-empty")).toHaveTextContent("No projects to show");
    expect(screen.queryByTestId("devsecops-matrix")).toBeNull();
  });

  it("says the read failed, and reads again on retry", async () => {
    const user = userEvent.setup();
    failWith = new ProblemError("boom", { status: 500, title: "Internal Server Error", detail: "", problem: null });
    renderPage();
    const error = await screen.findByTestId("devsecops-page-error");
    expect(error).toHaveTextContent("Could not load the DevSecOps overview.");
    failWith = null;
    await user.click(within(error).getByRole("button", { name: "Try again" }));
    expect(await screen.findByTestId("devsecops-matrix")).toBeInTheDocument();
  });

  it("reads in Korean", async () => {
    await i18n.changeLanguage("ko");
    renderPage();
    expect(await screen.findByTestId("devsecops-cell-p1-container")).toHaveTextContent("마지막 실행 실패");
    expect(screen.getByRole("heading", { level: 1 })).toHaveTextContent("DevSecOps 현황");
    expect(screen.getByTestId("evidence-notice")).toHaveTextContent("인증이 아닙니다.");
  });
});
