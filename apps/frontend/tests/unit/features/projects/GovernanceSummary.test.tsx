/**
 * The governance summary on the Overview tab, and the header meta line that
 * replaced the governance band above the tabs (DA-2).
 *
 * Both have to be trustworthy at a glance, so the tests are about the ways a
 * glance can be misled:
 *
 *   - a gate that never ran rendering like a gate that passed;
 *   - a failed request rendering like a clean project;
 *   - a trend line drawn through one data point;
 *   - a count that opens a list holding different rows, or a red surface
 *     standing in for a word.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import type { ProjectGovernance } from "@/features/projects/api/governance";
import { GovernanceSummary } from "@/features/projects/components/GovernanceSummary";
import { ProjectHeaderMeta } from "@/features/projects/components/ProjectHeaderMeta";

const apiGet = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", () => ({ api: { get: apiGet } }));

function band(overrides: Partial<ProjectGovernance> = {}): ProjectGovernance {
  return {
    project_id: "p-1",
    scanned: true,
    risk_score: 42,
    gate: {
      status: "pass",
      critical_cve_count: 0,
      forbidden_license_count: 0,
      epss_gate_count: 0,
      malicious_component_count: 0,
      scan_id: "s-1",
    },
    kev_sla: { overdue: 0, due_soon: 0 },
    pending_approvals: 0,
    trend: [],
    ...overrides,
  };
}

const NEVER_RAN = {
  status: null,
  critical_cve_count: 0,
  forbidden_license_count: 0,
  epss_gate_count: 0,
  malicious_component_count: 0,
  scan_id: null,
} as const;

function renderWith(node: React.ReactNode) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  vi.clearAllMocks();
});

describe("ProjectHeaderMeta", () => {
  it("states gate, score and approvals as text on one line", async () => {
    apiGet.mockResolvedValue({ data: band({ pending_approvals: 3 }) });

    renderWith(<ProjectHeaderMeta projectId="p-1" />);

    const meta = await screen.findByTestId("project-header-meta");
    expect(screen.getByTestId("project-header-gate")).toHaveTextContent("Build gatePass");
    expect(screen.getByTestId("project-header-risk-value")).toHaveTextContent("42");
    expect(screen.getByTestId("project-header-risk-value").className).toContain("tabular-nums");
    // The approvals count opens this project's approvals: the rows it counts.
    expect(screen.getByTestId("project-header-approvals-link")).toHaveAttribute(
      "href",
      "/approvals?project=p-1",
    );
    // Middle dots between the three items, nothing filled with a colour.
    expect(meta.textContent).toContain("·");
    expect(meta.innerHTML).not.toMatch(/bg-(status|risk|destructive)/);
  });

  it("says how many criticals an exception released beside the verdict", async () => {
    apiGet.mockResolvedValue({
      data: band({
        gate: { ...NEVER_RAN, status: "pass", scan_id: "s-1", released_by_exception: 1 },
      }),
    });
    renderWith(<ProjectHeaderMeta projectId="p-1" />);
    expect(await screen.findByTestId("project-header-gate-released")).toHaveTextContent(
      "1 critical CVE released by an exception",
    );
  });

  it("marks a blocked gate with the word in the danger colour, not a red panel", async () => {
    apiGet.mockResolvedValue({
      data: band({ gate: { ...NEVER_RAN, status: "fail", scan_id: "s-1" } }),
    });

    renderWith(<ProjectHeaderMeta projectId="p-1" />);

    const gate = await screen.findByTestId("project-header-gate");
    const word = gate.querySelector("[data-status]");
    expect(word).toHaveAttribute("data-status", "fail");
    expect(word).toHaveTextContent("Blocked");
    expect(word?.className).toContain("text-status-danger-foreground");
    expect(gate.innerHTML).not.toMatch(/bg-/);
  });

  it("does not report a verdict or a score for a project nobody has scanned", async () => {
    apiGet.mockResolvedValue({
      data: band({ scanned: false, risk_score: 0, gate: NEVER_RAN }),
    });

    renderWith(<ProjectHeaderMeta projectId="p-1" />);

    const gate = await screen.findByTestId("project-header-gate");
    // Not "Pass": the two states this line must never blur.
    expect(gate).toHaveTextContent("Never scanned");
    expect(gate.querySelector("[data-status]")).toHaveAttribute("data-status", "none");
    expect(screen.queryByTestId("project-header-risk-value")).toBeNull();
    expect(screen.getByTestId("project-header-risk")).toHaveTextContent("No successful scan yet");
  });

  it("shows zero approvals as plain text, not a link", async () => {
    apiGet.mockResolvedValue({ data: band() });

    renderWith(<ProjectHeaderMeta projectId="p-1" />);

    const approvals = await screen.findByTestId("project-header-approvals");
    expect(approvals).toHaveTextContent("0");
    expect(screen.queryByTestId("project-header-approvals-link")).toBeNull();
  });

  it("says nothing rather than something false when the request fails", async () => {
    apiGet.mockRejectedValue(new Error("boom"));

    renderWith(<ProjectHeaderMeta projectId="p-1" />);

    expect(await screen.findByTestId("project-header-meta-error")).toBeInTheDocument();
    expect(screen.queryByTestId("project-header-gate")).toBeNull();
  });
});

describe("GovernanceSummary", () => {
  it("counts approvals and opens this project's queue", async () => {
    apiGet.mockResolvedValue({ data: band({ pending_approvals: 2 }) });

    renderWith(<GovernanceSummary projectId="p-1" />);

    const row = await screen.findByTestId("governance-approvals");
    expect(row).toHaveAttribute("data-count", "2");
    expect(screen.getByTestId("governance-approvals-link")).toHaveAttribute(
      "href",
      "/approvals?project=p-1",
    );
  });

  it("separates overdue KEV deadlines from ones still in hand, and opens exactly those findings", async () => {
    apiGet.mockResolvedValue({
      data: band({ kev_sla: { overdue: 2, due_soon: 1 } }),
    });

    renderWith(<GovernanceSummary projectId="p-1" />);

    const kev = await screen.findByTestId("governance-kev");
    expect(kev).toHaveAttribute("data-count", "3");
    expect(kev).toHaveTextContent("Findings: 2 overdue, 1 due within a week");
    // The findings list's KEV deadline filter applies the predicate this
    // count uses (backend `open_kev_due_predicates`), so the row opens it.
    expect(screen.getByTestId("governance-kev-link")).toHaveAttribute(
      "href",
      "/projects/p-1?tab=vulnerabilities&kev_due=1",
    );
  });

  it("leaves a zero KEV deadline count unlinked", async () => {
    apiGet.mockResolvedValue({
      data: band({ kev_sla: { overdue: 0, due_soon: 0 } }),
    });

    renderWith(<GovernanceSummary projectId="p-1" />);

    await screen.findByTestId("governance-kev");
    expect(screen.getByTestId("governance-kev-link").tagName).not.toBe("A");
  });

  it("shows the risk score as a metric row with its source, linked to the findings", async () => {
    apiGet.mockResolvedValue({ data: band({ risk_score: 81.6 }) });

    renderWith(<GovernanceSummary projectId="p-1" />);

    expect(await screen.findByTestId("governance-risk-value")).toHaveTextContent("82");
    expect(screen.getByTestId("governance-risk-source")).toHaveTextContent(
      "Latest successful scan",
    );
    expect(screen.getByTestId("governance-risk-link")).toHaveAttribute(
      "href",
      "/projects/p-1?tab=vulnerabilities",
    );
  });

  it("does not draw a trend through a single scan", async () => {
    apiGet.mockResolvedValue({
      data: band({
        trend: [{ scan_id: "s-1", scanned_at: "2026-07-01T00:00:00Z", critical: 4 }],
      }),
    });

    renderWith(<GovernanceSummary projectId="p-1" />);

    await screen.findByTestId("governance-trend");
    // One point is a dot, and a line through it is an invented slope.
    expect(screen.queryByTestId("governance-trend-sparkline")).toBeNull();
    expect(screen.queryByTestId("governance-trend-delta")).toBeNull();
    expect(screen.getByTestId("governance-trend-source")).toHaveTextContent(
      "A trend needs at least two scans",
    );
  });

  it("reports the direction of the trend in words as well as a line", async () => {
    apiGet.mockResolvedValue({
      data: band({
        trend: [
          { scan_id: "s-1", scanned_at: "2026-07-01T00:00:00Z", critical: 1 },
          { scan_id: "s-2", scanned_at: "2026-07-02T00:00:00Z", critical: 5 },
        ],
      }),
    });

    renderWith(<GovernanceSummary projectId="p-1" />);

    expect(await screen.findByTestId("governance-trend-value")).toHaveTextContent("5");
    const delta = screen.getByTestId("governance-trend-delta");
    expect(delta).toHaveTextContent("+4");
    expect(delta).toHaveAttribute("data-direction", "up");
    expect(screen.getByTestId("governance-trend-sparkline")).toBeInTheDocument();
    expect(screen.getByTestId("governance-trend-source")).toHaveTextContent("Last 2 scans");
    expect(screen.getByTestId("governance-trend-link")).toHaveAttribute(
      "href",
      "/projects/p-1?tab=vulnerabilities&severity=critical",
    );
  });

  it("gives an unscanned project no score and no critical count", async () => {
    apiGet.mockResolvedValue({
      data: band({ scanned: false, risk_score: 0, gate: NEVER_RAN }),
    });

    renderWith(<GovernanceSummary projectId="p-1" />);

    expect(await screen.findByTestId("governance-risk-value")).toHaveTextContent(
      "No successful scan yet",
    );
    // A 0 would read as a clean project.
    expect(screen.queryByTestId("governance-trend")).toBeNull();
    expect(screen.getByTestId("governance-risk-link").tagName).not.toBe("A");
  });

  it("says nothing rather than something false when the request fails", async () => {
    apiGet.mockRejectedValue(new Error("boom"));

    renderWith(<GovernanceSummary projectId="p-1" />);

    expect(await screen.findByTestId("governance-summary-error")).toBeInTheDocument();
    expect(screen.queryByTestId("governance-kev")).toBeNull();
    expect(screen.queryByTestId("governance-approvals")).toBeNull();
  });
});

/** `/v1/about` and the governance band from one transport mock. */
function serve(features: Record<string, boolean>, data: ProjectGovernance) {
  apiGet.mockImplementation((url: string) =>
    Promise.resolve({ data: url === "/v1/about" ? { features, documents: [] } : data }),
  );
}

const RISK_V2: NonNullable<ProjectGovernance["risk_v2"]> = {
  model: "v2",
  overall: 80.4,
  unknown_axes: 2,
  axes: [
    { axis: "dependency", state: "stale", score: 80.4, reason: null },
    { axis: "secret", state: "failed", score: null, reason: "failed" },
    { axis: "license", state: "never", score: null, reason: "never" },
  ],
};

describe("risk v2 on the Overview tab", () => {
  it("shows v1 and v2 side by side, and each axis with its score or reason", async () => {
    serve({ risk_v2: true }, band({ risk_v2: RISK_V2 }));
    renderWith(<GovernanceSummary projectId="p-1" />);

    expect(await screen.findByTestId("risk-v1-value")).toHaveTextContent("42");
    expect(screen.getByTestId("risk-v2-value")).toHaveTextContent("80");
    // The v1 figure is not also drawn in the old single row.
    expect(screen.queryByTestId("governance-risk")).toBeNull();
    const rows = screen.getAllByTestId("risk-axis");
    expect(rows.map((r) => r.getAttribute("data-axis"))).toEqual([
      "dependency",
      "secret",
      "license",
    ]);
    expect(rows[0]).toHaveTextContent("Out of date");
    expect(rows[1]).toHaveTextContent("Unknown: the newest run failed");
    expect(rows[2]).toHaveTextContent("Unknown: never ran successfully");
  });

  it("keeps the out-of-date marker on a stale axis that has no score", async () => {
    serve(
      { risk_v2: true },
      band({
        risk_v2: {
          ...RISK_V2,
          axes: [{ axis: "code", state: "stale", score: null, reason: "not_judged" }],
        },
      }),
    );
    renderWith(<GovernanceSummary projectId="p-1" />);

    const row = await screen.findByTestId("risk-axis");
    expect(row).toHaveTextContent("Out of date");
    expect(row).toHaveTextContent("Unknown: findings not judged yet");
  });

  it("says Unknown, not 0, for an unknown overall score of an unscanned project", async () => {
    serve(
      { risk_v2: true },
      band({ scanned: false, risk_v2: { ...RISK_V2, overall: null } }),
    );
    renderWith(<GovernanceSummary projectId="p-1" />);

    expect(await screen.findByTestId("risk-v2-value")).toHaveTextContent("Unknown");
    expect(screen.getByTestId("risk-v1-value")).toHaveTextContent("No successful scan yet");
    expect(screen.queryByTestId("risk-v1-link")).toBeNull();
  });

  it("counts the unknown axes on the header meta line", async () => {
    serve({ risk_v2: true }, band({ risk_v2: RISK_V2 }));
    renderWith(<ProjectHeaderMeta projectId="p-1" />);

    expect(await screen.findByTestId("project-header-unknown-axes")).toHaveTextContent(
      "Unknown checks2",
    );
  });

  it("keeps the v1 row while the deployment does not report risk_v2", async () => {
    serve({}, band({ risk_v2: RISK_V2 }));
    renderWith(
      <>
        <GovernanceSummary projectId="p-1" />
        <ProjectHeaderMeta projectId="p-1" />
      </>,
    );

    expect(await screen.findByTestId("governance-risk")).toBeInTheDocument();
    await screen.findByTestId("project-header-meta");
    expect(screen.queryByTestId("risk-versions")).toBeNull();
    expect(screen.queryByTestId("risk-by-check")).toBeNull();
    expect(screen.queryByTestId("project-header-unknown-axes")).toBeNull();
  });
});
