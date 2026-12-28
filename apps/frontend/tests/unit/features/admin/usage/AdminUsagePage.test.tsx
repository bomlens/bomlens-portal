/**
 * AdminUsagePage: what each table draws from the response, when a percentile
 * is withheld, and that the period is kept in the URL.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AdminUsagePage } from "@/features/admin/usage/AdminUsagePage";

vi.mock("@/features/admin/usage/api/adminUsageApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/admin/usage/api/adminUsageApi")>()),
  getAdminUsage: vi.fn(),
}));

import {
  getAdminUsage,
  type AdminUsageOut,
  type UsageMonth,
} from "@/features/admin/usage/api/adminUsageApi";
import { ABSENT } from "@/lib/format";
import { ProblemError } from "@/lib/problem";

const mockedGet = vi.mocked(getAdminUsage);

function month(name: string, overrides: Partial<UsageMonth> = {}): UsageMonth {
  return {
    month: name,
    in_progress: false,
    scans: 0,
    by_kind: { source: 0, container: 0, sbom: 0, unknown: 0 },
    succeeded: 0,
    failed: 0,
    cancelled: 0,
    unfinished: 0,
    unverifiable: 0,
    failure_rate: null,
    incomplete: false,
    wait: { p50_seconds: null, p95_seconds: null, samples: 0 },
    run: { p50_seconds: null, p95_seconds: null, samples: 0 },
    ...overrides,
  };
}

const REPORT: AdminUsageOut = {
  timezone: "UTC",
  generated_at: "2026-12-25T00:00:00Z",
  months: [
    month("2026-11"),
    month("2026-12", {
      in_progress: true,
      scans: 12,
      by_kind: { source: 9, container: 1, sbom: 0, unknown: 2 },
      succeeded: 8,
      failed: 2,
      unverifiable: 2,
      failure_rate: 0.2,
      incomplete: true,
      wait: { p50_seconds: 90, p95_seconds: 120, samples: 10 },
      run: { p50_seconds: 30, p95_seconds: 40, samples: 9 },
    }),
  ],
  undated_deleted_scans: 3,
  stage_months: 3,
  stages: [{ stage: "cdxgen", p50_seconds: 61, p95_seconds: 62, samples: 11 }],
  projects: [
    {
      project_id: "p1",
      name: "payments",
      archived: true,
      artifact_bytes: 3 * 1024 ** 3,
      artifacts: 4,
      unsized_artifacts: 1,
      scans: 5,
    },
  ],
};

let search = "";
function Location() {
  search = useLocation().search;
  return null;
}

function renderPage(
  url = "/admin/usage",
  client = new QueryClient({ defaultOptions: { queries: { retryDelay: 0 } } }),
) {
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[url]}>
        <AdminUsagePage />
        <Location />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

function cell(row: HTMLElement, col: string): HTMLElement {
  return row.querySelector(`[data-col="${col}"]`) as HTMLElement;
}

describe("AdminUsagePage", () => {
  beforeEach(() => {
    mockedGet.mockReset();
    mockedGet.mockResolvedValue(REPORT);
  });

  it("draws the months newest first with rate, marks and unknown kinds", async () => {
    renderPage();
    const current = await screen.findByTestId("admin-usage-month-2026-12");

    expect(cell(current, "scans")).toHaveTextContent("12");
    expect(cell(current, "scans")).toHaveTextContent("Kind unknown: 2");
    expect(cell(current, "unverifiable")).toHaveTextContent("2");
    expect(cell(current, "failure_rate")).toHaveTextContent("20.0%");
    expect(cell(current, "failure_rate")).toHaveTextContent("Incomplete");
    expect(current).toHaveTextContent("In progress");

    const previous = screen.getByTestId("admin-usage-month-2026-11");
    expect(cell(previous, "failure_rate")).toHaveTextContent(ABSENT);
    expect(previous).not.toHaveTextContent("In progress");
    expect(current.compareDocumentPosition(previous)).toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(screen.getByTestId("admin-usage-undated")).toHaveTextContent("3");
  });

  it("shows a percentile at ten samples and withholds it below", async () => {
    renderPage();
    const current = await screen.findByTestId("admin-usage-timing-2026-12");
    // Ten waits: median 90 s and 95th 120 s. Nine runs: neither.
    expect(current).toHaveTextContent("1m 30s");
    expect(current).toHaveTextContent("2m 0s");
    expect(current).not.toHaveTextContent("40s");
    expect(within(current).getAllByText("Too few samples")).toHaveLength(2);
    // A month with no samples says neither.
    const previous = screen.getByTestId("admin-usage-timing-2026-11");
    expect(within(previous).queryByText("Too few samples")).toBeNull();
  });

  it("draws the stages and links each project", async () => {
    renderPage();
    const stage = await screen.findByTestId("admin-usage-stage-cdxgen");
    expect(stage).toHaveTextContent("1m 1s");

    const project = screen.getByTestId("admin-usage-project-p1");
    expect(within(project).getByRole("link", { name: "payments" })).toHaveAttribute(
      "href",
      "/projects/p1",
    );
    expect(project).toHaveTextContent("Archived");
    expect(project).toHaveTextContent("3 GiB");
    // name, size, artifacts, artifacts with no recorded size, scans
    expect(
      within(project)
        .getAllByRole("cell")
        .map((c) => c.textContent),
    ).toEqual(["3 GiB", "4", "1", "5"]);
  });

  it("says what each table leaves out", async () => {
    renderPage();
    await screen.findByTestId("admin-usage-months");
    expect(screen.getByTestId("admin-usage-months-note")).toHaveTextContent("UTC");
    expect(screen.getByTestId("admin-usage-stages-note")).toHaveTextContent(
      "that still exist, from the most recent 3 months",
    );
    expect(screen.getByTestId("admin-usage-months-note")).toHaveTextContent("webhook retries");
    expect(screen.getByTestId("admin-usage-timing-note")).toHaveTextContent("superseded");
    expect(screen.getByTestId("admin-usage-projects-note")).toHaveTextContent("cleaned up");
    expect(screen.getByTestId("admin-usage-projects-note")).toHaveTextContent(
      "Database space is not included",
    );
  });

  it("asks for six months by default and keeps another period in the URL", async () => {
    renderPage();
    await screen.findByTestId("admin-usage-month-2026-12");
    expect(mockedGet).toHaveBeenLastCalledWith(6);
    expect(search).toBe("");

    fireEvent.change(screen.getByTestId("admin-usage-period"), { target: { value: "12" } });
    await waitFor(() => expect(mockedGet).toHaveBeenLastCalledWith(12));
    expect(search).toBe("?months=12");
  });

  it("reads the period from the URL and ignores one it does not offer", async () => {
    renderPage("/admin/usage?months=3");
    await waitFor(() => expect(mockedGet).toHaveBeenLastCalledWith(3));
    mockedGet.mockClear();
    renderPage("/admin/usage?months=99");
    await waitFor(() => expect(mockedGet).toHaveBeenLastCalledWith(6));
  });

  it("says when the report was counted", async () => {
    renderPage();
    expect(await screen.findByTestId("admin-usage-generated-at")).toHaveTextContent(
      /Counted at .*2026/,
    );
  });

  it("says so when there is nothing to list", async () => {
    mockedGet.mockResolvedValue({ ...REPORT, stages: [], projects: [], undated_deleted_scans: 0 });
    renderPage();
    expect(await screen.findByTestId("admin-usage-stages-empty")).toBeInTheDocument();
    expect(screen.getByTestId("admin-usage-projects-empty")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-usage-undated")).toBeNull();
  });

  it("lets the keyboard reach each table's scroll area, by name", async () => {
    renderPage();
    await screen.findByTestId("admin-usage-months-table");
    for (const [testId, name] of [
      ["months-table", "By month"],
      ["timing-table", "Waiting and run time by month"],
      ["stages-table", "By stage"],
      ["projects-table", "Storage by project"],
    ]) {
      const frame = screen.getByTestId(`admin-usage-${testId}`);
      expect(frame).toHaveAttribute("tabindex", "0");
      expect(frame).toHaveAttribute("role", "group");
      expect(frame).toHaveAccessibleName(name);
    }
  });

  it("shows a loading placeholder until the report arrives", async () => {
    mockedGet.mockReturnValue(new Promise(() => {}));
    renderPage();
    expect(screen.getByTestId("admin-usage-loading")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-usage-months")).toBeNull();
  });

  it("asks for a shorter period, once, when the report took too long", async () => {
    mockedGet.mockRejectedValue(
      new ProblemError("Service Unavailable", {
        status: 503,
        title: "Service Unavailable",
        detail: "",
        problem: {
          type: "https://docs.trustedoss.io/errors/usage-report-timeout",
          title: "Service Unavailable",
          status: 503,
          detail: "",
        },
      }),
    );
    renderPage();
    expect(await screen.findByTestId("admin-usage-error")).toHaveTextContent(
      "Choose a shorter period",
    );
    expect(mockedGet).toHaveBeenCalledTimes(1);
  });

  it("does not ask for a shorter period when another 503 comes back", async () => {
    mockedGet.mockRejectedValue(
      new ProblemError("Service Unavailable", {
        status: 503,
        title: "Service Unavailable",
        detail: "",
        problem: null,
      }),
    );
    renderPage();
    expect(await screen.findByTestId("admin-usage-error")).not.toHaveTextContent(
      "shorter period",
    );
    expect(mockedGet).toHaveBeenCalledTimes(2);
  });

  it("tries any other failed request once more, then says so", async () => {
    mockedGet.mockRejectedValue(new Error("boom"));
    renderPage();
    expect(await screen.findByTestId("admin-usage-error")).toBeInTheDocument();
    expect(mockedGet).toHaveBeenCalledTimes(2);
  });
});
