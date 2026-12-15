/**
 * The action queue panel.
 *
 * The case that matters most here is the error state. A queue that failed to
 * load and a queue with nothing in it look identical if you are careless, and
 * of the two possible mistakes — telling someone there is work when there is
 * none, and telling them there is none when nobody knows — the second is the
 * one that lets a KEV deadline pass. So the error path is asserted to say so
 * explicitly rather than falling through to the all-clear message.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ActionQueuePanel } from "@/features/dashboard/ActionQueuePanel";
import type { ActionQueue } from "@/features/dashboard/api/actionQueue";

// Mocked at the HTTP client rather than at the query function: the hook
// closes over its own module's export, so stubbing that export leaves the
// hook calling the original. Going through `api.get` also means the query
// key, the error path and the response shape are all still real.
const apiGet = vi.hoisted(() => vi.fn());

vi.mock("@/lib/api", () => ({ api: { get: apiGet } }));

function resolveQueue(queue: ActionQueue) {
  apiGet.mockResolvedValue({ data: queue });
}

function renderPanel() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <ActionQueuePanel />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const EMPTY: ActionQueue = {
  pending_approvals: 0,
  kev_sla: { project_count: 0, overdue: 0, due_soon: 0 },
  gate_blocked: [],
  gate_blocked_count: 0,
  stale_projects: [],
  stale_project_count: 0,
};

afterEach(() => {
  vi.clearAllMocks();
});

describe("ActionQueuePanel", () => {
  it("says nothing is waiting when every bucket is empty", async () => {
    resolveQueue(EMPTY);

    renderPanel();

    expect(await screen.findByTestId("action-queue-clear")).toBeInTheDocument();
    expect(screen.getByTestId("action-queue-approvals")).toHaveAttribute(
      "data-count",
      "0",
    );
  });

  it("does not claim an empty queue when the request failed", async () => {
    apiGet.mockRejectedValue(new Error("boom"));

    renderPanel();

    expect(await screen.findByTestId("action-queue-error")).toBeInTheDocument();
    // The distinction this test exists for.
    expect(screen.queryByTestId("action-queue-clear")).toBeNull();
    expect(screen.queryByTestId("action-queue")).toBeNull();
  });

  it("surfaces counts and the projects behind them", async () => {
    resolveQueue({
      pending_approvals: 3,
      kev_sla: { project_count: 3, overdue: 2, due_soon: 1 },
      gate_blocked_count: 1,
      stale_project_count: 1,
      gate_blocked: [
        {
          project_id: "p-1",
          project_name: "payments-api",
          scan_id: "s-1",
          critical_cve_count: 4,
          forbidden_license_count: 1,
          epss_gate_count: 0,
        },
      ],
      stale_projects: [
        {
          project_id: "p-2",
          project_name: "legacy-batch",
          last_succeeded_at: null,
        },
      ],
    } satisfies ActionQueue);

    renderPanel();

    expect(await screen.findByTestId("action-queue")).toBeInTheDocument();
    expect(screen.getByTestId("action-queue-approvals")).toHaveAttribute(
      "data-count",
      "3",
    );
    // KEV shows the total; the split lives in the hint so one number does not
    // have to mean two things.
    expect(screen.getByTestId("action-queue-kev")).toHaveAttribute(
      "data-count",
      "3",
    );
    expect(screen.getByTestId("action-queue-gate-row-p-1")).toHaveAttribute(
      "href",
      "/projects/p-1",
    );
    // One forbidden license reads singular, not "1 forbidden licenses".
    expect(screen.getByTestId("action-queue-gate-row-p-1")).toHaveTextContent(
      "4 critical · 1 forbidden license",
    );
    expect(
      screen.getByTestId("action-queue-gate-row-p-1"),
    ).not.toHaveTextContent("1 forbidden licenses");
    expect(screen.getByTestId("action-queue-stale-row-p-2")).toBeInTheDocument();
    expect(screen.queryByTestId("action-queue-clear")).toBeNull();
  });

  it("shows each bucket's exact count, not its ten-row preview, and links to that list (DA-B)", async () => {
    const preview = Array.from({ length: 10 }, (_, i) => ({
      project_id: `p-${i}`,
      project_name: `project-${i}`,
      scan_id: `s-${i}`,
      critical_cve_count: 1,
      forbidden_license_count: 0,
      epss_gate_count: 0,
    }));
    resolveQueue({
      ...EMPTY,
      // Three projects with five due findings between them: the server
      // counts projects, the number the link opens.
      kev_sla: { project_count: 3, overdue: 1, due_soon: 2 },
      gate_blocked: preview,
      gate_blocked_count: 13,
      stale_projects: preview.map((p) => ({
        project_id: p.project_id,
        project_name: p.project_name,
        last_succeeded_at: null,
      })),
      stale_project_count: 108,
    } satisfies ActionQueue);

    renderPanel();

    const gate = await screen.findByTestId("action-queue-gate");
    expect(gate).toHaveAttribute("data-count", "13");
    expect(gate).toHaveAttribute("href", "/projects?gate=blocked");
    const stale = screen.getByTestId("action-queue-stale");
    expect(stale).toHaveAttribute("data-count", "108");
    expect(stale).toHaveAttribute("href", "/projects?stale=1");
    const kev = screen.getByTestId("action-queue-kev");
    expect(kev).toHaveAttribute("data-count", "3");
    expect(kev).toHaveAttribute("href", "/projects?kev_due=1");
  });

  it("groups a large count, as the KPI cards beside it do (B4)", async () => {
    // These tiles share the KPI cards' type scale, and the approvals one is
    // the same number behind the same icon and the same link, so formatting
    // one and not the other put "1,200" above "1200" on one screen.
    //
    // Asserted on the rendered text: every other case here reads
    // `data-count`, which is the raw value and would not notice either way.
    resolveQueue({ ...EMPTY, pending_approvals: 1200 });

    renderPanel();

    const tile = await screen.findByTestId("action-queue-approvals");
    expect(tile.textContent).toContain("1,200");
    // The raw value stays on the attribute for anything reading the DOM.
    expect(tile).toHaveAttribute("data-count", "1200");
  });

  it("labels a project that has never been scanned rather than showing a blank", async () => {
    resolveQueue({
      ...EMPTY,
      stale_projects: [
        {
          project_id: "p-3",
          project_name: "registered-and-forgotten",
          last_succeeded_at: null,
        },
      ],
      stale_project_count: 1,
    } satisfies ActionQueue);

    renderPanel();

    const row = await screen.findByTestId("action-queue-stale-row-p-3");
    // A missing timestamp is information, not an absence: it is how a project
    // registered and then ignored is distinguished from one merely overdue.
    expect(row.textContent).toContain("Never scanned");
  });
});
