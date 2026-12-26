import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ABSENT } from "@/lib/absoluteTime";
import { AdminTasksPage } from "@/features/admin/tasks/AdminTasksPage";
import { api } from "@/lib/api";

import { list, run, task } from "./fixtures";

vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { get: vi.fn() },
}));

const mocked = vi.mocked(api.get);

const FAILED = task({
  name: "trivy-db-refresh-weekly",
  state: "failed",
  needs_attention: true,
  last_run: run({ id: "bad", outcome: "failed", error: "ValueError: <b>boom</b>" }),
});

function respond(items = [FAILED, task()], runs = [run()]) {
  mocked.mockImplementation((url: string) =>
    Promise.resolve({
      data:
        url === "/v1/admin/tasks/schedules"
          ? list(items)
          : { items: runs, has_more: false, next_cursor: null },
    }),
  );
}

function renderPage(path = "/admin/tasks") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <AdminTasksPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const rowNames = () =>
  screen.queryAllByTestId("admin-tasks-row").map((row) => row.getAttribute("data-name"));

describe("AdminTasksPage", () => {
  beforeEach(() => {
    mocked.mockReset();
  });

  it("keeps the server's order and describes each entry", async () => {
    respond();
    renderPage();
    await waitFor(() => expect(rowNames()).toHaveLength(2));
    expect(rowNames()).toEqual(["trivy-db-refresh-weekly", "kev-catalog-refresh-daily"]);
    expect(screen.getByText("Downloads a new vulnerability database.")).toBeInTheDocument();
    expect(screen.getAllByText("Daily at 02:30 UTC")).toHaveLength(2);
    expect(screen.getByTestId("admin-tasks-beat")).toHaveAttribute("data-state", "ok");
  });

  it("filters to what needs attention from the URL", async () => {
    respond();
    renderPage("/admin/tasks?show=attention");
    await waitFor(() => expect(rowNames()).toEqual(["trivy-db-refresh-weekly"]));
    await userEvent.click(screen.getByTestId("admin-tasks-filter-all"));
    expect(rowNames()).toHaveLength(2);
    await userEvent.click(screen.getByTestId("admin-tasks-filter-ok"));
    expect(rowNames()).toEqual(["kev-catalog-refresh-daily"]);
  });

  it("shows the cause in the drawer as plain text and asks for that schedule's runs", async () => {
    respond(undefined, [run({ outcome: "failed", error: "ValueError: <b>boom</b>" })]);
    renderPage();
    await waitFor(() => expect(rowNames()).toHaveLength(2));
    await userEvent.click(screen.getAllByTestId("admin-tasks-row")[0]);
    const drawer = await screen.findByTestId("admin-task-drawer");
    const error = await within(drawer).findByTestId("admin-task-run-error");
    expect(error.textContent).toBe("ValueError: <b>boom</b>");
    expect(error.querySelector("b")).toBeNull();
    expect(within(drawer).getByTestId("admin-task-run-task-id")).toHaveTextContent("celery-1");
    expect(within(drawer).getByTestId("admin-task-run-copy-id")).toBeInTheDocument();
    expect(mocked).toHaveBeenCalledWith("/v1/admin/tasks/runs", {
      params: { schedule: "trivy-db-refresh-weekly", limit: 20 },
    });
    expect(within(drawer).getByTestId("admin-task-runs-note")).toHaveTextContent("0.32.0");
  });

  it("says no cause was recorded, not that there was none", async () => {
    respond(undefined, [run({ outcome: "failed", error: null })]);
    renderPage("/admin/tasks?task=trivy-db-refresh-weekly");
    expect(await screen.findByTestId("admin-task-run-no-cause")).toHaveTextContent(
      "No cause was recorded",
    );
  });

  it("shows how long an open run has been open and no duration for an interrupted one", async () => {
    respond(undefined, [
      run({ id: "open", outcome: "running", finished_at: null, duration_seconds: null }),
      run({ id: "cut", outcome: "interrupted", duration_seconds: null }),
    ]);
    renderPage("/admin/tasks?task=trivy-db-refresh-weekly");
    const durations = await screen.findAllByTestId("admin-task-run-duration");
    expect(durations.map((node) => node.textContent)).toEqual(["open for 1 h", ABSENT]);
  });

  it("warns about a skip that did no work and not about one that is expected", async () => {
    respond(
      [
        task({
          name: "eol-catalog-refresh-weekly",
          state: "skipped",
          needs_attention: true,
          last_run: run({
            outcome: "skipped",
            skipped_reason: "unexpected:KeyError",
            skipped_needs_attention: true,
          }),
        }),
        task({
          name: "malicious-catalog-refresh-weekly",
          state: "skipped",
          last_run: run({ outcome: "skipped", skipped_reason: "refresh_disabled" }),
        }),
      ],
      [],
    );
    renderPage();
    await waitFor(() => expect(rowNames()).toHaveLength(2));
    const tones = screen
      .getAllByTestId("admin-task-state")
      .map((pill) => pill.getAttribute("data-tone"));
    expect(tones).toEqual(["warning", "neutral"]);
    const words = screen.getAllByTestId("admin-task-state").map((pill) => pill.textContent);
    expect(words).toEqual(["Skipped, needs a look", "Skipped"]);
    await userEvent.click(screen.getAllByTestId("admin-tasks-row")[0]);
    expect(await screen.findByTestId("admin-task-reason")).toHaveTextContent("KeyError");
  });

  it("claims no more than finished and shows the result code", async () => {
    respond(undefined, [run({ detail_code: "probe.partly" })]);
    renderPage("/admin/tasks?task=trivy-db-refresh-weekly");
    const row = await screen.findByTestId("admin-task-run");
    expect(within(row).getByTestId("admin-task-outcome")).toHaveTextContent("Finished");
    expect(within(row).getByTestId("admin-task-run-detail-code")).toHaveTextContent(
      "probe.partly",
    );
  });

  it("tells each late cause apart", async () => {
    respond([task({ state: "late", needs_attention: true, late_cause: "no_worker" })], []);
    renderPage("/admin/tasks?task=kev-catalog-refresh-daily");
    expect(await screen.findByTestId("admin-task-action")).toHaveTextContent(
      "none of the workers that answered consumes its queue",
    );
  });

  it("says the scheduler has just started instead of that it stopped", async () => {
    const body = list([task()]);
    mocked.mockResolvedValue({ data: { ...body, beat: { ...body.beat, state: "started" } } });
    renderPage();
    const line = await screen.findByTestId("admin-tasks-beat");
    expect(line).toHaveTextContent("has just started");
    expect(line).not.toHaveTextContent("Last published");
  });

  it("reports a failed load instead of an empty list", async () => {
    mocked.mockRejectedValue(new Error("down"));
    renderPage();
    expect(await screen.findByTestId("admin-tasks-error")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-tasks-empty")).toBeNull();
  });
});
