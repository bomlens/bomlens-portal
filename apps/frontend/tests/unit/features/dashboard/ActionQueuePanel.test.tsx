/**
 * The action queue panel.
 *
 * The case that matters most here is the error state. A queue that failed to
 * load and a queue with nothing in it look identical if you are careless, and
 * of the two possible mistakes (telling someone there is work when there is
 * none, and telling them there is none when nobody knows) the second is the
 * one that lets a KEV deadline pass. So the error path is asserted to say so
 * explicitly rather than falling through to the all-clear message.
 *
 * The panel is one summary box of count rows (DA-2): each count is the
 * server's exact count and opens the list it counts; a zero opens nothing.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

import { ActionQueuePanel } from "@/features/dashboard/ActionQueuePanel";
import { GATE_BLOCKERS, type ActionQueue } from "@/features/dashboard/api/actionQueue";
import i18n from "@/lib/i18n";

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

/** The row's link, or its inert stand-in when the count is zero. */
const link = (id: string) => screen.getByTestId(`${id}-link`);

describe("ActionQueuePanel", () => {
  it("says nothing is waiting when every bucket is empty, and opens nothing", async () => {
    resolveQueue(EMPTY);

    renderPanel();

    const box = await screen.findByTestId("action-queue");
    expect(screen.getByTestId("action-queue-subtitle")).toHaveTextContent(
      "Nothing is waiting on you right now.",
    );
    for (const id of [
      "action-queue-approvals",
      "action-queue-kev",
      "action-queue-gate",
      "action-queue-stale",
    ]) {
      expect(screen.getByTestId(id)).toHaveAttribute("data-count", "0");
      // A zero is dimmed and is not a link (design principle 2).
      expect(link(id).tagName).not.toBe("A");
      expect(link(id)).toHaveAttribute("aria-disabled", "true");
    }
    expect(box.querySelectorAll("a")).toHaveLength(0);
  });

  it("does not claim an empty queue when the request failed", async () => {
    apiGet.mockRejectedValue(new Error("boom"));

    renderPanel();

    expect(await screen.findByTestId("action-queue-error")).toBeInTheDocument();
    // The distinction this test exists for.
    expect(screen.queryByText("Nothing is waiting on you right now.")).toBeNull();
    expect(screen.queryByTestId("action-queue")).toBeNull();
  });

  it("shows each bucket's exact count, not its ten-row preview, and links to that list (DA-B)", async () => {
    const preview = Array.from({ length: 10 }, (_, i) => ({
      project_id: `p-${i}`,
      project_name: `project-${i}`,
      scan_id: `s-${i}`,
      critical_cve_count: 1,
      forbidden_license_count: 0,
      epss_gate_count: 0,
      malicious_component_count: 0,
      kev_gate_count: 0,
      eol_gate_count: 0,
      blocked_by: ["critical" as const],
      reason: "1 critical CVE detected",
    }));
    resolveQueue({
      ...EMPTY,
      pending_approvals: 4,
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

    await screen.findByTestId("action-queue");
    const expected: Array<[string, string, string]> = [
      ["action-queue-approvals", "4", "/approvals"],
      ["action-queue-kev", "3", "/projects?kev_due=1"],
      ["action-queue-gate", "13", "/projects?gate=blocked"],
      ["action-queue-stale", "108", "/projects?stale=1"],
    ];
    for (const [id, count, href] of expected) {
      expect(screen.getByTestId(id)).toHaveAttribute("data-count", count);
      expect(screen.getByTestId(`${id}-count`)).toHaveTextContent(count);
      expect(link(id)).toHaveAttribute("href", href);
    }
    // Rows, not previews: the project names are on the list the row opens.
    expect(screen.queryByText("project-0")).toBeNull();
    expect(screen.queryByTestId("action-queue-subtitle")).toBeNull();
  });

  it("splits the KEV count into overdue and due soon in words, under one number", async () => {
    resolveQueue({
      ...EMPTY,
      kev_sla: { project_count: 3, overdue: 2, due_soon: 1 },
    });

    renderPanel();

    const kev = await screen.findByTestId("action-queue-kev");
    expect(kev).toHaveAttribute("data-count", "3");
    expect(kev).toHaveTextContent("Projects: 2 overdue, 1 due within a week");
  });

  it("says what blocks the builds in the reader's language, not in the API's sentence", async () => {
    resolveQueue({
      ...EMPTY,
      gate_blocked: [
        {
          project_id: "p",
          project_name: "project",
          scan_id: "s",
          critical_cve_count: 0,
          forbidden_license_count: 0,
          epss_gate_count: 0,
          malicious_component_count: 0,
          kev_gate_count: 0,
          eol_gate_count: 2,
          blocked_by: ["eol"],
          reason: "2 components past end of life",
        },
      ],
      gate_blocked_count: 1300,
      gate_blocked_by: {
        critical: 1200,
        forbidden_license: 0,
        epss: 0,
        kev: 0,
        eol: 101,
        incomplete_scan: 0,
        malicious: 0,
        source_match_unverified: 0,
      },
    });

    const { rerender } = renderPanel();
    const gate = await screen.findByTestId("action-queue-gate");
    expect(gate).toHaveTextContent(
      "Projects by cause: critical vulnerabilities 1,200, end of life 101",
    );
    expect(gate).not.toHaveTextContent("past end of life");
    expect(gate).not.toHaveTextContent("malicious");

    await act(() => i18n.changeLanguage("ko"));
    rerender(<></>);
    renderPanel();
    expect(await screen.findByTestId("action-queue-gate")).toHaveTextContent(
      "원인별 프로젝트: Critical 취약점 1,200, 지원 종료 101",
    );
    await act(() => i18n.changeLanguage("en"));
  });

  it("says how many projects pass only because of an exception", async () => {
    resolveQueue({ ...EMPTY, gate_released_count: 1200 });
    const { unmount } = renderPanel();
    expect(await screen.findByTestId("action-queue-gate")).toHaveTextContent(
      "Projects whose current scan fails the build gate. Passing because of an exception: 1,200",
    );
    unmount();

    // None released, and a portal that counts excepted findings: no line.
    for (const queue of [{ ...EMPTY, gate_released_count: 0 }, EMPTY]) {
      resolveQueue(queue);
      const shown = renderPanel();
      expect(await screen.findByTestId("action-queue-gate")).not.toHaveTextContent("exception");
      shown.unmount();
    }
  });

  it("names every blocker in both languages", () => {
    for (const lng of ["en", "ko"]) {
      for (const code of GATE_BLOCKERS) {
        const key = `dashboard:action_queue.blocked_by.${code}`;
        expect(i18n.exists(key, { lng, fallbackLng: [] }), `${lng} ${code}`).toBe(true);
      }
    }
  });

  it("groups a large count in its own tabular node (B4)", async () => {
    // Asserted on the rendered text: `data-count` is the raw value and would
    // not notice either way.
    resolveQueue({ ...EMPTY, pending_approvals: 1200 });

    renderPanel();

    await screen.findByTestId("action-queue");
    const count = screen.getByTestId("action-queue-approvals-count");
    expect(count.textContent).toBe("1,200");
    expect(count.className).toContain("tabular-nums");
    expect(screen.getByTestId("action-queue-approvals")).toHaveAttribute(
      "data-count",
      "1200",
    );
  });
});
