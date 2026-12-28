// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Paging of the two queues of `/approvals`: which page is asked for, what is
 * counted, and that deciding a row neither strands the reader on a page that
 * is gone nor lets them leave past a row that moved.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { Link, MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { ApprovalsPage } from "@/features/approvals/ApprovalsPage";
import { parseQueuePage } from "@/features/approvals/useQueuePage";
import { api } from "@/lib/api";
import { useAuthStore, type AuthUser } from "@/stores/authStore";

const SIZE = 25;

/** What the server holds, oldest first; the mock pages it as the API does. */
let requests: string[];
let changes: string[];
/** Holds the answer of the next queue read until it is called. */
let gate: Promise<void> | null;

const transition = (id: string) => ({
  id,
  subject_kind: "security_finding",
  finding_id: null,
  security_finding_id: `sf-${id}`,
  hold_id: null,
  exception_id: null,
  project_id: "p1",
  team_id: "g1",
  target_status: "suppressed",
  justification: `why ${id}`,
  requested_by_user_id: "someone",
  state: "pending",
  decided_by_user_id: null,
  decision_note: null,
  decided_at: null,
  created_at: "2026-12-01T00:00:00Z",
});

const change = (id: string) => ({
  id,
  organization_id: "o1",
  group_id: "g1",
  target_kind: "gate_policy",
  target_id: "g1",
  target_key: "",
  payload: {},
  base_revision: 1,
  classification: "loosening",
  state: "pending",
  justification: null,
  requested_by_user_id: "someone",
  decided_by_user_id: null,
  decision_note: null,
  closed_at: null,
  expires_at: "2027-01-01T00:00:00Z",
  created_at: "2026-12-19T00:00:00Z",
  target_name: "Platform",
  target_project_name: null,
  requested_by_name: "Kim",
});

const ids = (prefix: string, count: number) =>
  Array.from({ length: count }, (_, n) => `${prefix}${n + 1}`);

beforeEach(() => {
  requests = [];
  changes = [];
  gate = null;
  vi.restoreAllMocks();
  useAuthStore.getState().setUser({
    id: "me",
    isSuperuser: false,
    role: "group_admin",
    teams: [{ id: "g1", name: "Platform", role: "group_admin" }],
  } as unknown as AuthUser);
  vi.spyOn(api, "get").mockImplementation((async (
    url: string,
    config?: { params?: { page?: number; page_size?: number } },
  ) => {
    if (url === "/v1/about") {
      return { data: { features: { change_requests: true }, documents: [] } };
    }
    const all =
      url === "/v1/transition-approvals"
        ? requests.map(transition)
        : url === "/v1/change-requests"
          ? changes.map(change)
          : [];
    if (url === "/v1/transition-approvals" && gate) await gate;
    const { page = 1, page_size: size = 50 } = config?.params ?? {};
    return {
      data: {
        items: all.slice((page - 1) * size, page * size),
        total: all.length,
        page,
        page_size: size,
      },
    };
  }) as never);
  vi.spyOn(api, "post").mockImplementation((async (url: string) => {
    const id = url.split("/").at(-2) as string;
    requests = requests.filter((other) => other !== id);
    return { data: { ...transition(id), state: "approved" } };
  }) as never);
});

function Location() {
  return <span data-testid="location">{useLocation().search}</span>;
}

function renderAt(path: string) {
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <ToastProvider>
        <MemoryRouter initialEntries={[path]}>
          <ApprovalsPage />
          <Location />
          <Link to="/approvals?requests_page=2">second page</Link>
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

const asked = (url: string) =>
  vi
    .mocked(api.get)
    .mock.calls.filter(([called]) => called === url)
    .map(([, config]) => (config as { params: { page: number } }).params.page);

const row = (id: string) => screen.findByTestId(`transition-approval-${id}`);

describe("parseQueuePage", () => {
  it.each([
    [null, 1],
    ["", 1],
    ["0", 1],
    ["-2", 1],
    ["abc", 1],
    ["2.5", 1],
    ["3", 3],
    ["99999999999", 1_000_000],
  ])("reads %s as %s", (value, page) => {
    expect(parseQueuePage(value)).toBe(page);
  });
});

describe("the status changes of /approvals", () => {
  it("counts the whole queue and keeps its page apart from the list below", async () => {
    requests = ids("r", 60);
    renderAt("/approvals?page=1&status=all");
    await row("r1");
    const panel = screen.getByTestId("transition-approvals-panel");
    expect(panel).toHaveTextContent("60 waiting");
    expect(panel.querySelectorAll("li")).toHaveLength(SIZE);

    await userEvent.click(screen.getByTestId("transition-approvals-pagination-next"));
    await row("r26");
    expect(screen.queryByTestId("transition-approval-r1")).not.toBeInTheDocument();
    const params = new URLSearchParams(screen.getByTestId("location").textContent ?? "");
    expect(params.get("requests_page")).toBe("2");
    expect([params.get("page"), params.get("status")]).toEqual(["1", "all"]);
  });

  it("has no paging when everything fits", async () => {
    requests = ids("r", SIZE);
    renderAt("/approvals");
    await row("r25");
    expect(screen.queryByTestId("transition-approvals-pagination")).not.toBeInTheDocument();
  });

  it("goes to the last page from one past the end", async () => {
    requests = ids("r", 30);
    renderAt("/approvals?requests_page=9");
    await row("r30");
    await waitFor(() =>
      expect(screen.getByTestId("location")).toHaveTextContent("?requests_page=2"),
    );
    expect(screen.getByTestId("transition-approvals-pagination-label")).toHaveTextContent(
      "Page 2 of 2",
    );
  });

  it("does not judge a page by the count the page before it had", async () => {
    requests = ids("r", SIZE);
    renderAt("/approvals");
    await row("r1");
    await screen.findByTestId("approvals-tab-changes");
    requests = ids("r", SIZE + 1);
    await userEvent.click(screen.getByText("second page"));
    await row("r26");
    expect(screen.getByTestId("location")).toHaveTextContent("?requests_page=2");
  });

  it("steps back when the last row of the last page is decided", async () => {
    requests = ids("r", SIZE + 1);
    renderAt("/approvals?requests_page=2");
    await row("r26");
    await userEvent.click(screen.getByTestId("transition-approve-r26"));
    await row("r25");
    await waitFor(() =>
      expect(screen.getByTestId("location").textContent).not.toContain("requests_page"),
    );
  });

  it("holds the page until the rows behind a decided one have moved up", async () => {
    requests = ids("r", 60);
    renderAt("/approvals");
    await row("r1");
    await screen.findByTestId("approvals-tab-changes");
    const before = asked("/v1/transition-approvals").length;
    const since = () => asked("/v1/transition-approvals").slice(before);
    let open = () => {};
    gate = new Promise((resolve) => {
      open = resolve;
    });
    await userEvent.click(screen.getByTestId("transition-approve-r1"));
    // Decided, and the page is being read again: r26 is about to move onto it.
    await waitFor(() => expect(since()).toEqual([1]));
    const next = screen.getByTestId("transition-approvals-pagination-next");
    expect(next).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(next);
    open();
    await row("r26");
    expect(since()).toEqual([1]);

    await waitFor(() => expect(next).not.toHaveAttribute("aria-disabled"));
    await userEvent.click(next);
    await row("r27");
    expect(screen.queryByTestId("transition-approval-r26")).not.toBeInTheDocument();
  });

  it("offers no decision on the rows of the page being left", async () => {
    requests = ids("r", 60);
    renderAt("/approvals");
    await row("r1");
    await screen.findByTestId("approvals-tab-changes");
    let open = () => {};
    gate = new Promise((resolve) => {
      open = resolve;
    });
    expect(screen.getByTestId("transition-approve-r1")).toBeEnabled();
    await userEvent.click(screen.getByTestId("transition-approvals-pagination-next"));
    // The rows of page 1 stay on screen until page 2 is there.
    const approve = await screen.findByTestId("transition-approve-r1");
    await waitFor(() => expect(approve).toBeDisabled());
    expect(screen.getByTestId("transition-reject-r1")).toBeDisabled();
    await userEvent.click(approve);
    expect(api.post).not.toHaveBeenCalled();

    open();
    await row("r26");
    expect(screen.getByTestId("transition-approve-r26")).toBeEnabled();
    expect(screen.getByTestId("transition-reject-r26")).toBeEnabled();
  });

  it("reads the queue again after a refusal, so a row decided elsewhere goes", async () => {
    requests = ids("r", 3);
    vi.mocked(api.post).mockImplementation((async () => {
      requests = requests.filter((id) => id !== "r2");
      throw new Error("already decided");
    }) as never);
    renderAt("/approvals");
    await row("r2");
    await userEvent.click(screen.getByTestId("transition-approve-r2"));
    await waitFor(() =>
      expect(screen.queryByTestId("transition-approval-r2")).not.toBeInTheDocument(),
    );
    expect(screen.getByTestId("transition-approvals-panel")).toHaveTextContent("2 waiting");
  });
});

describe("the change requests of /approvals", () => {
  it("counts them all on the tab with the one request the list makes", async () => {
    changes = ids("c", 60);
    renderAt("/approvals?tab=changes&changes_page=3");
    await waitFor(() => expect(screen.getAllByTestId("change-request-row")).toHaveLength(10));
    expect(screen.getByTestId("change-requests-count")).toHaveTextContent("60");
    expect(asked("/v1/change-requests")).toEqual([3]);
  });

  it("goes to the last page from one past the end", async () => {
    changes = ids("c", 30);
    renderAt("/approvals?tab=changes&changes_page=4");
    await waitFor(() => expect(screen.getAllByTestId("change-request-row")).toHaveLength(5));
    expect(screen.getByTestId("location")).toHaveTextContent("?tab=changes&changes_page=2");
    expect(screen.queryByTestId("change-requests-empty")).not.toBeInTheDocument();
  });

  it("names its paging apart from the other lists of the page", async () => {
    changes = ids("c", 30);
    renderAt("/approvals?tab=changes");
    expect(
      await screen.findByRole("navigation", { name: "Pages of change requests" }),
    ).toBeInTheDocument();
  });
});
