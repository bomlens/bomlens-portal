/**
 * The priority column, explanation, sort and filters of the findings list
 * (stage 3, unit 3-11), with PRIORITY_STORAGE_ENABLED on and off.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { FindingsView } from "@/features/projects/devsecops/FindingsView";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";

vi.mock("react-virtuoso", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-virtuoso")>()),
  Virtuoso: <T,>({
    data,
    itemContent,
    endReached,
  }: {
    data: T[];
    itemContent: (index: number, item: T) => React.ReactNode;
    endReached?: () => void;
  }) => (
    <div>
      {data.map((item, idx) => (
        <div key={idx}>{itemContent(idx, item)}</div>
      ))}
      <button type="button" data-testid="reach-end" onClick={() => endReached?.()} />
    </div>
  ),
}));

const priority = vi.hoisted(() => ({ on: true }));
vi.mock("@/features/priority/usePriorityEnabled", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/priority/usePriorityEnabled")>()),
  usePriorityEnabled: () => priority.on,
}));

function item(id: string, patch: Record<string, unknown> = {}) {
  return {
    id,
    check_type: "sast",
    rule_id: `rule.${id}`,
    severity: "high",
    secret: false,
    location_uri: "a.py",
    start_line: 1,
    package_purl: null,
    status: "new",
    pr_only: false,
    assignee_user_id: null,
    assignee_display_name: null,
    last_seen_at: "2026-12-08T09:00:00Z",
    active_exception_id: null,
    secondary_source: false,
    observed_by: ["sarif"],
    ...patch,
  };
}

const ITEMS = [
  item("f1", {
    priority_tier: "high",
    priority_reasons: ["exposure_unknown", "environment_unknown", "fix_unknown"],
    priority_model: "p1",
    priority_computed_at: "2026-12-18T03:35:00Z",
    service_priorities: [
      {
        service_id: "s1",
        service_name: "Payments",
        exposure: "internal",
        environment: "non_production",
        priority_tier: "medium",
        priority_reasons: [],
      },
    ],
  }),
  item("f2", { priority_tier: null, priority_reasons: null }),
  item("f3", {
    priority_tier: "urgent",
    priority_reasons: ["exposure_unknown", "environment_unknown", "fix_available"],
  }),
];

let calls: Record<string, unknown>[];
/** A second page, when the first one is to hand out a cursor. */
let secondPage: ReturnType<typeof item>[] | null;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  priority.on = true;
  calls = [];
  secondPage = null;
  vi.spyOn(api, "get").mockImplementation((async (
    url: string,
    config?: { params?: Record<string, unknown> },
  ) => {
    if (url === "/v1/projects/p1/findings") {
      calls.push(config?.params ?? {});
      return {
        data: {
          items: config?.params?.cursor ? secondPage : ITEMS,
          next_cursor: secondPage && !config?.params?.cursor ? "c1" : null,
          baseline_key_missing_check_types: [],
          baseline_sources: [],
        },
      };
    }
    return { data: { items: [], total: 0 } };
  }) as typeof api.get);
});

function renderView() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const view = () => (
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <FindingsView
          projectId="p1"
          canWrite={false}
          canManage={false}
          isSuperAdmin={false}
          availability="on"
          groupId={null}
          currentUserId={null}
        />
      </MemoryRouter>
    </QueryClientProvider>
  );
  const { rerender } = render(view());
  return { rerender: () => rerender(view()) };
}

const rows = () => screen.findAllByTestId("finding-row");

describe("findings priority", () => {
  it("shows nothing priority related with the switch off", async () => {
    priority.on = false;
    renderView();
    await rows();
    expect(screen.queryByTestId("priority-cell")).toBeNull();
    expect(screen.queryByTestId("findings-filter-tier")).toBeNull();
    const options = within(screen.getByTestId("findings-sort")).getAllByRole("option");
    expect(options.map((o) => o.getAttribute("value"))).toEqual([
      "severity",
      "last_seen",
      "first_seen",
    ]);
    await userEvent.click(screen.getByTestId("findings-more-filters"));
    await screen.findByTestId("findings-more-filters-option-source");
    expect(screen.queryByTestId("findings-more-filters-option-reason")).toBeNull();
  });

  it("shows the tier with a reason summary and explains every code", async () => {
    renderView();
    const [first, second] = await rows();
    const cell = within(first).getByTestId("priority-cell");
    expect(cell).toHaveAttribute("data-tier", "high");
    expect(cell).toHaveTextContent("Exposure unknown, Environment unknown +1");
    expect(within(second).getByTestId("priority-cell")).toHaveAttribute("data-tier", "none");
    // What is known comes before the unknowns on the cell's second line.
    expect(screen.getAllByTestId("priority-cell")[2]).toHaveTextContent(
      "Fix available, Exposure unknown +1",
    );

    await userEvent.click(cell);
    const details = screen.getByTestId("priority-details");
    expect(
      within(details).getAllByTestId("priority-reason").map((el) => el.dataset.reason),
    ).toEqual(["exposure_unknown", "environment_unknown", "fix_unknown"]);
    expect(details).toHaveTextContent(i18n.t("priority:reason.fix_unknown.text"));
    expect(within(details).getByTestId("priority-service")).toHaveTextContent("Payments");
    expect(cell).toHaveAttribute("aria-expanded", "true");

    await userEvent.click(cell);
    expect(screen.queryByTestId("priority-details")).toBeNull();
  });

  it("sorting by priority applies the open statuses, and leaving it removes them", async () => {
    renderView();
    await rows();
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "priority");
    await waitFor(() =>
      expect(calls.at(-1)).toMatchObject({
        sort: "priority",
        status: ["new", "analyzing", "exploitable"],
      }),
    );
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "severity");
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ sort: "severity" }));
    expect(calls.at(-1)).not.toHaveProperty("status");
  });

  it("keeps a status the reader chose when the sort changes", async () => {
    renderView();
    await rows();
    await userEvent.click(screen.getByTestId("findings-filter-status"));
    await userEvent.click(
      (await screen.findAllByTestId("findings-filter-status-option")).find(
        (el) => el.getAttribute("data-value") === "fixed",
      )!,
    );
    await userEvent.keyboard("{Escape}");
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "priority");
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ sort: "priority", status: ["fixed"] }));
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "severity");
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ sort: "severity", status: ["fixed"] }));
  });

  it("filters by tier and by reason", async () => {
    renderView();
    await rows();
    await userEvent.click(screen.getByTestId("findings-filter-tier"));
    await userEvent.click(
      (await screen.findAllByTestId("findings-filter-tier-option")).find(
        (el) => el.getAttribute("data-value") === "urgent",
      )!,
    );
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ priority_tier: ["urgent"] }));

    await userEvent.click(screen.getByTestId("findings-more-filters"));
    await userEvent.click(await screen.findByTestId("findings-more-filters-option-reason"));
    await userEvent.click(await screen.findByTestId("findings-filter-reason"));
    await userEvent.click(
      (await screen.findAllByTestId("findings-filter-reason-option")).find(
        (el) => el.getAttribute("data-value") === "kev",
      )!,
    );
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ priority_reason: ["kev"] }));

    // Removing the filter from the menu drops its value with it.
    await userEvent.click(screen.getByTestId("findings-more-filters"));
    await userEvent.click(await screen.findByTestId("findings-more-filters-option-reason"));
    await waitFor(() => expect(calls.at(-1)).not.toHaveProperty("priority_reason"));
    expect(screen.queryByTestId("findings-filter-reason")).toBeNull();
  });

  it("shows a finding repeated across two pages once, and drops the cursor on a new filter", async () => {
    secondPage = [item("f1"), item("f4")];
    renderView();
    await rows();
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "priority");
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ sort: "priority" }));
    const first = calls.at(-1)!;
    expect(first).not.toHaveProperty("cursor");

    await userEvent.click(await screen.findByTestId("reach-end"));
    await waitFor(() => expect(screen.getAllByTestId("finding-row")).toHaveLength(4));
    expect(calls.at(-1)).toMatchObject({
      cursor: "c1",
      sort: "priority",
      status: first.status,
    });
    const ids = screen.getAllByTestId("finding-row").map((el) => el.dataset.findingId);
    expect(ids).toEqual(["f1", "f2", "f3", "f4"]);
    // The first copy is the one kept: it still has its priority.
    expect(screen.getAllByTestId("priority-cell")[0]).toHaveAttribute("data-tier", "high");

    await userEvent.click(screen.getByTestId("findings-filter-tier"));
    await userEvent.click(
      (await screen.findAllByTestId("findings-filter-tier-option")).find(
        (el) => el.getAttribute("data-value") === "urgent",
      )!,
    );
    await waitFor(() => expect(calls.at(-1)).toMatchObject({ priority_tier: ["urgent"] }));
    expect(calls.at(-1)).not.toHaveProperty("cursor");
  });

  it("goes back to the severity sort without priority filters when the switch turns off", async () => {
    const view = renderView();
    await rows();
    await userEvent.selectOptions(screen.getByTestId("findings-sort"), "priority");
    await userEvent.click(screen.getByTestId("findings-filter-tier"));
    await userEvent.click(
      (await screen.findAllByTestId("findings-filter-tier-option")).find(
        (el) => el.getAttribute("data-value") === "urgent",
      )!,
    );
    await userEvent.keyboard("{Escape}");
    await userEvent.click(screen.getByTestId("findings-more-filters"));
    await userEvent.click(await screen.findByTestId("findings-more-filters-option-reason"));
    await userEvent.click(await screen.findByTestId("findings-filter-reason"));
    await userEvent.click(
      (await screen.findAllByTestId("findings-filter-reason-option")).find(
        (el) => el.getAttribute("data-value") === "kev",
      )!,
    );
    await userEvent.keyboard("{Escape}");
    await waitFor(() =>
      expect(calls.at(-1)).toMatchObject({ sort: "priority", priority_reason: ["kev"] }),
    );

    const before = calls.length;
    priority.on = false;
    view.rerender();
    await waitFor(() => expect(calls.length).toBeGreaterThan(before));
    for (const params of calls.slice(before)) {
      expect(params).toMatchObject({ sort: "severity" });
      expect(params).not.toHaveProperty("priority_tier");
      expect(params).not.toHaveProperty("priority_reason");
      expect(params).not.toHaveProperty("status");
    }
    expect((screen.getByTestId("findings-sort") as HTMLSelectElement).value).toBe("severity");
  });
});
