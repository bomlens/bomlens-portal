/**
 * Paging by keyboard keeps the focus on the button that was pressed, on every
 * screen whose list uses `ListPagination`: while the next page loads, and on
 * the first and last page, where the button has nowhere to go.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type { ReactElement } from "react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AdminUsersPage } from "@/features/admin/users/AdminUsersPage";
import { ApprovalsPage } from "@/features/approvals/ApprovalsPage";
import { ScansPage } from "@/features/scans/ScansPage";
import { Deployments } from "@/features/services/Deployments";
import { History } from "@/features/services/History";
import { ServicesPage } from "@/features/services/ServicesPage";
import { VerdictsView } from "@/features/verdicts/VerdictsView";
import { api } from "@/lib/api";

const AT = "2026-12-01T00:00:00Z";

interface Screen {
  name: string;
  url: string;
  element: ReactElement;
  item: Record<string, unknown>;
}

const SCREENS: Screen[] = [
  {
    name: "scans",
    url: "/v1/scans",
    element: <ScansPage />,
    item: { id: "s", project_id: "p1", kind: "source", status: "succeeded", metadata: {}, created_at: AT },
  },
  {
    name: "component approvals",
    url: "/v1/approvals",
    element: <ApprovalsPage />,
    item: { id: "a", component_id: "c1", project_id: "p1", status: "pending", requested_at: AT, version: 1 },
  },
  {
    name: "users",
    url: "/v1/admin/users",
    element: <AdminUsersPage />,
    item: { id: "u", email: "a@example.com", full_name: "A", is_active: true, is_superuser: false, created_at: AT },
  },
  {
    name: "services",
    url: "/v1/services",
    element: <ServicesPage />,
    item: { id: "s1", name: "Web shop", exposure: "internet", environment: "production", linked_project_count: 1 },
  },
  {
    name: "service history",
    url: "/v1/services/s1/history",
    element: <History serviceId="s1" ownerGroupId="g1" />,
    item: { at: AT, action: "create", actor_user_id: null, exposure: "internet", environment: "production" },
  },
  {
    name: "service deployments",
    url: "/v1/services/s1/deployments",
    element: <Deployments serviceId="s1" />,
    item: { id: "d1", project_id: "p1", project_name: "shop", environment: "production", source: "ci", resolved_scan_ids: [], reported_at: AT },
  },
  {
    name: "gate verdicts",
    url: "/v1/projects/p1/gate-verdicts",
    element: <VerdictsView projectId="p1" available />,
    item: { id: "v1", project_id: "p1", commit_sha: "a".repeat(40), overall: "pass", failed_checks: [], is_head: true, created_at: AT },
  },
];

let url: string;
let item: Record<string, unknown>;
/** The pages of the list that were asked for. */
let asked: number[];
/** Answers of the list wait for this. */
let gate: Promise<void>;

beforeEach(() => {
  asked = [];
  gate = Promise.resolve();
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (
    path: string,
    config?: { params?: { page?: number; page_size?: number; size?: number } },
  ) => {
    if (path !== url) return { data: { features: {}, documents: [], items: [], total: 0 } };
    const params = config?.params ?? {};
    const page = params.page ?? 1;
    const size = params.page_size ?? params.size ?? 1;
    asked.push(page);
    await gate;
    return { data: { items: [item], total: size + 1, page, page_size: size, size } };
  }) as never);
});

function pager() {
  const buttons = within(screen.getByRole("navigation", { name: "Pagination" })).getAllByRole(
    "button",
  );
  const [previous, next] = buttons.slice(-2);
  return { previous, next };
}

describe.each(SCREENS)("paging $name by keyboard", (page) => {
  it("keeps the focus while a page loads and at both ends", async () => {
    url = page.url;
    item = page.item;
    render(
      <QueryClientProvider
        client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
      >
        <MemoryRouter>{page.element}</MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByRole("navigation", { name: "Pagination" });
    await waitFor(() => expect(pager().next).not.toHaveAttribute("aria-disabled"));
    let open = () => {};
    gate = new Promise((resolve) => {
      open = resolve;
    });

    pager().next.focus();
    await userEvent.keyboard("{Enter}");
    await waitFor(() => expect(asked.at(-1)).toBe(2));
    // Still loading: the pager is there, and so is the focus.
    expect(pager().next).toHaveFocus();
    open();

    // The last page.
    await waitFor(() => expect(pager().previous).not.toHaveAttribute("aria-disabled"));
    expect(pager().next).toHaveAttribute("aria-disabled", "true");
    expect(pager().next).toHaveFocus();
    const before = asked.length;
    await userEvent.keyboard("{Enter}");
    expect(asked.slice(before).filter((p) => p !== 2)).toEqual([]);

    // Back to the first.
    await userEvent.tab({ shift: true });
    expect(pager().previous).toHaveFocus();
    await userEvent.keyboard("{Enter}");
    await waitFor(() => expect(pager().previous).toHaveAttribute("aria-disabled", "true"));
    await waitFor(() => expect(pager().next).not.toHaveAttribute("aria-disabled"));
    expect(pager().previous).toHaveFocus();
  });
});
