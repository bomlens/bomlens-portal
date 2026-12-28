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

import { ToastProvider } from "@/components/primer/toast";
import { AdminAuditPage } from "@/features/admin/audit/AdminAuditPage";
import { AdminScansPage } from "@/features/admin/scans/AdminScansPage";
import { AdminTeamsPage } from "@/features/admin/teams/AdminTeamsPage";
import { AdminUsersPage } from "@/features/admin/users/AdminUsersPage";
import { AdminWebhooksPage } from "@/features/admin/webhooks/AdminWebhooksPage";
import { ApprovalsPage } from "@/features/approvals/ApprovalsPage";
import { GroupListPage } from "@/features/groups/GroupListPage";
import { IntegrationsPage } from "@/features/integrations/IntegrationsPage";
import { NotificationsPage } from "@/features/notifications/NotificationsPage";
import { ReportsTab } from "@/features/projects/components/ReportsTab";
import { ScansPage } from "@/features/scans/ScansPage";
import { Deployments } from "@/features/services/Deployments";
import { History } from "@/features/services/History";
import { SearchPage } from "@/features/search/SearchPage";
import { ServicesPage } from "@/features/services/ServicesPage";
import { VerdictsView } from "@/features/verdicts/VerdictsView";
import { api } from "@/lib/api";

const AT = "2026-12-01T00:00:00Z";

interface Screen {
  name: string;
  url: string;
  element: ReactElement;
  item: Record<string, unknown>;
  /** The address to open, when the screen needs one. */
  at?: string;
  /** The key the rows come under, when it is not `items`. */
  rows?: string;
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
  {
    name: "groups",
    url: "/v1/groups",
    element: <GroupListPage />,
    item: { id: "g1", name: "Platform", slug: "platform", child_group_count: 0, project_count: 0, member_count: 0, updated_at: AT },
  },
  {
    name: "search results",
    url: "/v1/search/results",
    element: <SearchPage />,
    at: "/search?kind=components&q=lodash",
    rows: "items_components",
    item: { project_id: "p1", project_name: "shop", project_slug: "shop", component_id: "c1", component_name: "lodash", version: "1.0.0", purl: "pkg:npm/lodash", package_type: "npm" },
  },
  {
    name: "report history",
    url: "/v1/projects/p1/reports/history",
    element: <ReportsTab projectId="p1" />,
    item: { id: "r1", project_id: "p1", scan_id: null, user: null, report_type: "sbom", format: "cyclonedx-json", size_bytes: 1, created_at: AT },
  },
  {
    name: "API keys",
    url: "/v1/api-keys",
    element: <IntegrationsPage />,
    item: { id: "k1", key_prefix: "tdo_ab12", name: "ci", scope: "project", permission_breadth: "full", created_at: AT, expires_at: null, last_used_at: null, revoked_at: null },
  },
  {
    name: "notifications",
    url: "/v1/notifications",
    element: <NotificationsPage />,
    item: { id: "n1", kind: "scan_completed", title: "Scan", body: "Done", link: null, read_at: null, created_at: AT, message_key: null, params: null },
  },
  {
    name: "all scans",
    url: "/v1/admin/scans",
    element: <AdminScansPage />,
    item: { id: "s1", project_id: "p1", project_name: "shop", team_id: "t1", team_name: "A", status: "failed", kind: "source", progress_percent: 0, started_at: AT, finished_at: AT, duration_seconds: 1, error_message: null, requested_by_user_id: null, created_at: AT },
  },
  {
    name: "teams",
    url: "/v1/admin/teams",
    element: <AdminTeamsPage />,
    item: { id: "t1", name: "A", slug: "a", description: null, member_count: 1, project_count: 1, created_at: AT, organization_id: "o1", parent_group_id: null },
  },
  {
    name: "the audit log",
    url: "/v1/admin/audit",
    element: <AdminAuditPage />,
    item: { id: "e1", created_at: AT, actor_user_id: null, actor_email: null, team_id: null, target_table: "users", target_id: "u1", action: "update", request_id: "r1", diff: null },
  },
  {
    name: "webhook deliveries",
    url: "/v1/admin/webhook-deliveries",
    element: <AdminWebhooksPage />,
    item: { id: "1", provider: "github", delivery_id: "d-1", event_type: "push", received_at: AT, outcome: "enqueued", kind: "scan", project_id: "p1", project_name: "shop", enqueued_scan_id: null, redelivery_reprocesses: false, redelivery_refused: false },
  },
];

let url: string;
let item: Record<string, unknown>;
let rows: string;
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
    return { data: { [rows]: [item], facets: {}, total: size + 1, page, page_size: size, size } };
  }) as never);
});

function renderScreen(page: Screen) {
  url = page.url;
  item = page.item;
  rows = page.rows ?? "items";
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <ToastProvider>
        <MemoryRouter initialEntries={[page.at ?? "/"]}>{page.element}</MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

function pager() {
  const buttons = within(screen.getByRole("navigation", { name: "Pagination" })).getAllByRole(
    "button",
  );
  const [previous, next] = buttons.slice(-2);
  return { previous, next };
}

describe.each(SCREENS)("paging $name by keyboard", (page) => {
  it("keeps the focus while a page loads and at both ends", async () => {
    renderScreen(page);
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

describe.each([
  {
    screen: "API keys",
    filter: () =>
      userEvent.selectOptions(screen.getByTestId("integrations-unused-filter"), "180"),
    error: "integrations-keys-error",
  },
  {
    screen: "notifications",
    filter: () => userEvent.click(screen.getByTestId("notifications-unread-only")),
    error: "notifications-error",
  },
])("the pager of $screen, whose rows turn into a skeleton", ({ screen: name, filter, error }) => {
  let fail: (reason: Error) => void;

  beforeEach(async () => {
    renderScreen(SCREENS.find((s) => s.name === name)!);
    await screen.findByRole("navigation", { name: "Pagination" });
    gate = new Promise((_, reject) => {
      fail = reject;
    });
  });

  const shown = () => screen.queryByRole("navigation", { name: "Pagination" });

  it("holds the reader until the page is there", async () => {
    await userEvent.click(pager().next);
    await waitFor(() => expect(asked.at(-1)).toBe(2));
    const before = asked.length;
    expect(pager().previous).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(pager().previous);
    expect(asked).toHaveLength(before);
    expect(shown()).toHaveTextContent("2");
  });

  it("is not shown for another filter until its count is known", async () => {
    const before = asked.length;
    await filter();
    await waitFor(() => expect(asked.length).toBeGreaterThan(before));
    expect(shown()).toBeNull();
  });

  it("is not shown next to a load that failed", async () => {
    await userEvent.click(pager().next);
    await waitFor(() => expect(asked.at(-1)).toBe(2));
    expect(shown()).not.toBeNull();
    fail(new Error("down"));
    await screen.findByTestId(error);
    expect(shown()).toBeNull();
  });
});
