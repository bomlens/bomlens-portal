/**
 * AdminUsersPage — unit tests.
 *
 * We mock the wire layer so the page's behavior (loading skeleton, row
 * rendering, filter wiring, drawer open) is observable without a backend.
 *
 * Coverage targets:
 *   - Renders the toolbar + table + footer once data arrives.
 *   - Renders empty state when the list is empty.
 *   - Renders error alert on rejected query.
 *   - Toggles the role filter and re-issues the list query.
 *   - Clicking a row opens the user drawer (which itself fetches detail).
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import {
  MemoryRouter,
  Route,
  Routes,
  useLocation,
  useNavigate,
} from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AdminUsersPage } from "@/features/admin/users/AdminUsersPage";
import { ProblemError } from "@/lib/problem";
import type {
  AdminUserDetail,
  AdminUserListItem,
  AdminUserListResponse,
} from "@/features/admin/api/adminUsersApi";

vi.mock("@/features/admin/api/adminUsersApi", async () => {
  return {
    listAdminUsers: vi.fn(),
    getAdminUser: vi.fn(),
    updateUserRole: vi.fn(),
    deactivateUser: vi.fn(),
    activateUser: vi.fn(),
    requestPasswordReset: vi.fn(),
  };
});

import {
  getAdminUser,
  listAdminUsers,
} from "@/features/admin/api/adminUsersApi";

const mockedList = vi.mocked(listAdminUsers);
const mockedGet = vi.mocked(getAdminUser);

function Search() {
  return <output data-testid="search">{useLocation().search}</output>;
}

function user(
  email: string,
  overrides: Partial<AdminUserListItem> = {},
): AdminUserListItem {
  return {
    id: overrides.id ?? `id-${email}`,
    email,
    full_name: overrides.full_name ?? "Test User",
    is_active: overrides.is_active ?? true,
    is_superuser: overrides.is_superuser ?? false,
    last_login_at: overrides.last_login_at ?? "2026-05-05T00:00:00Z",
    created_at: overrides.created_at ?? "2026-04-01T00:00:00Z",
  };
}

function listResponse(items: AdminUserListItem[]): AdminUserListResponse {
  return { items, total: items.length, page: 1, page_size: 50 };
}

function detail(item: AdminUserListItem): AdminUserDetail {
  return {
    ...item,
    updated_at: item.created_at,
    scan_count: 3,
    mfa_enabled: false,
    memberships: [],
  };
}

function LocationProbe() {
  return <output data-testid="location">{useLocation().search}</output>;
}

function renderPage({ initialUrl = "/admin/users" }: { initialUrl?: string } = {}) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <MemoryRouter initialEntries={[initialUrl]}>
      <LocationProbe />
      <QueryClientProvider client={client}>
        <AdminUsersPage />
      </QueryClientProvider>
    </MemoryRouter>,
  );
}

describe("AdminUsersPage", () => {
  beforeEach(() => {
    mockedList.mockReset();
    mockedGet.mockReset();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders rows once the list query resolves", async () => {
    mockedList.mockResolvedValue(
      listResponse([user("alice@example.com"), user("bob@example.com")]),
    );
    renderPage();
    await waitFor(() => {
      expect(screen.getAllByTestId("admin-users-row")).toHaveLength(2);
    });
    expect(screen.getByTestId("admin-users-page")).toBeInTheDocument();
  });

  it("renders the empty state when the list is empty", async () => {
    mockedList.mockResolvedValue(listResponse([]));
    renderPage();
    const empty = await screen.findByTestId("admin-users-empty");
    expect(empty).toHaveTextContent("No users found");
    // The empty state stands in for the table rather than sitting in a row.
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByTestId("admin-users-table")).toHaveAttribute(
      "aria-busy",
      "false",
    );
  });

  it("renders an error alert when the list query fails", async () => {
    mockedList.mockRejectedValue(new Error("boom"));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-users-error")).toBeInTheDocument();
    });
  });

  it("opens the account a link names, and a closed one stays closed", async () => {
    const id = "00000000-0000-4000-8000-000000000001";
    const linked = user("linked@example.com", { id });
    mockedList.mockResolvedValue(listResponse([]));
    mockedGet.mockResolvedValue(detail(linked));
    const url = `/admin/users?role=developer&user=${id}`;
    render(
      <MemoryRouter initialEntries={[url]}>
        <QueryClientProvider client={new QueryClient()}>
          <AdminUsersPage />
          <Search />
        </QueryClientProvider>
      </MemoryRouter>,
    );
    const drawer = await screen.findByRole("dialog");
    await waitFor(() => expect(drawer).toHaveTextContent("linked@example.com"));
    expect(mockedGet).toHaveBeenCalledWith(id);
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.getByTestId("search")).toHaveTextContent(/^\?role=developer$/);
  });

  it("opens the account again when going back to the address that names it", async () => {
    const id = "00000000-0000-4000-8000-000000000001";
    mockedList.mockResolvedValue(listResponse([]));
    mockedGet.mockResolvedValue(detail(user("linked@example.com", { id })));
    let go: (delta: number) => void = () => {};
    function History() {
      go = useNavigate();
      return null;
    }
    render(
      <MemoryRouter
        initialEntries={[`/admin/users?user=${id}`, "/admin/users"]}
        initialIndex={1}
      >
        <QueryClientProvider client={new QueryClient()}>
          <AdminUsersPage />
          <Search />
          <History />
        </QueryClientProvider>
      </MemoryRouter>,
    );
    await screen.findByTestId("admin-users-empty");
    expect(screen.queryByRole("dialog")).toBeNull();

    // The page may have added an entry of its own for the same address.
    await waitFor(() => {
      if (!screen.getByTestId("search").textContent) act(() => go(-1));
      expect(screen.getByTestId("search")).toHaveTextContent(`?user=${id}`);
    });
    expect(await screen.findByRole("dialog")).toHaveTextContent("linked@example.com");

    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(screen.getByTestId("search")).toBeEmptyDOMElement();
  });

  it("says that the account a link names is gone", async () => {
    mockedList.mockResolvedValue(listResponse([]));
    mockedGet.mockRejectedValue(
      new ProblemError("no", { status: 404, title: "", detail: "", problem: null }),
    );
    renderPage({ initialUrl: "/admin/users?user=00000000-0000-4000-8000-000000000001" });
    expect(await screen.findByTestId("admin-user-drawer-error")).toHaveTextContent(
      "There is no such user",
    );
  });

  it("ignores a link that names no id", async () => {
    mockedList.mockResolvedValue(listResponse([]));
    renderPage({ initialUrl: "/admin/users?user=../teams" });
    await screen.findByTestId("admin-users-empty");
    expect(mockedGet).not.toHaveBeenCalled();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("changing the role filter re-issues the list with a role query", async () => {
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
    renderPage();
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledTimes(1);
    });
    const roleSelect = screen.getByTestId("admin-users-role-filter");
    await userEvent.selectOptions(roleSelect, "group_admin");
    await waitFor(() => {
      // Second call carries the role param.
      const lastCall = mockedList.mock.calls.at(-1)?.[0];
      expect(lastCall).toMatchObject({ role: "group_admin" });
    });
  });

  it("debounces the search input before re-querying", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockedList.mockResolvedValue(
      listResponse([user("alice@example.com"), user("bob@example.com")]),
    );
    renderPage();
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledTimes(1);
    });
    const search = screen.getByTestId("admin-users-search");
    await userEvent.type(search, "alpha");
    // Before the debounce window, no extra fetch.
    expect(mockedList).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    await waitFor(() => {
      const last = mockedList.mock.calls.at(-1)?.[0];
      expect(last?.search).toBe("alpha");
    });
  });

  it("opens the user drawer on row click and fetches detail", async () => {
    const alice = user("alice@example.com");
    mockedList.mockResolvedValue(listResponse([alice]));
    mockedGet.mockResolvedValue(detail(alice));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-users-row")).toBeInTheDocument();
    });
    await userEvent.click(screen.getByTestId("admin-users-row"));
    await waitFor(() => {
      expect(mockedGet).toHaveBeenCalledWith(alice.id);
    });
    // Drawer rendered once detail resolves.
    await waitFor(() => {
      expect(screen.getByTestId("admin-user-drawer")).toBeInTheDocument();
    });
  });

  it("hydrates the active filter from ?active= deep-link on first render (W12)", async () => {
    // W12 — filter URL persistence. The first query already carries the
    // pre-applied filter so reload / share lands on the exact view.
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
    renderPage({ initialUrl: "/admin/users?active=inactive" });
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalled();
    });
    const firstCall = mockedList.mock.calls[0]?.[0];
    expect(firstCall).toMatchObject({ active: false });
    expect(
      (
        screen.getByTestId("admin-users-active-filter") as HTMLSelectElement
      ).value,
    ).toBe("inactive");
  });

  it("shows the filters in force as chips and clears them together", async () => {
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
    renderPage({ initialUrl: "/admin/users?active=inactive&role=developer" });
    expect(
      await screen.findByTestId("admin-users-filter-bar-applied-chip-role"),
    ).toHaveTextContent("Role: Developer");
    expect(
      screen.getByTestId("admin-users-filter-bar-applied-chip-active"),
    ).toHaveTextContent("Status: Inactive only");
    // The export sits at the bar's right end, with View.
    expect(screen.getByTestId("admin-users-filter-bar-end")).toContainElement(
      screen.getByTestId("admin-users-export"),
    );
    // Import and Export are one pair of secondary actions; the page draws no
    // primary button beside them (design-system principle 11).
    const importButton = screen.getByTestId("admin-users-import-open");
    const exportButton = screen.getByTestId("admin-users-export");
    expect(importButton).toHaveAttribute("data-variant", "default");
    expect(exportButton).toHaveAttribute("data-variant", "default");
    expect(document.querySelectorAll('button[data-variant="primary"]')).toHaveLength(0);
    await userEvent.click(
      screen.getByTestId("admin-users-filter-bar-applied-clear"),
    );
    await waitFor(() => {
      expect(mockedList.mock.calls.at(-1)?.[0]).toMatchObject({
        role: null,
        active: null,
      });
    });
  });

  it("toggles the active filter and re-issues the list with active=true|false", async () => {
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
    renderPage();
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledTimes(1);
    });
    const activeSelect = screen.getByTestId("admin-users-active-filter");
    await userEvent.selectOptions(activeSelect, "active");
    await waitFor(() => {
      const last = mockedList.mock.calls.at(-1)?.[0];
      expect(last).toMatchObject({ active: true });
    });
    await userEvent.selectOptions(activeSelect, "inactive");
    await waitFor(() => {
      const last = mockedList.mock.calls.at(-1)?.[0];
      expect(last).toMatchObject({ active: false });
    });
  });

  it("changing the page size resets to page 1 and re-queries", async () => {
    // Two rows (so a page-size change is observable) — the data shape itself
    // doesn't matter, we're exercising the inline `onChange` handler.
    mockedList.mockResolvedValue(
      listResponse([user("alice@example.com"), user("bob@example.com")]),
    );
    renderPage();
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledTimes(1);
    });
    const pageSize = screen.getByTestId("admin-users-page-size");
    await userEvent.selectOptions(pageSize, "100");
    await waitFor(() => {
      const last = mockedList.mock.calls.at(-1)?.[0];
      expect(last).toMatchObject({ page_size: 100, page: 1 });
    });
  });

  it("renders pagination buttons that disable at the page bounds", async () => {
    // Single page of results — both prev and next should be disabled.
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-users-page-prev")).toBeInTheDocument();
    });
    expect(screen.getByTestId("admin-users-page-prev")).toHaveAttribute("aria-disabled", "true");
    expect(screen.getByTestId("admin-users-page-next")).toHaveAttribute("aria-disabled", "true");
  });

  it("keeps a wide table inside a sideways-scrolling frame (390 px gate)", async () => {
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
    renderPage();
    const row = await screen.findByTestId("admin-users-row");
    const frame = row.closest("table")?.parentElement;
    expect(frame?.className).toContain("overflow-auto");
    expect(frame?.className).not.toContain("overflow-x-clip");
    expect(screen.getByTestId("admin-users-pagination").className).toContain(
      "flex-wrap",
    );
  });
});

function BackButton() {
  const navigate = useNavigate();
  return <button onClick={() => navigate(-1)}>back</button>;
}

describe("AdminUsersPage and the back button", () => {
  beforeEach(() => {
    mockedList.mockReset();
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
  });

  // Opening the page must not add a history entry of its own: neither the
  // search box mirroring the address nor the rewrite of a period the menu does
  // not offer.
  it.each([
    "/admin/users",
    "/admin/users?search=ali",
    "/admin/users?activity=unused&unused_days=45",
  ])("returns to the previous screen with one press from %s", async (url) => {
    const client = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <MemoryRouter initialEntries={["/previous", url]} initialIndex={1}>
        <BackButton />
        <QueryClientProvider client={client}>
          <Routes>
            <Route path="/previous" element={<p>previous screen</p>} />
            <Route path="/admin/users" element={<AdminUsersPage />} />
          </Routes>
        </QueryClientProvider>
      </MemoryRouter>,
    );
    await screen.findByTestId("admin-users-row");
    // Past the search box's 300 ms debounce, when its effect has run.
    await act(() => new Promise((resolve) => setTimeout(resolve, 400)));

    await userEvent.click(screen.getByRole("button", { name: "back" }));

    expect(screen.getByText("previous screen")).toBeInTheDocument();
  });
});

describe("AdminUsersPage activity filter", () => {
  beforeEach(() => {
    mockedList.mockReset();
    mockedGet.mockReset();
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
  });

  const lastParams = () => mockedList.mock.calls.at(-1)?.[0];

  it.each([
    ["30", { activity: "unused", unused_days: 30 }],
    ["180", { activity: "unused", unused_days: 180 }],
    ["never", { activity: "never", unused_days: null }],
  ])("sends what the menu entry %s means", async (value, expected) => {
    renderPage();
    await waitFor(() => expect(mockedList).toHaveBeenCalledTimes(1));
    expect(lastParams()).toMatchObject({ activity: null, unused_days: null });
    await userEvent.selectOptions(
      screen.getByTestId("admin-users-activity-filter"),
      value,
    );
    await waitFor(() => expect(lastParams()).toMatchObject(expected));
    expect(screen.getByTestId("admin-users-activity-note")).toBeInTheDocument();
  });

  it.each([
    ["?activity=unused&unused_days=180", "180", 180],
    // A period the menu does not offer falls back to 90.
    ["?activity=unused&unused_days=45", "90", 90],
    ["?activity=unused", "90", 90],
  ])("reads %s back from the address", async (query, selected, days) => {
    renderPage({ initialUrl: `/admin/users${query}` });
    await waitFor(() =>
      expect(lastParams()).toMatchObject({ unused_days: days }),
    );
    expect(screen.getByTestId("admin-users-activity-filter")).toHaveValue(
      selected,
    );
  });

  it("removing the chip clears both halves of the filter", async () => {
    renderPage({ initialUrl: "/admin/users?activity=unused&unused_days=30" });
    await waitFor(() => expect(mockedList).toHaveBeenCalled());
    await userEvent.click(
      screen.getByRole("button", { name: /Unused for 30\+ days/ }),
    );
    await waitFor(() =>
      expect(lastParams()).toMatchObject({ activity: null, unused_days: null }),
    );
  });

  it("shows the last activity next to the last sign-in", async () => {
    mockedList.mockResolvedValue(
      listResponse([
        { ...user("a@example.com"), last_activity_at: "2026-05-05T00:00:00Z" },
        { ...user("b@example.com"), last_activity_at: null },
      ]),
    );
    renderPage();
    await waitFor(() =>
      expect(screen.getAllByTestId("admin-users-last-activity")).toHaveLength(2),
    );
    const cells = screen.getAllByTestId("admin-users-last-activity");
    expect(cells[0]).not.toHaveTextContent("No record");
    expect(cells[1]).toHaveTextContent("No record");
    expect(screen.queryByRole("columnheader", { name: "Created" })).toBeNull();
  });

  it("adds the creation date when listing accounts with no record", async () => {
    renderPage({ initialUrl: "/admin/users?activity=never" });
    await waitFor(() =>
      expect(screen.getByRole("columnheader", { name: "Created" })).toBeVisible(),
    );
  });

  it.each([
    ["?activity=never", "Every account has some activity on record."],
    [
      "?activity=unused&unused_days=180",
      "No account has been unused for 180 days or more.",
    ],
  ])("says what an empty result of %s means", async (query, text) => {
    mockedList.mockResolvedValue(listResponse([]));
    renderPage({ initialUrl: `/admin/users${query}` });
    expect(await screen.findByTestId("admin-users-empty")).toHaveTextContent(
      text,
    );
  });
});

describe("AdminUsersPage activity filter, the address and the empty text", () => {
  beforeEach(() => {
    mockedList.mockReset();
    mockedList.mockResolvedValue(listResponse([user("alice@example.com")]));
  });

  const lastParams = () => mockedList.mock.calls.at(-1)?.[0];
  const address = () => screen.getByTestId("location").textContent;
  const select = () => screen.getByTestId("admin-users-activity-filter");

  it.each([
    ["?activity=unused&unused_days=45", "?activity=unused&unused_days=90"],
    ["?activity=unused", "?activity=unused&unused_days=90"],
    ["?activity=never&unused_days=45", "?activity=never"],
    ["?unused_days=45&role=developer", "?role=developer"],
    ["?activity=sometimes", ""],
    ["?activity=unused&unused_days=30", "?activity=unused&unused_days=30"],
  ])("rewrites %s to what the screen shows", async (given, expected) => {
    renderPage({ initialUrl: `/admin/users${given}` });
    await waitFor(() => expect(address()).toBe(expected));
  });

  it("asks again when only the period changes", async () => {
    renderPage({ initialUrl: "/admin/users?activity=unused&unused_days=30" });
    await waitFor(() =>
      expect(lastParams()).toMatchObject({ unused_days: 30 }),
    );
    await userEvent.selectOptions(select(), "90");
    await waitFor(() =>
      expect(lastParams()).toMatchObject({ unused_days: 90 }),
    );
  });

  it("goes back to page 1 when the activity filter changes", async () => {
    renderPage({ initialUrl: "/admin/users?page=3" });
    await waitFor(() => expect(lastParams()).toMatchObject({ page: 3 }));
    await userEvent.selectOptions(select(), "30");
    await waitFor(() =>
      expect(lastParams()).toMatchObject({ page: 1, unused_days: 30 }),
    );
    expect(address()).toBe("?activity=unused&unused_days=30");
  });

  it("clears the activity filter with the others", async () => {
    renderPage({
      initialUrl:
        "/admin/users?role=developer&activity=unused&unused_days=30",
    });
    await userEvent.click(
      await screen.findByRole("button", { name: /Clear all/ }),
    );
    await waitFor(() => expect(address()).toBe(""));
    expect(lastParams()).toMatchObject({
      role: null,
      activity: null,
      unused_days: null,
    });
  });

  it.each([
    "?activity=never&role=developer",
    "?activity=never&active=inactive",
    "?activity=unused&unused_days=30&search=zz",
  ])("does not claim anything about every account for %s", async (query) => {
    mockedList.mockResolvedValue(listResponse([]));
    renderPage({ initialUrl: `/admin/users${query}` });
    expect(await screen.findByTestId("admin-users-empty")).toHaveTextContent(
      "No users match the current filters.",
    );
  });

  it("explains the column to the keyboard and to screen readers", async () => {
    renderPage();
    const about = await screen.findByRole("button", {
      name: "About last activity",
    });
    expect(about).toHaveAccessibleDescription(/only as complete as/);
    about.focus();
    expect(about).toHaveFocus();
  });
});
