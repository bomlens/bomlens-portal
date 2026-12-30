/**
 * AdminAuditPage — unit tests.
 *
 * Coverage targets:
 *   - Toolbar filters re-issue the search query.
 *   - Empty state renders when zero rows match.
 *   - Row click opens the diff drawer.
 *   - Sha256 fingerprint values render as the truncated pill.
 *   - CSV export triggers an anchor click + URL.createObjectURL.
 *   - 413 audit_export_too_large surfaces the matching toast key.
 *   - 300ms debounce on the q input.
 *   - L-14: filters round-trip through the URL (write on change, restore
 *     on direct entry, fall back on invalid values).
 *   - L-15: the list polls on refetchInterval.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { ToastProvider } from "@/components/primer/toast";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AdminAuditPage } from "@/features/admin/audit/AdminAuditPage";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

vi.mock("@/features/admin/audit/api/adminAuditApi", async () => {
  const actual = await vi.importActual<{
    AUDIT_TARGET_TABLES: readonly string[];
  }>("@/features/admin/audit/api/adminAuditApi");
  return {
    ...actual,
    searchAdminAudit: vi.fn(),
    downloadAdminAuditCsv: vi.fn(),
  };
});

let mockFeatures: Record<string, boolean> = {};
vi.mock("@/features/about/api/useDeploymentFeatures", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@/features/about/api/useDeploymentFeatures")
  >()),
  useDeploymentFeatures: () => mockFeatures,
}));

vi.mock("@/features/admin/api/adminUsersApi", async () => {
  const actual = await vi.importActual<object>(
    "@/features/admin/api/adminUsersApi",
  );
  return { ...actual, listAdminUsers: vi.fn(), getAdminUser: vi.fn() };
});

import {
  getAdminUser,
  listAdminUsers,
  type AdminUserDetail,
  type AdminUserListItem,
} from "@/features/admin/api/adminUsersApi";

import {
  AUDIT_ACTIONS,
  downloadAdminAuditCsv,
  searchAdminAudit,
  type AuditLogItem,
  type AuditLogListPage,
} from "@/features/admin/audit/api/adminAuditApi";

const mockedSearch = vi.mocked(searchAdminAudit);
const mockedExport = vi.mocked(downloadAdminAuditCsv);
const mockedListUsers = vi.mocked(listAdminUsers);
const mockedGetUser = vi.mocked(getAdminUser);

const ALICE_ID = "11111111-2222-4333-8444-555555555555";
const BOB_ID = "66666666-7777-4888-8999-000000000000";

function userFixture(
  id: string,
  email: string,
  fullName: string | null,
): AdminUserListItem {
  return {
    id,
    email,
    full_name: fullName,
    is_active: true,
    is_superuser: false,
    last_login_at: null,
    created_at: "2026-05-01T00:00:00Z",
  };
}

function dataVariant(el: HTMLElement): string | null | undefined {
  return (
    el.getAttribute("data-variant") ??
    el.closest("[data-variant]")?.getAttribute("data-variant")
  );
}

function entryFixture(
  id: string,
  overrides: Partial<AuditLogItem> = {},
): AuditLogItem {
  return {
    id,
    created_at: "2026-05-08T00:00:00Z",
    actor_user_id: "actor-1",
    actor_email: "alice@example.com",
    team_id: null,
    target_table: overrides.target_table ?? "users",
    target_id: overrides.target_id ?? "target-1",
    action: overrides.action ?? "update",
    request_id: overrides.request_id ?? "req-1",
    diff: overrides.diff ?? null,
  };
}

function pageResponse(items: AuditLogItem[]): AuditLogListPage {
  return {
    items,
    total: items.length,
    page: 1,
    page_size: 50,
    has_more: false,
  };
}

/** Exposes the live query string so tests can assert URL sync (L-14). */
function LocationProbe() {
  const location = useLocation();
  return <div data-testid="location-search">{location.search}</div>;
}

function renderPage(initialEntry = "/admin/audit") {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <ToastProvider>
        <MemoryRouter initialEntries={[initialEntry]}>
          <AdminAuditPage />
          <LocationProbe />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

async function pickTargetTable(name: string) {
  await userEvent.click(screen.getByTestId("admin-audit-target-table"));
  await userEvent.type(
    screen.getByTestId("admin-audit-target-table-search"),
    name,
  );
  const option = screen
    .getAllByTestId("admin-audit-target-table-option")
    .find((el) => el.getAttribute("data-value") === name);
  await userEvent.click(option as HTMLElement);
}

async function addFilter(
  id: "target_table" | "target_id" | "request_id" | "action" | "from" | "to",
) {
  await userEvent.click(screen.getByTestId("admin-audit-more-filters"));
  await userEvent.click(
    await screen.findByTestId(`admin-audit-more-filters-option-${id}`),
  );
}

describe("AdminAuditPage", () => {
  beforeEach(() => {
    mockedSearch.mockReset();
    mockedExport.mockReset();
    mockedListUsers.mockReset();
    mockedGetUser.mockReset();
    mockFeatures = {};
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders rows when the query resolves", async () => {
    mockedSearch.mockResolvedValue(pageResponse([entryFixture("e1")]));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-row")).toBeInTheDocument();
    });
    expect(screen.getByTestId("admin-audit-pii-hint")).toBeInTheDocument();
  });

  it("changing the target_table filter re-issues the query with the table value", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalledTimes(1);
    });
    await addFilter("target_table");
    await pickTargetTable("scans");
    await waitFor(() => {
      const last = mockedSearch.mock.calls.at(-1)?.[0];
      expect(last).toMatchObject({ target_table: "scans" });
    });
  });

  it("debounces the q input by 300ms before re-querying", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalledTimes(1);
    });
    const q = screen.getByTestId("admin-audit-q");
    await userEvent.type(q, "alpha");
    expect(mockedSearch).toHaveBeenCalledTimes(1);
    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    await waitFor(() => {
      const last = mockedSearch.mock.calls.at(-1)?.[0];
      expect(last?.q).toBe("alpha");
    });
  });

  it("renders the empty state when no rows match", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-empty")).toBeInTheDocument();
    });
  });

  it("L-14: a filter change is written to the URL (shareable view)", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalledTimes(1);
    });
    await addFilter("target_table");
    await pickTargetTable("scans");
    await waitFor(() => {
      expect(screen.getByTestId("location-search")).toHaveTextContent(
        "target_table=scans",
      );
    });
  });

  it("L-14: a direct URL entry restores the same filter state", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage(
      "/admin/audit?actor=actor-1&target_table=scans&action=create&q=alpha&page=3&page_size=100",
    );
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalled();
    });
    expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
      actor_user_id: "actor-1",
      target_table: "scans",
      action: "create",
      q: "alpha",
      page: 3,
      page_size: 100,
    });
    // The toolbar inputs reflect the URL too.
    expect(screen.getByTestId("admin-audit-q")).toHaveValue("alpha");
    expect(screen.getByTestId("admin-audit-actor")).toHaveAttribute(
      "data-actor-id",
      "actor-1",
    );
    expect(screen.getByTestId("admin-audit-action")).toHaveValue("create");
    expect(screen.getByTestId("admin-audit-target-table")).toHaveAttribute(
      "data-value",
      "scans",
    );
  });

  it("L-14: invalid URL values fall back to the defaults", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage(
      "/admin/audit?page=0&page_size=33&from=not-a-date",
    );
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalled();
    });
    expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
      page: 1,
      target_table: null,
      page_size: 50,
      from: null,
    });
  });

  it("L-14: the debounced q commit lands in the URL and rewinds the page param", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage("/admin/audit?page=3");
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalledTimes(1);
    });
    await userEvent.type(screen.getByTestId("admin-audit-q"), "alpha");
    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });
    await waitFor(() => {
      const search = screen.getByTestId("location-search").textContent ?? "";
      expect(search).toContain("q=alpha");
      expect(search).not.toContain("page=3");
    });
    await waitFor(() => {
      expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
        q: "alpha",
        page: 1,
      });
    });
  });

  it("L-15: the list polls on the refetch interval", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockedSearch.mockResolvedValue(pageResponse([entryFixture("e1")]));
    renderPage();
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalledTimes(1);
    });
    await act(async () => {
      await vi.advanceTimersByTimeAsync(2_600);
    });
    await waitFor(() => {
      expect(mockedSearch.mock.calls.length).toBeGreaterThanOrEqual(2);
    });
  });

  it("opens the drawer on row click", async () => {
    mockedSearch.mockResolvedValue(
      pageResponse([
        entryFixture("e1", { diff: { name: "before-name" } }),
      ]),
    );
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-row")).toBeInTheDocument();
    });
    await userEvent.click(screen.getByTestId("admin-audit-row"));
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-drawer")).toBeInTheDocument();
    });
    expect(
      screen.getByTestId("admin-audit-drawer-target-table"),
    ).toHaveTextContent("users");
  });

  it("shows the row and its drawer the same instant, formatted the same way (B3)", async () => {
    // Both surfaces printed the raw UTC ISO the backend sends, beside
    // relative times elsewhere in the product that render in the reader's
    // own zone. Whatever they show now, they must agree.
    mockedSearch.mockResolvedValue(pageResponse([entryFixture("e1")]));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-row")).toBeInTheDocument();
    });

    const cell = screen.getByTestId("admin-audit-created-at");
    // Not the wire value, and it says which zone it is in.
    expect(cell.textContent).not.toBe("2026-05-08T00:00:00Z");
    expect(cell.textContent).toMatch(/UTC[+-]/);
    // The machine-readable instant is still there for anyone parsing it.
    expect(cell.getAttribute("dateTime")).toBe("2026-05-08T00:00:00Z");

    await userEvent.click(screen.getByTestId("admin-audit-row"));
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-drawer")).toBeInTheDocument();
    });

    expect(
      screen.getByTestId("admin-audit-drawer-created-at").textContent,
    ).toBe(cell.textContent);
  });

  it("renders sha256 fingerprint values as a truncated pill in the diff", async () => {
    const sha = "a".repeat(64);
    mockedSearch.mockResolvedValue(
      pageResponse([entryFixture("e1", { diff: { email: { sha256: sha } } })]),
    );
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-row")).toBeInTheDocument();
    });
    await userEvent.click(screen.getByTestId("admin-audit-row"));
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-sha256-pill")).toBeInTheDocument();
    });
    expect(screen.getByTestId("admin-audit-sha256-pill")).toHaveAttribute(
      "data-prefix",
      sha.slice(0, 8),
    );
  });

  it("CSV export hands the blob URL to an anchor click", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    mockedExport.mockResolvedValue({
      filename: "audit_export_all_all.csv",
      blobUrl: "blob:test-url",
    });
    // jsdom doesn't ship URL.revokeObjectURL — patch it for the duration
    // of the test so the deferred cleanup timeout doesn't crash.
    const originalRevoke = (URL as unknown as Record<string, unknown>)
      .revokeObjectURL;
    (URL as unknown as Record<string, unknown>).revokeObjectURL = vi
      .fn()
      .mockImplementation(() => undefined);
    try {
      renderPage();
      await waitFor(() => {
        expect(
          screen.getByTestId("admin-audit-export-csv"),
        ).toBeInTheDocument();
      });
      await userEvent.click(screen.getByTestId("admin-audit-export-csv"));
      await waitFor(() => {
        expect(mockedExport).toHaveBeenCalledTimes(1);
      });
      await waitFor(() => {
        const toast = screen.getByTestId("admin-toast");
        expect(toast).toHaveAttribute("data-toast-key", "csv_started");
      });
    } finally {
      if (originalRevoke === undefined) {
        delete (URL as unknown as Record<string, unknown>).revokeObjectURL;
      } else {
        (URL as unknown as Record<string, unknown>).revokeObjectURL =
          originalRevoke;
      }
    }
  });

  it("audit_export_too_large surfaces as a matching toast key", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    mockedExport.mockRejectedValue(
      new ProblemError("export too large", {
        status: 413,
        title: "export too large",
        detail: "narrow the window",
        problem: {
          type: "about:blank",
          title: "export too large",
          status: 413,
          detail: "narrow the window",
          audit_export_too_large: true,
        },
      }),
    );
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-audit-export-csv")).toBeInTheDocument();
    });
    await userEvent.click(screen.getByTestId("admin-audit-export-csv"));
    await waitFor(() => {
      const toast = screen.getByTestId("admin-toast");
      expect(toast).toHaveAttribute("data-tone", "error");
      expect(toast).toHaveAttribute(
        "data-toast-key",
        "audit_export_too_large",
      );
    });
  });

  describe("filter row", () => {
    it("picks the actor by name and filters by that user's id", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      mockedListUsers.mockResolvedValue({
        items: [
          userFixture(ALICE_ID, "alice@example.com", "Alice Kim"),
          userFixture(BOB_ID, "bob@example.com", null),
        ],
        total: 2,
        page: 1,
        page_size: 20,
      });
      mockedGetUser.mockResolvedValue({
        ...userFixture(ALICE_ID, "alice@example.com", "Alice Kim"),
        updated_at: "2026-05-01T00:00:00Z",
        scan_count: 0,
        mfa_enabled: false,
        memberships: [],
      } as AdminUserDetail);
      renderPage();

      // Nothing is listed until the picker opens.
      expect(mockedListUsers).not.toHaveBeenCalled();
      await userEvent.click(screen.getByTestId("admin-audit-actor"));
      await userEvent.click(await screen.findByText("Alice Kim"));

      await waitFor(() => {
        expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
          actor_user_id: ALICE_ID,
        });
      });
      expect(screen.getByTestId("location-search")).toHaveTextContent(
        `actor=${ALICE_ID}`,
      );
      // The trigger names the person, not the id.
      await waitFor(() => {
        expect(screen.getByTestId("admin-audit-actor")).toHaveTextContent(
          "alice@example.com",
        );
      });
      expect(mockedGetUser).toHaveBeenCalledWith(ALICE_ID);
    });

    it("sends the typed term to the users search rather than filtering one page", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      mockedListUsers.mockResolvedValue({
        items: [userFixture(ALICE_ID, "alice@example.com", "Alice Kim")],
        total: 1,
        page: 1,
        page_size: 20,
      });
      renderPage();
      await userEvent.click(screen.getByTestId("admin-audit-actor"));
      await screen.findByText("Alice Kim");
      mockedListUsers.mockResolvedValue({
        items: [userFixture(BOB_ID, "bob@example.com", "Bob Lee")],
        total: 1,
        page: 1,
        page_size: 20,
      });
      await userEvent.type(screen.getByTestId("admin-audit-actor-search"), "bob");
      expect(
        await screen.findByText("Bob Lee", {}, { timeout: 2000 }),
      ).toBeInTheDocument();
      expect(mockedListUsers).toHaveBeenLastCalledWith(
        expect.objectContaining({ search: "bob" }),
      );
    });

    it("clears the actor from the picker", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      mockedListUsers.mockResolvedValue({
        items: [],
        total: 0,
        page: 1,
        page_size: 20,
      });
      mockedGetUser.mockRejectedValue(new Error("gone"));
      renderPage(`/admin/audit?actor=${ALICE_ID}`);
      // A deleted account cannot be looked up; the id is shown instead.
      await waitFor(() => {
        expect(screen.getByTestId("admin-audit-actor")).toHaveTextContent(
          ALICE_ID,
        );
      });
      await userEvent.click(screen.getByTestId("admin-audit-actor"));
      await userEvent.click(await screen.findByTestId("admin-audit-actor-clear"));
      await waitFor(() => {
        expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
          actor_user_id: null,
        });
      });
      expect(screen.getByTestId("location-search")).not.toHaveTextContent(
        "actor=",
      );
    });

    it("says the user list is cut short, and says so when it fails to load", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      mockedListUsers.mockResolvedValue({
        items: [userFixture(ALICE_ID, "alice@example.com", "Alice Kim")],
        total: 45,
        page: 1,
        page_size: 20,
      });
      renderPage();
      await userEvent.click(screen.getByTestId("admin-audit-actor"));
      expect(
        await screen.findByTestId("admin-audit-actor-truncated"),
      ).toHaveTextContent("first 20");

      mockedListUsers.mockRejectedValue(new Error("boom"));
      await userEvent.type(screen.getByTestId("admin-audit-actor-search"), "zz");
      expect(
        await screen.findByTestId("admin-audit-actor-error", {}, { timeout: 2000 }),
      ).toHaveTextContent("Users could not be loaded.");
    });

    it("offers the known actions as a select and filters by the chosen one", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      renderPage();
      await addFilter("action");
      const select = screen.getByTestId("admin-audit-action");
      const values = Array.from(
        select.querySelectorAll("option"),
        (o) => o.getAttribute("value"),
      );
      expect(values).toEqual([
        "all",
        ...AUDIT_ACTIONS.filter(
          (a) =>
            !a.startsWith("source_match.") &&
            !["commit_status.forged", "service.moved_in"].includes(a),
        ),
      ]);

      await userEvent.selectOptions(select, "backup.restored");
      await waitFor(() => {
        expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
          action: "backup.restored",
        });
      });
      await userEvent.selectOptions(select, "all");
      await waitFor(() => {
        expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
          action: null,
        });
      });
    });

    async function actionValues(initial = "/admin/audit") {
      mockedSearch.mockResolvedValue(pageResponse([]));
      renderPage(initial);
      if (!screen.queryByTestId("admin-audit-action")) await addFilter("action");
      return Array.from(
        screen.getByTestId("admin-audit-action").querySelectorAll("option"),
        (o) => o.getAttribute("value"),
      );
    }

    it("hides the actions of switched-off features", async () => {
      const values = await actionValues();
      expect(values).not.toContain("commit_status.forged");
      expect(values).not.toContain("service.moved_in");
      expect(values).toContain("backup.restored");
    });

    it("offers commit_status.forged while the commit status guard is on", async () => {
      mockFeatures = { commit_status_guard: true };
      const values = await actionValues();
      expect(values).toContain("commit_status.forged");
      expect(values).not.toContain("service.moved_in");
    });

    it("offers service.moved_in while services are on", async () => {
      mockFeatures = { services: true };
      const values = await actionValues();
      expect(values).toContain("service.moved_in");
      expect(values).not.toContain("commit_status.forged");
    });

    it.each([
      ["none", false],
      ["3.1", true],
    ])("offers the names of source matching once a service was registered (%s)", async (etag, on) => {
      mockFeatures = { source_match: true };
      const get = vi.spyOn(api, "get").mockResolvedValue({ data: { etag, registration: null } });
      mockedSearch.mockResolvedValue(pageResponse([]));
      renderPage();
      await addFilter("action");
      await addFilter("target_table");
      await waitFor(() => expect(get).toHaveBeenCalledWith("/v1/admin/source-match"));
      await act(async () => {});
      const actions = Array.from(
        screen.getByTestId("admin-audit-action").querySelectorAll("option"),
        (o) => o.getAttribute("value"),
      );
      expect(actions.includes("source_match.evidence_released")).toBe(on);
      expect(actions.includes("source_match.connection_tested")).toBe(on);
      await userEvent.click(screen.getByTestId("admin-audit-target-table"));
      const tables = (await screen.findByTestId("admin-audit-target-table-list")).textContent;
      expect(tables).toContain("services");
      expect(tables?.includes("source_match_evidence")).toBe(on);
      get.mockRestore();
    });

    it("keeps a hidden action that the URL names selected and queried", async () => {
      const values = await actionValues("/admin/audit?action=service.moved_in");
      expect(values).toContain("service.moved_in");
      expect(screen.getByTestId("admin-audit-action")).toHaveValue(
        "service.moved_in",
      );
      expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
        action: "service.moved_in",
      });
    });

    it("keeps an action from the URL that the list does not know", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      renderPage("/admin/audit?action=legacy.verb");
      expect(screen.getByTestId("admin-audit-action")).toHaveValue(
        "legacy.verb",
      );
      expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
        action: "legacy.verb",
      });
    });

    it("keeps Export CSV secondary on this read-only page", async () => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      renderPage();
      const exportButton = screen.getByTestId("admin-audit-export-csv");
      expect(dataVariant(exportButton)).toBe("default");
      expect(exportButton.closest("header")).not.toBeNull();
    });
  });

  it("keeps secondary filters behind Add filter until chosen or set in the URL", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    expect(screen.queryByTestId("admin-audit-from")).toBeNull();
    expect(screen.queryByTestId("admin-audit-target-table")).toBeNull();
    await addFilter("from");
    expect(screen.getByTestId("admin-audit-from")).toBeInTheDocument();
    // Choosing it again removes the filter.
    await addFilter("from");
    expect(screen.queryByTestId("admin-audit-from")).toBeNull();
  });

  it("shows a secondary filter that the URL already sets", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage("/admin/audit?from=2026-01-01T00:00");
    expect(screen.getByTestId("admin-audit-from")).toHaveValue(
      "2026-01-01T00:00",
    );
  });

  it("replaces the table with an empty state when nothing matches", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    const empty = await screen.findByTestId("admin-audit-empty");
    expect(empty).toHaveAttribute("role", "status");
    expect(empty).toHaveTextContent("No audit entries found");
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.getByTestId("admin-audit-table")).toHaveAttribute(
      "aria-busy",
      "false",
    );
  });
  it.each([
    ["target_table=bogus", "unknown_table"],
    ["target_id=abc", "target_needs_table"],
  ])("%s in the URL lists nothing and says why", async (query, reason) => {
    mockedSearch.mockResolvedValue(pageResponse([entryFixture("e1")]));
    renderPage(`/admin/audit?${query}`);
    expect(
      await screen.findByTestId("admin-audit-invalid-filter"),
    ).toHaveAttribute("data-reason", reason);
    expect(mockedSearch).not.toHaveBeenCalled();
    expect(screen.queryByTestId("admin-audit-row")).toBeNull();
    expect(screen.queryByTestId("admin-audit-empty")).toBeNull();
    expect(screen.getByTestId("admin-audit-export-csv")).toBeDisabled();
    await userEvent.click(
      screen.getByTestId("admin-audit-invalid-filter-clear"),
    );
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalled();
    });
    expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject({
      target_table: null,
      target_id: null,
    });
  });

  it("sends target_id and request_id from the URL, to the list and the export", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    mockedExport.mockResolvedValue({ filename: "a.csv", blobUrl: "blob:x" });
    vi.stubGlobal("URL", Object.assign(URL, { revokeObjectURL: vi.fn() }));
    renderPage("/admin/audit?target_table=scans&target_id=t1&request_id=r1");
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalled();
    });
    const wanted = { target_table: "scans", target_id: "t1", request_id: "r1" };
    expect(mockedSearch.mock.calls.at(-1)?.[0]).toMatchObject(wanted);
    expect(screen.getByTestId("admin-audit-target-id")).toHaveValue("t1");
    expect(screen.getByTestId("admin-audit-request-id")).toHaveValue("r1");
    await userEvent.click(screen.getByTestId("admin-audit-export-csv"));
    await waitFor(() => {
      expect(mockedExport).toHaveBeenCalledWith(expect.objectContaining(wanted));
    });
  });

  it("keeps the target ID input off until a table is picked, and drops the ID with the table", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    await addFilter("target_id");
    expect(screen.getByTestId("admin-audit-target-id")).toBeDisabled();
    await addFilter("target_table");
    await pickTargetTable("scans");
    await userEvent.type(screen.getByTestId("admin-audit-target-id"), "t9");
    await waitFor(() => {
      expect(screen.getByTestId("location-search")).toHaveTextContent(
        "target_id=t9",
      );
    });
    await pickTargetTable("projects");
    await waitFor(() => {
      expect(screen.getByTestId("location-search")).toHaveTextContent(
        "target_table=projects",
      );
    });
    expect(screen.getByTestId("location-search")).not.toHaveTextContent(
      "target_id",
    );
  });

  it.each([
    [
      "admin-audit-drawer-same-request",
      "?request_id=req-7&page_size=25",
    ],
    [
      "admin-audit-drawer-same-target",
      "?target_table=users&target_id=u-7&page_size=25",
    ],
  ])("%s replaces every other filter", async (testId, expected) => {
    mockedSearch.mockResolvedValue(
      pageResponse([
        entryFixture("e1", { request_id: "req-7", target_id: "u-7" }),
      ]),
    );
    renderPage("/admin/audit?action=create&q=zz&page_size=25");
    await userEvent.click(await screen.findByTestId("admin-audit-row"));
    await userEvent.click(await screen.findByTestId(testId));
    await waitFor(() => {
      expect(screen.getByTestId("location-search").textContent).toBe(expected);
    });
    expect(screen.queryByTestId("admin-audit-drawer")).toBeNull();
  });

  it("offers no target link for a table the filter does not know", async () => {
    mockedSearch.mockResolvedValue(
      pageResponse([
        entryFixture("e1", { target_table: "dt_orphans", target_id: "x" }),
      ]),
    );
    renderPage();
    await userEvent.click(await screen.findByTestId("admin-audit-row"));
    await screen.findByTestId("admin-audit-drawer");
    expect(screen.queryByTestId("admin-audit-drawer-same-target")).toBeNull();
  });


  // The events below are synchronous, so the 300ms debounce cannot elapse
  // between the typing and the change that has to discard it.
  const pastDebounce = () =>
    act(() => new Promise<void>((resolve) => setTimeout(resolve, 500)));
  const search = () => screen.getByTestId("location-search").textContent ?? "";

  it("drops an ID still being typed when the table changes", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage("/admin/audit?target_table=scans");
    await addFilter("target_id");
    fireEvent.change(screen.getByTestId("admin-audit-target-id"), {
      target: { value: "stale-id" },
    });
    fireEvent.click(screen.getByTestId("admin-audit-target-table"));
    const option = screen
      .getAllByTestId("admin-audit-target-table-option")
      .find((el) => el.getAttribute("data-value") === "projects");
    fireEvent.click(option as HTMLElement);
    await pastDebounce();
    expect(search()).toBe("?target_table=projects");
    expect(screen.getByTestId("admin-audit-target-id")).toHaveValue("");
  });

  it("keeps the target ID when the same table is picked again", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage("/admin/audit?target_table=scans&target_id=t9&page=2");
    await pickTargetTable("scans");
    // The page param going away shows that the pick was committed.
    await waitFor(() => expect(search()).not.toContain("page="));
    expect(search()).toBe("?target_table=scans&target_id=t9");
  });

  it.each(["target_id", "request_id"] as const)(
    "drops a %s still being typed when its filter is removed",
    async (id) => {
      mockedSearch.mockResolvedValue(pageResponse([]));
      renderPage("/admin/audit?target_table=scans");
      await addFilter(id);
      const testId = `admin-audit-${id.replace("_", "-")}`;
      fireEvent.change(screen.getByTestId(testId), {
        target: { value: "stale-id" },
      });
      fireEvent.click(screen.getByTestId("admin-audit-more-filters"));
      fireEvent.click(
        screen.getByTestId(`admin-audit-more-filters-option-${id}`),
      );
      await pastDebounce();
      expect(search()).toBe("?target_table=scans");
    },
  );

  it.each([
    ["request_id", "r".repeat(65), "request_id_too_long"],
    ["target_id", "t".repeat(65), "target_id_too_long"],
    ["request_id", "%20%20", "request_id_blank"],
    ["target_id", "%09", "target_id_blank"],
  ])("refuses a %s of %j instead of cutting it", async (id, value, reason) => {
    mockedSearch.mockResolvedValue(pageResponse([entryFixture("e1")]));
    renderPage(`/admin/audit?target_table=scans&${id}=${value}`);
    expect(
      await screen.findByTestId("admin-audit-invalid-filter"),
    ).toHaveAttribute("data-reason", reason);
    expect(screen.queryByTestId("admin-audit-row")).toBeNull();
    expect(mockedSearch).not.toHaveBeenCalled();
    expect(screen.getByTestId("admin-audit-export-csv")).toBeDisabled();
    await userEvent.click(
      screen.getByTestId("admin-audit-invalid-filter-clear"),
    );
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalled();
    });
    expect(search()).toBe("?target_table=scans");
  });

  it("accepts an ID of exactly 64 characters", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage(`/admin/audit?request_id=${"r".repeat(64)}`);
    await waitFor(() => {
      expect(mockedSearch).toHaveBeenCalled();
    });
    expect(screen.queryByTestId("admin-audit-invalid-filter")).toBeNull();
  });

  it("reports a pasted ID that is too long rather than truncating it", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    renderPage();
    await addFilter("request_id");
    const input = screen.getByTestId("admin-audit-request-id");
    await userEvent.click(input);
    await userEvent.paste("r".repeat(70));
    expect(input).toHaveValue("r".repeat(70));
    expect(
      await screen.findByTestId("admin-audit-invalid-filter"),
    ).toHaveAttribute("data-reason", "request_id_too_long");
  });

  it("shows an unknown table as itself, cut to 64 characters", async () => {
    mockedSearch.mockResolvedValue(pageResponse([]));
    const long = `${"a".repeat(64)}${"b".repeat(200)}`;
    renderPage(`/admin/audit?target_table=${long}`);
    const notice = await screen.findByTestId("admin-audit-invalid-filter");
    const trigger = screen.getByTestId("admin-audit-target-table");
    for (const el of [notice, trigger]) {
      expect(el).toHaveTextContent("a".repeat(64));
      expect(el).not.toHaveTextContent("aab");
    }
  });
});
