/**
 * AdminDatabasePage: what each kind of value looks like, and when nothing is
 * requested.
 */
import { focusManager, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AdminDatabasePage } from "@/features/admin/health/database/AdminDatabasePage";
import type { DatabaseDiagnostics } from "@/features/admin/health/database/api";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";

function fixture(overrides: Partial<DatabaseDiagnostics> = {}): DatabaseDiagnostics {
  return {
    read_at: "2026-12-25T00:00:00Z",
    connections: {
      running: 2,
      idle: 5,
      idle_in_transaction: 1,
      hidden: 0,
      this_database: 9,
      other_databases: 3,
      max_connections: 100,
      reserved: 3,
      activity_tracking: true,
    },
    long_transactions: {
      threshold_seconds: 30,
      items: [],
      hidden_open_transactions: 0,
      activity_tracking: true,
    },
    lock_waits: { items: [] },
    tables: { items: [] },
    ...overrides,
  };
}

const get = vi.spyOn(api, "get");

function renderPage() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <AdminDatabasePage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const respond = (data: DatabaseDiagnostics) => get.mockResolvedValue({ data });

describe("AdminDatabasePage", () => {
  // Braces on purpose: a function returned from a hook runs as its cleanup.
  beforeEach(() => {
    get.mockReset();
  });
  afterEach(() => vi.unstubAllEnvs());

  it("says each empty table is normal", async () => {
    respond(fixture());
    renderPage();
    expect(await screen.findByTestId("admin-database-long-empty")).toHaveTextContent(
      /normal/i,
    );
    expect(screen.getByTestId("admin-database-waits-empty")).toHaveTextContent(/normal/i);
    expect(screen.getByTestId("admin-database-tables-empty")).toHaveTextContent(/normal/i);
    expect(screen.queryByTestId("admin-database-long-hidden")).toBeNull();
    expect(screen.queryByTestId("admin-database-connections-hidden")).toBeNull();
  });

  it("writes cannot see instead of a zero or an empty table", async () => {
    respond(
      fixture({
        connections: {
          ...fixture().connections!,
          running: null,
          idle: 4,
          idle_in_transaction: null,
          hidden: 2,
        },
        long_transactions: {
          threshold_seconds: 30,
          items: null,
          hidden_open_transactions: 1,
          activity_tracking: true,
        },
      }),
    );
    renderPage();
    const running = await screen.findByTestId("admin-database-connection-running");
    expect(running).toHaveTextContent("Cannot see");
    expect(running).not.toHaveTextContent("0");
    expect(screen.getByTestId("admin-database-connection-idle")).toHaveTextContent(
      "At least 4",
    );
    expect(screen.getByTestId("admin-database-connection-hidden")).toHaveTextContent("2");
    expect(screen.getByTestId("admin-database-long-hidden")).toHaveTextContent(
      /Cannot see/,
    );
    expect(screen.queryByTestId("admin-database-long-empty")).toBeNull();
    // Both notes show at once, each with its own link.
    for (const section of ["connections", "long"]) {
      expect(
        screen.getByTestId(`admin-database-${section}-visibility-link`),
      ).toHaveAttribute(
        "href",
        expect.stringContaining("disk-and-health#database-visibility"),
      );
    }
  });

  it("marks a section that could not be read and shows the others", async () => {
    respond(fixture({ tables: null }));
    renderPage();
    expect(await screen.findByTestId("admin-database-tables-failed")).toBeVisible();
    expect(screen.getByTestId("admin-database-tables")).toHaveAttribute(
      "data-state",
      "failed",
    );
    expect(screen.queryByTestId("admin-database-tables-empty")).toBeNull();
    expect(screen.getByTestId("admin-database-waits-empty")).toBeVisible();
  });

  it("draws the rows of each table", async () => {
    respond(
      fixture({
        long_transactions: {
          threshold_seconds: 30,
          hidden_open_transactions: 0,
          activity_tracking: true,
          items: [
            {
              pid: 4242,
              state: "idle in transaction",
              transaction_seconds: 3723,
              statement_seconds: null,
              wait_type: "Client",
              portal_account: false,
            },
          ],
        },
        lock_waits: {
          items: [
            {
              waiting_pid: 11,
              blocking_pid: 22,
              table: "scans",
              lock_type: "transactionid",
              lock_mode: "ShareLock",
              waited_seconds: 65,
            },
          ],
        },
        tables: {
          items: [
            {
              name: "components",
              total_bytes: 3 * 1024 * 1024,
              index_bytes: 1024,
              estimated_rows: null,
              dead_rows: 7,
              last_autovacuum: null,
              last_analyze: null,
            },
          ],
        },
      }),
    );
    renderPage();
    const long = await screen.findByTestId("admin-database-long-row");
    expect(long).toHaveTextContent("4242");
    expect(long).toHaveTextContent("1h 2m");
    expect(long).toHaveTextContent("Another account");
    const wait = screen.getByTestId("admin-database-wait-row");
    expect(wait).toHaveTextContent("scans");
    expect(wait).toHaveTextContent("transactionid / ShareLock");
    expect(wait).toHaveTextContent("1m 5s");
    expect(screen.queryByTestId("admin-database-waits-prepared")).toBeNull();
    const table = within(screen.getByTestId("admin-database-table-row"));
    expect(table.getByText("3.0 MiB")).toBeVisible();
    expect(table.getAllByText("Never")).toHaveLength(2);
  });

  it("reads again only when asked", async () => {
    respond(fixture());
    renderPage();
    await screen.findByTestId("admin-database-long-empty");
    // Coming back to the tab is how the other admin screens refresh.
    focusManager.setFocused(false);
    focusManager.setFocused(true);
    await new Promise((resolve) => setTimeout(resolve, 200));
    focusManager.setFocused(undefined);
    expect(get).toHaveBeenCalledTimes(1);
    await userEvent.click(screen.getByTestId("admin-database-refresh"));
    await waitFor(() => expect(get).toHaveBeenCalledTimes(2));
    expect(get).toHaveBeenLastCalledWith("/v1/admin/database");
  });

  it("requests nothing in the static demo", async () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", "/demo-data");
    renderPage();
    expect(await screen.findByTestId("admin-database-demo")).toBeVisible();
    expect(screen.queryByTestId("admin-database-refresh")).toBeNull();
    expect(get).not.toHaveBeenCalled();
  });

  it("writes elapsed time in the reader's language", async () => {
    respond(
      fixture({
        lock_waits: {
          items: [
            {
              waiting_pid: 11,
              blocking_pid: 22,
              table: null,
              lock_type: "relation",
              lock_mode: "ShareLock",
              waited_seconds: 65,
            },
          ],
        },
      }),
    );
    await i18n.changeLanguage("ko");
    try {
      renderPage();
      const wait = await screen.findByTestId("admin-database-wait-row");
      expect(wait).toHaveTextContent("1분 5초");
      expect(wait).not.toHaveTextContent("1m");
    } finally {
      await i18n.changeLanguage("en");
    }
  });

  it("says what blocking process 0 means", async () => {
    respond(
      fixture({
        lock_waits: {
          items: [
            {
              waiting_pid: 11,
              blocking_pid: 0,
              table: "scans",
              lock_type: "transactionid",
              lock_mode: "ShareLock",
              waited_seconds: null,
            },
          ],
        },
      }),
    );
    renderPage();
    expect(await screen.findByTestId("admin-database-wait-row")).toHaveTextContent(
      "Prepared transaction",
    );
    expect(screen.getByTestId("admin-database-waits-prepared")).toHaveTextContent(
      "COMMIT PREPARED",
    );
  });

  it("blames track_activities, not another account, when tracking is off", async () => {
    respond(
      fixture({
        connections: {
          ...fixture().connections!,
          running: null,
          hidden: 4,
          activity_tracking: false,
        },
        long_transactions: {
          threshold_seconds: 30,
          items: null,
          hidden_open_transactions: 2,
          activity_tracking: false,
        },
      }),
    );
    renderPage();
    expect(await screen.findByTestId("admin-database-connection-running")).toHaveTextContent(
      "Not recorded",
    );
    expect(screen.getByTestId("admin-database-tracking-off")).toBeVisible();
    expect(screen.getByTestId("admin-database-long-tracking-off")).toHaveTextContent("2");
    expect(screen.queryByTestId("admin-database-long-empty")).toBeNull();
    expect(screen.queryByTestId("admin-database-long-hidden")).toBeNull();
    expect(screen.queryByTestId("admin-database-connections-hidden")).toBeNull();
    expect(document.body).not.toHaveTextContent("other accounts");
  });

  it("says not to end a backup, restore or migration", async () => {
    respond(fixture());
    renderPage();
    expect(await screen.findByTestId("admin-database-long-keep")).toHaveTextContent(
      /backup, a restore or a migration/,
    );
  });

  it("lets the keyboard reach each table's scroll area, by name", async () => {
    respond(
      fixture({
        long_transactions: {
          threshold_seconds: 30,
          hidden_open_transactions: 0,
          activity_tracking: true,
          items: [
            {
              pid: 1,
              state: "active",
              transaction_seconds: 40,
              statement_seconds: 40,
              wait_type: null,
              portal_account: true,
            },
          ],
        },
        lock_waits: {
          items: [
            {
              waiting_pid: 11,
              blocking_pid: 22,
              table: "scans",
              lock_type: "relation",
              lock_mode: "ShareLock",
              waited_seconds: 1,
            },
          ],
        },
        tables: {
          items: [
            {
              name: "scans",
              total_bytes: 1,
              index_bytes: 0,
              estimated_rows: 1,
              dead_rows: 0,
              last_autovacuum: null,
              last_analyze: null,
            },
          ],
        },
      }),
    );
    renderPage();
    await screen.findByTestId("admin-database-table-row");
    for (const name of ["Connections", "Long transactions", "Lock waits", "Largest tables"]) {
      expect(screen.getByRole("group", { name })).toHaveAttribute("tabindex", "0");
    }
  });
});
