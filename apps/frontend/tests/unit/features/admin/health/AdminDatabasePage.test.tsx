/**
 * AdminDatabasePage: what each kind of value looks like, and when nothing is
 * requested.
 */
import { focusManager, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import {
  AdminDatabasePage,
  formatDuration,
} from "@/features/admin/health/database/AdminDatabasePage";
import type { DatabaseDiagnostics } from "@/features/admin/health/database/api";
import { api } from "@/lib/api";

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
    long_transactions: { threshold_seconds: 30, items: [], hidden_open_transactions: 0 },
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
    expect(
      screen.getAllByTestId("admin-database-visibility-link")[0],
    ).toHaveAttribute("href", expect.stringContaining("disk-and-health#database-visibility"));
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
    expect(long).toHaveTextContent("1h 02m");
    expect(long).toHaveTextContent("Another account");
    const wait = screen.getByTestId("admin-database-wait-row");
    expect(wait).toHaveTextContent("scans");
    expect(wait).toHaveTextContent("transactionid / ShareLock");
    expect(wait).toHaveTextContent("1m 05s");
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

  it("formats durations", () => {
    expect(formatDuration(null)).toBe("-");
    expect(formatDuration(42)).toBe("42s");
    expect(formatDuration(185)).toBe("3m 05s");
  });
});
