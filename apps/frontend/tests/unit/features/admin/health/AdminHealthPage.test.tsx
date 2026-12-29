/**
 * AdminHealthPage — unit tests.
 *
 * Coverage targets:
 *   - Renders one card per component, locale-agnostic via data-component +
 *     data-status attributes.
 *   - Loading skeletons appear before the query resolves.
 *   - Page-level error alert when the query rejects.
 *   - Refresh button calls refetch (re-issues the query).
 *   - Optional `value` field renders below `detail`.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { AdminHealthPage } from "@/features/admin/health/AdminHealthPage";

const demoMode = vi.hoisted(() => ({ demoReadOnly: false }));

vi.mock("@/hooks/useDemoMode", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/useDemoMode")>()),
  useDemoMode: () => ({
    demoReadOnly: demoMode.demoReadOnly,
    demoSandboxScans: false,
    isResolving: false,
  }),
}));

vi.mock("@/features/admin/health/api/adminHealthApi", async () => {
  return {
    getAdminHealth: vi.fn(),
  };
});

// W6-#43e: AdminHealthPage now mounts the Trivy DB panel inside the same
// scroll container, so the page test needs to stub the new query too —
// otherwise the panel tries to make a real network call against the JSDOM
// environment.
vi.mock("@/features/admin/health/api/adminTrivyHealthApi", async () => {
  return {
    getAdminTrivyHealth: vi.fn().mockResolvedValue({
      last_update: null,
      next_refresh_at: null,
      vuln_count: null,
      db_version: null,
      db_size_bytes: null,
      refresh_interval_hours: 168,
      freshness: "unknown",
      cache_dir: "/root/.cache/trivy",
      repository: "ghcr.io/aquasecurity/trivy-db",
    }),
  };
});

vi.mock("@/features/admin/health/api/adminAnonymisationApi", async (importOriginal) => {
  const actual =
    await importOriginal<typeof import("@/features/admin/health/api/adminAnonymisationApi")>();
  return {
    ...actual,
    getAwaitingExecution: vi.fn().mockResolvedValue({ items: [], count: 0 }),
  };
});

import { getAwaitingExecution } from "@/features/admin/health/api/adminAnonymisationApi";
import {
  getAdminHealth,
  type HealthComponent,
  type SystemHealthOut,
} from "@/features/admin/health/api/adminHealthApi";

const mockedGet = vi.mocked(getAdminHealth);

function component(
  name: HealthComponent["name"],
  overrides: Partial<HealthComponent> = {},
): HealthComponent {
  return {
    name,
    status: overrides.status ?? "ok",
    detail: overrides.detail ?? null,
    detail_code: overrides.detail_code ?? null,
    detail_params: overrides.detail_params ?? null,
    value: overrides.value ?? null,
  };
}

function fixture(components: HealthComponent[]): SystemHealthOut {
  return { components, updated_at: "2026-05-08T00:00:00Z" };
}

function renderPage() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <AdminHealthPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("AdminHealthPage", () => {
  beforeEach(() => {
    mockedGet.mockReset();
  });

  it("links the PostgreSQL card, and only it, to the diagnostics page", async () => {
    mockedGet.mockResolvedValue(
      fixture([component("postgres"), component("redis")]),
    );
    renderPage();
    const link = await screen.findByTestId("admin-health-database-link");
    expect(link).toHaveAttribute("href", "/admin/health/database");
    expect(link.closest("[data-component]")).toHaveAttribute("data-component", "postgres");
    expect(screen.getAllByTestId("admin-health-database-link")).toHaveLength(1);
  });

  it("drops the diagnostics link in the static demo", async () => {
    vi.stubEnv("VITE_DEMO_DATA_BASE", "/demo-data");
    mockedGet.mockResolvedValue(fixture([component("postgres")]));
    renderPage();
    await screen.findByTestId("admin-health-card");
    expect(screen.queryByTestId("admin-health-database-link")).toBeNull();
    vi.unstubAllEnvs();
  });

  it("drops the diagnostics link in the read-only public demo", async () => {
    demoMode.demoReadOnly = true;
    mockedGet.mockResolvedValue(fixture([component("postgres")]));
    renderPage();
    await screen.findByTestId("admin-health-card");
    expect(screen.queryByTestId("admin-health-database-link")).toBeNull();
    demoMode.demoReadOnly = false;
  });

  it("offers the diagnostics file, except in the static demo", async () => {
    mockedGet.mockResolvedValue(fixture([component("postgres")]));
    const page = renderPage();
    expect(screen.getByTestId("admin-diagnostics-open")).toBeInTheDocument();
    page.unmount();

    vi.stubEnv("VITE_DEMO_DATA_BASE", "/demo-data");
    try {
      renderPage();
      await screen.findByTestId("admin-health-card");
      expect(screen.queryByTestId("admin-diagnostics-open")).toBeNull();
      expect(screen.getByTestId("admin-health-refresh")).toBeInTheDocument();
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("leaves the worker rows out of the static demo and says why", async () => {
    mockedGet.mockResolvedValue(
      fixture([
        component("postgres"),
        component("celery", { status: "degraded" }),
        component("worker_build", { status: "down" }),
        component("redis"),
      ]),
    );
    vi.stubEnv("VITE_DEMO_DATA_BASE", "/demo-data");
    try {
      renderPage();
      await screen.findAllByTestId("admin-health-card");
      expect(
        screen.getAllByTestId("admin-health-card").map((c) => c.dataset.component),
      ).toEqual(["postgres", "redis"]);
      expect(screen.getByTestId("admin-health-static-demo-note")).toHaveTextContent(
        /switched off/,
      );
    } finally {
      vi.unstubAllEnvs();
    }
  });

  it("keeps the worker rows, and no note, outside the static demo", async () => {
    mockedGet.mockResolvedValue(
      fixture([
        component("postgres"),
        component("celery", { status: "degraded" }),
        component("worker_build", { status: "down" }),
      ]),
    );
    renderPage();
    await screen.findAllByTestId("admin-health-card");
    expect(
      screen.getAllByTestId("admin-health-card").map((c) => c.dataset.component),
    ).toEqual(["worker_build", "celery", "postgres"]);
    expect(screen.queryByTestId("admin-health-static-demo-note")).toBeNull();
  });

  it("renders one card per backend component", async () => {
    mockedGet.mockResolvedValue(
      fixture([
        component("postgres"),
        component("redis"),
        component("celery", { status: "degraded" }),
        component("disk", { status: "down" }),
        component("active_scans", { value: 4 }),
        component("last_24h_errors", { value: 0 }),
      ]),
    );
    renderPage();
    await waitFor(() => {
      expect(screen.getAllByTestId("admin-health-card")).toHaveLength(6);
    });
    expect(
      document.querySelector('[data-component="celery"]')?.getAttribute(
        "data-status",
      ),
    ).toBe("degraded");
    expect(
      document.querySelector('[data-component="disk"]')?.getAttribute(
        "data-status",
      ),
    ).toBe("down");
  });

  it("shows what is wrong first and keeps the server's order within a status", async () => {
    mockedGet.mockResolvedValue(
      fixture([
        component("postgres"),
        component("beat", { status: "degraded" }),
        component("redis"),
        component("migrations", { status: "down" }),
        component("queues", { status: "degraded" }),
      ]),
    );
    renderPage();
    await waitFor(() => {
      expect(
        screen.getAllByTestId("admin-health-card").map((c) => c.dataset.component),
      ).toEqual(["migrations", "beat", "queues", "postgres", "redis"]);
    });
  });

  it("links a component to the screen where its cause is looked into", async () => {
    mockedGet.mockResolvedValue(
      fixture([
        component("beat"),
        component("backup"),
        component("audit_export"),
        component("queues"),
        component("migrations"),
      ]),
    );
    renderPage();
    await screen.findAllByTestId("admin-health-card");
    const href = (name: string) =>
      document
        .querySelector(`[data-component="${name}"] [data-testid="admin-health-link"]`)
        ?.getAttribute("href");
    expect(href("beat")).toBe("/admin/tasks");
    expect(href("backup")).toBe("/admin/backup");
    expect(href("audit_export")).toBe("/admin/tasks");
    expect(href("queues")).toBe("/admin/scans");
    expect(href("migrations")).toBeUndefined();
  });

  it("lists the four data feeds as rows of one summary box, not as tiles", async () => {
    mockedGet.mockResolvedValue(fixture([component("postgres")]));
    renderPage();
    const box = await screen.findByRole("region", { name: "Data feeds" });
    const rows = within(within(box).getByTestId("admin-health-feeds-rows"))
      .getAllByRole("listitem")
      .map((row) => row.getAttribute("data-testid"));
    expect(rows).toEqual(["admin-trivy-db-panel", "kev-feed-panel", "eol-panel", "malicious-panel"]);
    // Each feed is a row of the box: no card of its own, no box inside a box.
    for (const id of rows) {
      const row = screen.getByTestId(id!);
      expect(row.tagName).toBe("LI");
      expect(row.className).not.toMatch(/(^|\s)(border|shadow|rounded)/);
    }
  });

  it("renders skeletons while the query is loading", () => {
    mockedGet.mockReturnValue(new Promise(() => {}));
    renderPage();
    expect(screen.getAllByTestId("admin-health-card-skeleton")).toHaveLength(6);
  });

  it("renders the page-level error alert when the query fails", async () => {
    mockedGet.mockRejectedValue(new Error("boom"));
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-health-error")).toBeInTheDocument();
    });
  });

  it("renders the value row when the component carries one", async () => {
    mockedGet.mockResolvedValue(
      fixture([component("active_scans", { value: 4 })]),
    );
    renderPage();
    await waitFor(() => {
      expect(screen.getByTestId("admin-health-value")).toHaveTextContent("4");
    });
  });

  it("refresh button re-issues the query", async () => {
    mockedGet.mockResolvedValue(fixture([component("postgres")]));
    renderPage();
    await waitFor(() => {
      expect(mockedGet).toHaveBeenCalledTimes(1);
    });
    await userEvent.click(screen.getByTestId("admin-health-refresh"));
    await waitFor(() => {
      expect(mockedGet.mock.calls.length).toBeGreaterThanOrEqual(2);
    });
  });

  // G0-5 backlog - "No worker answered in time" used to sit untranslated in the
  // middle of an otherwise Korean page. The backend now names the states it
  // produces itself; these three cases are the whole contract.
  describe("detail line", () => {
    it("translates a named state instead of showing the backend's English", async () => {
      mockedGet.mockResolvedValue(
        fixture([
          component("celery", {
            status: "down",
            detail: "No worker answered in time",
            detail_code: "celery.no_reply",
            value: null,
          }),
        ]),
      );
      renderPage();
      await waitFor(() => {
        expect(screen.getByTestId("admin-health-detail")).toHaveTextContent(
          "No worker answered in time",
        );
      });
      expect(screen.getByTestId("admin-health-detail")).toHaveAttribute(
        "data-detail-code",
        "celery.no_reply",
      );
    });

    it.each([
      ["worker_build.missing_scans", "so source scans fail"],
      ["worker_build.missing", "Go reachability is not analyzed"],
      ["worker_build.no_report", "No scan worker has reported"],
    ])("says what a missing build worker means (%s)", async (code, text) => {
      mockedGet.mockResolvedValue(
        fixture([
          component("worker_build", { status: "down", detail: "raw", detail_code: code }),
        ]),
      );
      renderPage();
      await waitFor(() => {
        expect(screen.getByTestId("admin-health-detail")).toHaveTextContent(text);
      });
      expect(document.querySelector('[data-component="worker_build"]')).toHaveTextContent(
        "Build worker",
      );
    });

    it("interpolates the params a named state carries", async () => {
      mockedGet.mockResolvedValue(
        fixture([
          component("active_scans", {
            detail: "7 scan(s) queued or running",
            detail_code: "active_scans.count",
            detail_params: { count: 7 },
            value: 7,
          }),
        ]),
      );
      renderPage();
      await waitFor(() => {
        expect(screen.getByTestId("admin-health-detail")).toHaveTextContent(
          "7 scans queued or running",
        );
      });
    });

    it("reads singular at a count of one", async () => {
      mockedGet.mockResolvedValue(
        fixture([
          component("active_scans", {
            detail: "1 scan(s) queued or running",
            detail_code: "active_scans.count",
            detail_params: { count: 1 },
            value: 1,
          }),
        ]),
      );
      renderPage();
      await waitFor(() => {
        expect(screen.getByTestId("admin-health-detail")).toHaveTextContent(
          /^1 scan queued or running$/,
        );
      });
    });

    it("renders a probe exception verbatim — it has no code and must not be translated", async () => {
      mockedGet.mockResolvedValue(
        fixture([
          component("redis", {
            status: "down",
            detail: "ConnectionError: redis down",
          }),
        ]),
      );
      renderPage();
      await waitFor(() => {
        expect(screen.getByTestId("admin-health-detail")).toHaveTextContent(
          "ConnectionError: redis down",
        );
      });
      expect(screen.getByTestId("admin-health-detail")).not.toHaveAttribute(
        "data-detail-code",
      );
    });

    it("falls back to the English prose for a code this build does not know", async () => {
      // A backend deployed ahead of the frontend. Rendering the raw key would
      // be worse than rendering the sentence the backend already wrote.
      mockedGet.mockResolvedValue(
        fixture([
          component("celery", {
            status: "degraded",
            detail: "3 workers are draining",
            detail_code: "celery.draining_from_a_future_release",
          }),
        ]),
      );
      renderPage();
      await waitFor(() => {
        expect(screen.getByTestId("admin-health-detail")).toHaveTextContent(
          "3 workers are draining",
        );
      });
    });
  });

  describe("anonymisation queue", () => {
    afterEach(() => {
      vi.unstubAllEnvs();
    });

    it("asks for the queue on an installation", async () => {
      vi.mocked(getAwaitingExecution).mockClear();
      mockedGet.mockResolvedValue(fixture([component("postgres")]));
      renderPage();

      const panel = await screen.findByTestId("anonymisation-backlog-panel");
      await waitFor(() => expect(panel).toHaveAttribute("data-status", "clear"));
      expect(getAwaitingExecution).toHaveBeenCalled();
    });

    // The capture never stores the queue, so asking for it in the static
    // demo could only end in the panel's error state.
    it("explains the absence in the static demo without asking", async () => {
      vi.stubEnv("VITE_DEMO_DATA_BASE", "/demo-data");
      vi.mocked(getAwaitingExecution).mockClear();
      mockedGet.mockResolvedValue(fixture([component("postgres")]));
      renderPage();

      const panel = await screen.findByTestId("anonymisation-backlog-panel");
      expect(panel).toHaveAttribute("data-status", "static-demo");
      expect(panel).toHaveTextContent("The static demo leaves this queue out.");
      // Settled: the page's own query has answered and drawn its card.
      await waitFor(() => {
        expect(screen.getAllByTestId("admin-health-card")).toHaveLength(1);
      });
      expect(getAwaitingExecution).not.toHaveBeenCalled();
    });
  });
});
