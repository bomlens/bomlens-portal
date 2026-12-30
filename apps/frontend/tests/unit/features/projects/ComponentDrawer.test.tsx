/**
 * ComponentDrawer — unit tests (PR #10, extended W10-E).
 *
 * W10-E: the drawer now uses `useLocation` / `useNavigate` for the "Open in
 * full view" affordance, so renders are wrapped in `MemoryRouter`. Two new
 * cases cover the affordance:
 *   - hidden when no `projectId` is supplied (back-compat with historic call
 *     sites that don't have a project context)
 *   - visible + navigates to the dedicated page when both ids are present
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { ComponentDetailResponse } from "@/features/projects/api/projectDetailApi";
import { ComponentDrawer } from "@/features/projects/components/ComponentDrawer";
import { ProblemError } from "@/lib/problem";

vi.mock("@/features/projects/api/projectDetailApi", async () => {
  return {
    getProjectOverview: vi.fn(),
    listProjectComponents: vi.fn(),
    getComponent: vi.fn(),
  };
});

import { getComponent } from "@/features/projects/api/projectDetailApi";

const mockedGet = vi.mocked(getComponent);

function detail(
  overrides: Partial<ComponentDetailResponse> = {},
): ComponentDetailResponse {
  return {
    id: "00000000-0000-0000-0000-alpha0000000",
    component_id: "pkg-0000-0000-0000-000000000000",
    project_id: "proj-1",
    project_name: "Project One",
    scan_id: "scan-now",
    is_current_scan: true,
    scan_created_at: "2026-05-01T00:00:00Z",
    scan_release: null,
    name: "Alpha",
    version: "1.0.0",
    purl: "pkg:npm/alpha@1.0.0",
    license: "MIT",
    license_category: "allowed",
    severity_max: "low",
    vulnerabilities: [],
    obligations: [],
    raw_data: { source: "cdxgen" },
    created_at: "2026-05-01T00:00:00Z",
    updated_at: "2026-05-01T00:00:00Z",
    // W2 #31 — required wire fields. Default to graph-less ("—").
    depth: null,
    direct: false,
    dependency_scope: null,
    malicious_state: null,
    malicious_id: null,
    malicious_source: null,
    eol_state: null,
    eol_product: null,
    eol_cycle: null,
    eol_date: null,
    eol_source: null,
    currency_state: null,
    currency_latest: null,
    currency_latest_release_date: null,
    ...overrides,
  };
}

function renderDrawer(
  componentId: string | null,
  open = true,
  onOpenChange: (open: boolean) => void = () => {},
  options: {
    projectId?: string;
    scanId?: string;
    /** Optional sink that captures the current location for navigation assertions. */
    locationRef?: { current: ReturnType<typeof useLocation> | null };
  } = {},
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });

  function LocationProbe() {
    const loc = useLocation();
    if (options.locationRef) {
      options.locationRef.current = loc;
    }
    return null;
  }

  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={["/projects/proj-1?tab=components"]}>
        <Routes>
          <Route
            path="/projects/:id"
            element={
              <>
                <ComponentDrawer
                  open={open}
                  componentId={componentId}
                  onOpenChange={onOpenChange}
                  projectId={options.projectId}
                  scanId={options.scanId}
                />
                <LocationProbe />
              </>
            }
          />
          <Route
            path="/projects/:projectId/components/:componentId"
            element={<LocationProbe />}
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("ComponentDrawer", () => {
  beforeEach(() => {
    mockedGet.mockReset();
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders nothing when closed (no fetch)", () => {
    renderDrawer("alpha-id", false);
    expect(screen.queryByTestId("component-drawer")).not.toBeInTheDocument();
    expect(mockedGet).not.toHaveBeenCalled();
  });

  it("shows skeleton while the detail is loading", () => {
    mockedGet.mockReturnValue(new Promise(() => {})); // never resolves
    renderDrawer("alpha-id");
    expect(screen.getByTestId("component-drawer")).toBeInTheDocument();
    expect(screen.getByTestId("component-drawer-loading")).toBeInTheDocument();
  });

  it("renders the meta panel and an empty vulns list", async () => {
    mockedGet.mockResolvedValueOnce(detail());
    renderDrawer("alpha-id");
    await waitFor(() => {
      expect(screen.getByTestId("component-drawer-meta")).toBeInTheDocument();
    });
    expect(
      screen.getByTestId("component-drawer-vulns").textContent,
    ).toContain("No known vulnerabilities");
    expect(
      screen.getByTestId("component-drawer-purl").textContent,
    ).toContain("pkg:npm/alpha");
  });

  it("offers the purl for copying, named so the button is not just Copy", async () => {
    // A6 added this button and nothing guarded it: it could be deleted with
    // every test in this file and the component page's still passing, and no
    // visual, axe or e2e gate walks this drawer either.
    mockedGet.mockResolvedValueOnce(detail());
    renderDrawer("alpha-id");

    await waitFor(() => {
      expect(screen.getByTestId("component-drawer-meta")).toBeInTheDocument();
    });
    const copy = screen.getByTestId("component-drawer-copy-purl");
    expect(copy.getAttribute("aria-label")).toContain("package URL");
  });

  it("renders one item per vulnerability", async () => {
    mockedGet.mockResolvedValueOnce(
      detail({
        vulnerabilities: [
          {
            cve_id: "CVE-2024-1234",
            severity: "critical",
            cvss: 9.8,
            epss_score: 0.973,
            epss_percentile: 0.91,
            title: "RCE in alpha",
            description: "details",
            fixed_version: "1.0.1",
          },
          {
            cve_id: "GHSA-aaaa-bbbb-cccc",
            severity: "medium",
            cvss: 5.5,
            epss_score: null,
            epss_percentile: null,
            title: "Info leak",
            description: null,
            fixed_version: null,
          },
        ],
      }),
    );
    renderDrawer("alpha-id");
    await waitFor(() => {
      expect(screen.getAllByTestId("component-drawer-vuln")).toHaveLength(2);
    });
    expect(
      screen.getByText("CVE-2024-1234"),
    ).toBeInTheDocument();
    expect(screen.getByText("RCE in alpha")).toBeInTheDocument();
  });

  it("labels each CVE's severity rather than echoing the wire value", async () => {
    // This list assembled its own badge and printed `severity` verbatim, so a
    // Korean session read "critical" here while every other surface said 치명.
    mockedGet.mockResolvedValueOnce(
      detail({
        vulnerabilities: [
          {
            cve_id: "CVE-2024-1234",
            severity: "CRITICAL",
            cvss: 9.8,
            epss_score: 0.973,
            epss_percentile: 0.91,
            title: "RCE in alpha",
            description: "details",
            fixed_version: "1.0.1",
          },
        ],
      }),
    );
    renderDrawer("alpha-id");

    const badge = await screen.findByTestId("severity-badge-critical");
    // Mixed-case from the wire still resolves to the shared scale's label.
    expect(badge).toHaveTextContent("Critical");
    expect(badge).not.toHaveTextContent("CRITICAL");
  });

  it("renders the RFC 7807 detail in an alert on error", async () => {
    mockedGet.mockRejectedValueOnce(
      new ProblemError("not found", {
        status: 404,
        title: "NotFound",
        detail: "Component not in latest scan.",
        problem: null,
      }),
    );
    renderDrawer("alpha-id");
    await waitFor(() => {
      expect(screen.getByTestId("component-drawer-error")).toBeInTheDocument();
    });
    // The backend's English detail no longer reaches the screen; the class is
    // translated and the action names what failed.
    const text = screen.getByTestId("component-drawer-error").textContent ?? "";
    expect(text).toContain("Could not load component.");
    expect(text).toContain("That is no longer there.");
    expect(text).not.toContain("Component not in latest scan.");
  });

  // W2 #31 — Type/Usage meta rows.

  it("renders a Direct + Required pair on the meta panel", async () => {
    mockedGet.mockResolvedValueOnce(
      detail({ direct: true, depth: 1, dependency_scope: "required" }),
    );
    renderDrawer("alpha-id");
    const typeRow = await screen.findByTestId("component-drawer-dependency-type");
    const usageRow = await screen.findByTestId("component-drawer-usage");
    const typeBadge = typeRow.querySelector("[data-testid='dependency-type-badge']");
    const scopeBadge = usageRow.querySelector("[data-testid='dependency-scope-badge']");
    expect(typeBadge).toHaveAttribute("data-dependency-type", "direct");
    expect(typeBadge).toHaveAttribute("data-depth", "1");
    expect(scopeBadge).toHaveAttribute("data-dependency-scope", "required");
  });

  it("renders '—' badges when depth and scope are null", async () => {
    mockedGet.mockResolvedValueOnce(
      detail({ direct: false, depth: null, dependency_scope: null }),
    );
    renderDrawer("alpha-id");
    const typeRow = await screen.findByTestId("component-drawer-dependency-type");
    const usageRow = await screen.findByTestId("component-drawer-usage");
    expect(
      typeRow.querySelector("[data-dependency-type='unknown']"),
    ).toBeInTheDocument();
    expect(
      usageRow.querySelector("[data-dependency-scope='unknown']"),
    ).toBeInTheDocument();
  });

  const windowsOnly = {
    purl: "pkg:golang/golang.org/x/sys@v0.1.0",
    raw_data: {
      properties: [
        { name: "bomlens:go-build-platforms", value: "windows/amd64" },
      ],
    },
  };

  it("names the Go build platforms beside an excluded usage", async () => {
    mockedGet.mockResolvedValueOnce(
      detail({ ...windowsOnly, dependency_scope: "excluded" }),
    );
    renderDrawer("alpha-id");
    const row = await screen.findByTestId("component-drawer-usage");
    expect(row).toContainElement(
      screen.getByTestId("component-drawer-build-platforms"),
    );
    expect(
      screen.getByTestId("component-drawer-build-platforms"),
    ).toHaveTextContent("Built for: windows/amd64");
  });

  it("names no platforms while the usage is not excluded", async () => {
    // What the server answers with DEPENDENCY_SCOPE_EXCLUDED_ENABLED off.
    mockedGet.mockResolvedValueOnce(
      detail({ ...windowsOnly, dependency_scope: null }),
    );
    renderDrawer("alpha-id");
    await screen.findByTestId("component-drawer-usage");
    expect(
      screen.queryByTestId("component-drawer-build-platforms"),
    ).not.toBeInTheDocument();
  });

  it("names no platforms for a component that is not a Go module", async () => {
    mockedGet.mockResolvedValueOnce(
      detail({
        ...windowsOnly,
        purl: "pkg:npm/alpha@1.0.0",
        dependency_scope: "excluded",
      }),
    );
    renderDrawer("alpha-id");
    await screen.findByTestId("component-drawer-usage");
    expect(
      screen.queryByTestId("component-drawer-build-platforms"),
    ).not.toBeInTheDocument();
  });

  it("takes the first value that is not blank", async () => {
    const name = "bomlens:go-build-platforms";
    mockedGet.mockResolvedValueOnce(
      detail({
        purl: windowsOnly.purl,
        dependency_scope: "excluded",
        raw_data: {
          properties: [
            { name, value: "  " },
            { name, value: "darwin/arm64" },
            { name, value: "windows/amd64" },
          ],
        },
      }),
    );
    renderDrawer("alpha-id");
    expect(
      await screen.findByTestId("component-drawer-build-platforms"),
    ).toHaveTextContent("Built for: darwin/arm64");
  });

  it.each([
    ["no properties", {}],
    ["properties that are not a list", { properties: 5 }],
    ["another property", { properties: [null, { name: "other", value: "y" }] }],
    [
      "a value that is not text",
      { properties: [{ name: "bomlens:go-build-platforms", value: 3 }] },
    ],
  ])("names no platforms for %s", async (_label, raw_data) => {
    mockedGet.mockResolvedValueOnce(
      detail({
        purl: windowsOnly.purl,
        raw_data,
        dependency_scope: "excluded",
      }),
    );
    renderDrawer("alpha-id");
    await screen.findByTestId("component-drawer-usage");
    expect(
      screen.queryByTestId("component-drawer-build-platforms"),
    ).not.toBeInTheDocument();
  });

  it("toggles the raw_data accordion on demand", async () => {
    mockedGet.mockResolvedValueOnce(detail());
    renderDrawer("alpha-id");
    await waitFor(() => {
      expect(screen.getByTestId("component-drawer-raw")).toBeInTheDocument();
    });
    expect(
      screen.queryByTestId("component-drawer-raw-json"),
    ).not.toBeInTheDocument();
    await userEvent.click(screen.getByTestId("component-drawer-raw-toggle"));
    expect(
      screen.getByTestId("component-drawer-raw-json"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("component-drawer-raw-json").textContent,
    ).toContain("cdxgen");
  });

  // ─── W10-E — drawer → page bi-directional affordance ──────────────────

  it("'Open in full view' button is hidden when no projectId prop is supplied", async () => {
    // Historic call sites that don't pass `projectId` should keep working
    // without surfacing a dead affordance (the destination URL can't be built
    // without it).
    mockedGet.mockResolvedValueOnce(detail());
    renderDrawer("alpha-id");
    await waitFor(() => {
      expect(screen.getByTestId("component-drawer-meta")).toBeInTheDocument();
    });
    expect(
      screen.queryByTestId("component-drawer-open-full"),
    ).not.toBeInTheDocument();
  });

  it("'Open in full view' button renders with EN label + aria-label when projectId is supplied", async () => {
    mockedGet.mockResolvedValueOnce(detail());
    renderDrawer("alpha-id", true, () => {}, { projectId: "proj-1" });
    const button = await screen.findByTestId("component-drawer-open-full");
    expect(button.textContent).toContain("Open in full view");
    expect(button.getAttribute("aria-label")).toBe("Open in full view");
  });

  it("clicking 'Open in full view' closes drawer + navigates to the detail page with location.state.from set", async () => {
    mockedGet.mockResolvedValueOnce(detail());
    const onOpenChange = vi.fn();
    const locationRef: { current: ReturnType<typeof useLocation> | null } = {
      current: null,
    };

    renderDrawer("alpha-id", true, onOpenChange, {
      projectId: "proj-1",
      locationRef,
    });

    const button = await screen.findByTestId("component-drawer-open-full");
    await userEvent.click(button);

    // The drawer asks the parent to close itself first — preserves the
    // existing behavior that clearing `?drawer=` is the parent's job.
    expect(onOpenChange).toHaveBeenCalledWith(false);

    // Then the router lands on the dedicated detail page.
    expect(locationRef.current?.pathname).toBe(
      "/projects/proj-1/components/alpha-id",
    );
    // And `state.from` carries the *originating* drawer URL (full query
    // string included) so the page's back-link returns to the same list.
    expect(locationRef.current?.state).toEqual({
      from: "/projects/proj-1?tab=components",
    });
  });

  it("'Open in full view' is hidden until the component id is known", async () => {
    // Guard: a drawer mounted with `componentId={null}` (e.g. transient state
    // while the URL flips) must not surface the button — the destination URL
    // would be incomplete.
    renderDrawer(null, true, () => {}, { projectId: "proj-1" });
    expect(
      screen.queryByTestId("component-drawer-open-full"),
    ).not.toBeInTheDocument();
  });

  it("reads and opens the project and snapshot it was given", async () => {
    mockedGet.mockResolvedValueOnce(detail());
    const locationRef: { current: ReturnType<typeof useLocation> | null } = {
      current: null,
    };
    renderDrawer("alpha-id", true, () => {}, {
      projectId: "proj-1",
      scanId: "scan-old",
      locationRef,
    });
    const button = await screen.findByTestId("component-drawer-open-full");
    expect(mockedGet).toHaveBeenCalledWith("alpha-id", {
      projectId: "proj-1",
      scanId: "scan-old",
    });
    await screen.findByTestId("component-drawer-meta");

    await userEvent.click(button);
    expect(locationRef.current?.search).toBe("?scan=scan-old");
  });

  it("says so when only an older scan of the project holds the component", async () => {
    mockedGet.mockResolvedValueOnce(
      detail({ is_current_scan: false, scan_release: "v1.2.3" }),
    );
    renderDrawer("alpha-id", true, () => {}, { projectId: "proj-1" });
    expect(await screen.findByTestId("snapshot-banner")).toHaveTextContent(
      "v1.2.3",
    );
  });

  it("leaves the notice to the list when a snapshot is pinned", async () => {
    mockedGet.mockResolvedValueOnce(detail({ is_current_scan: false }));
    renderDrawer("alpha-id", true, () => {}, {
      projectId: "proj-1",
      scanId: "scan-old",
    });
    await screen.findByTestId("component-drawer-meta");
    expect(screen.queryByTestId("snapshot-banner")).not.toBeInTheDocument();
  });

  it("shows no notice for the current scan", async () => {
    mockedGet.mockResolvedValueOnce(detail());
    renderDrawer("alpha-id", true, () => {}, { projectId: "proj-1" });
    await screen.findByTestId("component-drawer-meta");
    expect(screen.queryByTestId("snapshot-banner")).not.toBeInTheDocument();
  });
});
