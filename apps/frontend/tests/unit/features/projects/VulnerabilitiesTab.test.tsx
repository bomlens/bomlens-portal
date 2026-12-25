/**
 * VulnerabilitiesTab — unit tests (PR #11).
 *
 * Validates loading skeleton, empty state, error state, and that filter +
 * sort changes hit the wire layer with the right params at offset 0.
 *
 * We mock the wire layer so the component renders without a backend, and
 * stub `react-virtuoso` with a plain renderer so all rows mount in jsdom.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import type React from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type {
  VulnerabilityListItem,
  VulnerabilityListResponse,
} from "@/features/projects/api/vulnerabilitiesApi";
import {
  getVulnColumnsCatalog,
  VulnerabilitiesTab,
} from "@/features/projects/components/VulnerabilitiesTab";
import {
  VULN_COLUMN_WIDTH_PX,
  VULN_DEFAULT_HIDDEN_COLUMNS,
  vulnTrackMinWidth,
} from "@/features/projects/lib/vulnColumnLayout";
import { projectOverviewKey } from "@/features/projects/api/useProjectOverview";
import type { TriageRole } from "@/features/projects/lib/vulnerabilityTransitions";
import enProjectDetail from "@/locales/en/project_detail.json";
import { ProblemError } from "@/lib/problem";

vi.mock("@/features/projects/api/vulnerabilitiesApi", async () => {
  return {
    listProjectVulnerabilities: vi.fn(),
    listUpgradeClusters: vi.fn(),
    getVulnerabilityFinding: vi.fn(),
    updateVulnerabilityStatus: vi.fn(),
    bulkTransitionVulnerabilities: vi.fn(),
    extractAllowedTo: vi.fn(() => null),
    isConflictError: vi.fn(() => false),
    BULK_TRANSITION_MAX: 200,
    // X1 — the toolbar's SLA filter options + the tab's URL parser consume
    // the vocabulary mirror; the mock must re-export it (contract-tested
    // against the backend in tests/unit/contracts/catalogMirrors.test.ts).
    SLA_STATUS_VALUES: ["overdue", "imminent", "ok"],
    VULN_SEGMENT_VALUES: ["fix_available", "no_fix", "kev", "critical_high"],
  };
});

vi.mock("@/features/projects/api/vulnReportApi", async () => {
  return {
    fetchVulnerabilityReportPdf: vi.fn(),
  };
});

/** PRIORITY_STORAGE_ENABLED as the deployment would report it. */
const priority = vi.hoisted(() => ({ on: false }));
vi.mock("@/features/priority/usePriorityEnabled", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/priority/usePriorityEnabled")>()),
  usePriorityEnabled: () => priority.on,
  usePriorityAnswered: () => true,
  usePriorityAnsweredOff: () => !priority.on,
}));

vi.mock("react-virtuoso", () => ({
  Virtuoso: <T,>({
    data,
    itemContent,
  }: {
    data: T[];
    itemContent: (index: number, item: T) => React.ReactNode;
  }) => (
    <div data-testid="virtuoso-stub">
      {data.map((item, idx) => (
        <div key={idx}>{itemContent(idx, item)}</div>
      ))}
    </div>
  ),
}));

import { fetchVulnerabilityReportPdf } from "@/features/projects/api/vulnReportApi";
import {
  bulkTransitionVulnerabilities,
  getVulnerabilityFinding,
  listProjectVulnerabilities,
  listUpgradeClusters,
  type UpgradeClusterListResponse,
} from "@/features/projects/api/vulnerabilitiesApi";

const mockedList = vi.mocked(listProjectVulnerabilities);
const mockedClusters = vi.mocked(listUpgradeClusters);
const mockedGet = vi.mocked(getVulnerabilityFinding);
const mockedReport = vi.mocked(fetchVulnerabilityReportPdf);
const mockedBulk = vi.mocked(bulkTransitionVulnerabilities);

function vuln(
  cveId: string,
  overrides: Partial<VulnerabilityListItem> = {},
): VulnerabilityListItem {
  return {
    id: overrides.id ?? `00000000-0000-0000-0000-${cveId.padEnd(12, "0").slice(0, 12)}`,
    cve_id: cveId,
    severity: "high",
    cvss_score: 7.5,
    epss_score: 0.42,
    epss_percentile: 0.7,
    kev: false,
    kev_due_date: null,
    summary: `summary for ${cveId}`,
    status: "new",
    analysis_source: null,
    reachable: null,
    reachability_source: null,
    reachability_analyzed_at: null,
    affected_component_count: 1,
    affected_component_name: null,
    affected_component_version: null,
    affected_component_license: null,
    affected_component_license_category: null,
    component_license_category: "unknown",
    discovered_at: "2026-05-01T00:00:00Z",
    first_detected_at: "2026-05-01T00:00:00Z",
    sla_due_date: "2026-05-31T00:00:00Z",
    sla_status: "ok",
    assignee_user_id: null,
    assignee_is_active: null,
    due_on: null,
    effective_due_date: null,
    due_source: null,
    ticket_url: null,
    ticket_key: null,
    updated_at: "2026-05-01T00:00:00Z",
    ...overrides,
  };
}

function listResponse(
  items: VulnerabilityListItem[],
  total = items.length,
  offset = 0,
  limit = 100,
): VulnerabilityListResponse {
  return { items, total, limit, offset };
}

function renderTab(
  initialEntries: string[] = ["/projects/proj-1"],
  projectName: string | null = "My Project",
  projectRole?: TriageRole,
) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  if (projectRole !== undefined) {
    // The tab reads the group-level role from the overview query. Seed it and
    // keep it fresh so no refetch replaces it.
    const key = projectOverviewKey("proj-1");
    client.setQueryDefaults(key, { staleTime: Infinity });
    client.setQueryData(key, {
      current_user_role: projectRole,
      recent_scans: [],
    });
  }
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={initialEntries}>
        <VulnerabilitiesTab projectId="proj-1" projectName={projectName} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/**
 * The reachability, SLA, EPSS and VEX-suppressed filters are mounted on demand
 * from "+ Add filter". Mount one the way a user does, unless it is already up.
 */
async function mountFilter(optionId: string, testId: string) {
  if (screen.queryByTestId(testId)) return screen.getByTestId(testId);
  await userEvent.click(
    screen.getByTestId("vulnerabilities-more-filters-trigger"),
  );
  await userEvent.click(
    await screen.findByTestId(
      `vulnerabilities-more-filters-trigger-option-${optionId}`,
    ),
  );
  return screen.findByTestId(testId);
}

/**
 * Store every catalog column as visible, as a user who turned them all on in
 * the Columns menu would have. A fresh user no longer sees Title, Owner and
 * Discovered (VULN_DEFAULT_HIDDEN_COLUMNS).
 */
function showAllColumns() {
  window.localStorage.setItem(
    "column-visibility:vulnerabilities",
    JSON.stringify(getVulnColumnsCatalog((key) => key).map((c) => c.id)),
  );
}

describe("VulnerabilitiesTab", () => {
  beforeEach(() => {
    mockedList.mockReset();
    mockedClusters.mockReset();
    mockedGet.mockReset();
    mockedReport.mockReset();
    priority.on = false;
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  it("renders skeleton while loading", () => {
    mockedList.mockReturnValue(new Promise(() => {}));
    renderTab();
    expect(screen.getByTestId("vulnerabilities-loading")).toBeInTheDocument();
  });

  it("renders the empty state when no findings match", async () => {
    mockedList.mockResolvedValueOnce(listResponse([]));
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerabilities-empty")).toBeInTheDocument();
    });
  });

  it("renders rows once data arrives and exposes summary counts", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { severity: "critical" }),
        vuln("CVE-2024-2222", { severity: "high" }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    const summary = screen.getByTestId("vulnerabilities-summary");
    expect(summary).toHaveAttribute("data-loaded", "2");
    expect(summary).toHaveAttribute("data-total", "2");
  });

  it("counts only the rows on screen when the VEX filter narrows client-side", async () => {
    // The band read the server's total while the rows were filtered here, so
    // it could say 1,240 above four visible rows.
    mockedList.mockResolvedValue(
      listResponse(
        [
          vuln("CVE-2024-1111", { id: "a", analysis_source: "vex_import" }),
          vuln("CVE-2024-2222", { id: "b", analysis_source: null }),
          vuln("CVE-2024-3333", { id: "c", analysis_source: null }),
        ],
        1240,
      ),
    );

    renderTab(["/projects/proj-1?vex_suppressed=1"]);

    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    const summary = screen.getByTestId("vulnerabilities-summary");
    expect(summary).toHaveAttribute("data-loaded", "1");
    expect(summary).toHaveAttribute("data-total", "1");
    expect(summary.textContent).not.toContain("1240");
  });

  it("renders the RFC 7807 detail in an alert on error", async () => {
    mockedList.mockRejectedValueOnce(
      new ProblemError("not allowed", {
        status: 403,
        title: "Forbidden",
        detail: "Custom 7807 detail surfaces here.",
        problem: null,
      }),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerabilities-error")).toBeInTheDocument();
    });
    const text = screen.getByTestId("vulnerabilities-error").textContent ?? "";
    expect(text).toContain("Could not load vulnerabilities.");
    expect(text).toContain("You do not have permission to do this.");
    expect(text).not.toContain("Custom 7807 detail");
  });

  it("debounces the search input then refetches with the new query", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(mockedList).toHaveBeenCalledWith(
      "proj-1",
      expect.objectContaining({ search: undefined }),
    );

    const search = screen.getByTestId("vulnerabilities-search");
    await userEvent.type(search, "CVE");
    expect(mockedList).toHaveBeenCalledTimes(1);

    await act(async () => {
      await vi.advanceTimersByTimeAsync(350);
    });

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ search: "CVE" }),
      );
    });
  });

  // DA-3: every filter in force shows as a removable chip under the bar,
  // a deep-linked one included.
  it("hydrating ?severity=critical surfaces a removable chip and forwards the wire filter", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?severity=critical"]);
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(mockedList).toHaveBeenCalledWith(
      "proj-1",
      expect.objectContaining({ severity: ["critical"], offset: 0 }),
    );
    const chip = await screen.findByTestId(
      "vulnerabilities-filter-bar-applied-chip-severity-critical",
    );
    expect(chip).toHaveTextContent("Severity: Critical");

    mockedList.mockClear();
    await userEvent.click(
      screen.getByTestId(
        "vulnerabilities-filter-bar-applied-remove-severity-critical",
      ),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ severity: undefined }),
      );
    });
  });

  it("changing the status filter triggers a fresh query at offset 0", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    // Open the MultiSelect dropdown, then toggle the "analyzing" checkbox row.
    await userEvent.click(screen.getByTestId("vulnerabilities-status-filter"));
    const analyzing = await waitFor(() => {
      const option = screen
        .getAllByTestId("vulnerabilities-status-filter-option")
        .find((el) => el.getAttribute("data-value") === "analyzing");
      if (!option) throw new Error("analyzing option not mounted");
      return option;
    });
    await userEvent.click(analyzing);

    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ status: ["analyzing"], offset: 0 }),
      );
    });
  });

  // W4-B #19 — sort / order are now on the column headers (SortableColumnHeader
  // primitive). The toolbar no longer hosts <select> drops.
  it("clicking the CVSS column header triggers a query with sort=cvss", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(screen.queryByTestId("vulnerabilities-sort")).not.toBeInTheDocument();

    mockedList.mockClear();
    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-cvss"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "cvss" }),
      );
    });
  });

  it("clicking a header cycles asc → desc on the second click", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });

    mockedList.mockClear();
    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-cvss"),
    );
    await waitFor(() => {
      expect(
        screen
          .getByTestId("vulnerabilities-sort-header-cvss")
          .getAttribute("data-sort-order"),
      ).toBe("asc");
    });
    mockedList.mockClear();
    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-cvss"),
    );
    await waitFor(() => {
      expect(
        screen
          .getByTestId("vulnerabilities-sort-header-cvss")
          .getAttribute("data-sort-order"),
      ).toBe("desc");
    });
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "cvss", order: "desc" }),
      );
    });
  });

  it("hydrates filter state from the URL on first render (CSV)", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab([
      "/projects/proj-1?severity=critical,high&status=new,analyzing&sort=cvss&order=asc",
    ]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({
          severity: ["critical", "high"],
          status: ["new", "analyzing"],
          sort: "cvss",
          order: "asc",
        }),
      );
    });
  });

  it("clicking a row sets ?vuln=<finding_id> in the URL and opens the drawer", async () => {
    const item = vuln("CVE-2024-1111", {
      id: "00000000-0000-0000-0000-1111aaaa1111",
    });
    mockedList.mockResolvedValueOnce(listResponse([item]));
    mockedGet.mockReturnValue(new Promise(() => {})); // never resolves
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-row")).toBeInTheDocument();
    });
    // W2 #33b — the row container is now a <div>; the openable button is the
    // inner `vulnerability-row-open` element (split from the checkbox cell).
    await userEvent.click(screen.getByTestId("vulnerability-row-open"));
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-drawer")).toBeInTheDocument();
    });
  });

  // ─── v2.1 A3 — VEX provenance marker + "suppressed via VEX" filter ─────

  it("shows a VEX marker on a row whose status came from a VEX import", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { analysis_source: "vex_import" }),
        vuln("CVE-2024-2222", { analysis_source: "manual" }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );
    // Exactly one row carries the VEX marker.
    expect(
      screen.getAllByTestId("vulnerability-row-vex-marker"),
    ).toHaveLength(1);
  });

  it("the 'VEX-suppressed only' filter narrows the page to vex_import rows", async () => {
    const user = userEvent.setup();
    mockedList.mockResolvedValue(
      listResponse([
        vuln("CVE-2024-1111", {
          id: "00000000-0000-0000-0000-1111aaaa1111",
          analysis_source: "vex_import",
        }),
        vuln("CVE-2024-2222", {
          id: "00000000-0000-0000-0000-2222bbbb2222",
          analysis_source: "manual",
        }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );

    await user.click(
      await mountFilter("vex_suppressed", "vulnerabilities-vex-suppressed-filter"),
    );

    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1),
    );
    expect(
      screen.getByTestId("vulnerability-row").getAttribute("data-cve-id"),
    ).toBe("CVE-2024-1111");
  });

  it("blocks the CSV export while the VEX filter is narrowing rows here (B5)", async () => {
    // That filter runs in the browser over already-fetched rows, so the file
    // would carry findings the screen is hiding. The promise of the export is
    // that the file is the screen; where it cannot be, refusing beats
    // shipping a file that misdescribes itself once it reaches a ticket.
    const user = userEvent.setup();
    mockedList.mockResolvedValue(
      listResponse([
        vuln("CVE-2024-1111", { analysis_source: "vex_import" }),
        vuln("CVE-2024-2222", { analysis_source: "manual" }),
      ]),
    );
    renderTab();
    const exportButton = await screen.findByTestId("vulnerabilities-export-csv");
    expect(exportButton).not.toHaveAttribute("aria-disabled");

    await user.click(
      await mountFilter("vex_suppressed", "vulnerabilities-vex-suppressed-filter"),
    );

    await waitFor(() =>
      expect(
        screen.getByTestId("vulnerabilities-export-csv"),
      ).toHaveAttribute("aria-disabled", "true"),
    );
  });

  it("hydrates the VEX-suppressed filter from ?vex_suppressed=1", async () => {
    mockedList.mockResolvedValue(
      listResponse([
        vuln("CVE-2024-1111", { analysis_source: "vex_import" }),
        vuln("CVE-2024-2222", { analysis_source: "manual" }),
      ]),
    );
    renderTab(["/projects/proj-1?vex_suppressed=1"]);
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1),
    );
    expect(
      (
        screen.getByTestId(
          "vulnerabilities-vex-suppressed-filter",
        ) as HTMLInputElement
      ).checked,
    ).toBe(true);
  });

  it("exposes the VEX export buttons + (gated) import trigger in the toolbar", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    const trigger = await screen.findByTestId("vex-menu-trigger");
    await userEvent.setup().click(trigger);
    expect(await screen.findByTestId("vex-export-openvex")).toBeInTheDocument();
    expect(screen.getByTestId("vex-export-cyclonedx")).toBeInTheDocument();
    // Default project role is developer (overview unresolved) → import gated.
    expect(screen.getByTestId("vex-import-open")).toHaveAttribute(
      "aria-disabled",
      "true",
    );
  });

  // PDF Download moved to the Reports tab (user-test follow-up
  // 2026-05-27). The toolbar no longer hosts the button — the Reports
  // tab's vuln-pdf card does. The four previous Download-PDF tests are
  // replaced by this single negation; the download flow itself is now
  // covered by Reports-tab tests.
  it("no longer renders the Download PDF button in the toolbar", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerabilities-tab")).toBeInTheDocument();
    });
    expect(screen.queryByTestId("vuln-download-pdf")).not.toBeInTheDocument();
  });

  // ----- EPSS first-class surface (v2.1) -----------------------------------

  it("renders the EPSS score as a one-decimal percentage in the row", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { epss_score: 0.973, epss_percentile: 0.91 }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-row-epss")).toBeInTheDocument();
    });
    const cell = screen.getByTestId("vulnerability-row-epss");
    expect(cell.textContent).toBe("97.3%");
    // Percentile is folded into the tooltip ("Top 9%"), not a second column.
    expect(cell.getAttribute("title")).toContain("Top 9%");
  });

  it("renders an em-dash for a finding with no EPSS score", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-2222", { epss_score: null, epss_percentile: null }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-row-epss")).toBeInTheDocument();
    });
    const cell = screen.getByTestId("vulnerability-row-epss");
    expect(cell.textContent).toBe("—");
    expect(cell).toHaveAttribute("data-epss-empty", "true");
  });

  it("clicking the EPSS column header requests sort=epss from the wire", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-epss"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "epss" }),
      );
    });
  });

  it("typing an EPSS threshold forwards min_epss at offset 0", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.type(
      await mountFilter("epss", "vulnerabilities-min-epss"),
      "0.5",
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ min_epss: 0.5, offset: 0 }),
      );
    });
  });

  it("clears the EPSS threshold and drops min_epss from the query", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?min_epss=0.5"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ min_epss: 0.5 }),
      );
    });
    mockedList.mockClear();

    await userEvent.click(
      screen.getByTestId("vulnerabilities-min-epss-clear"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ min_epss: undefined }),
      );
    });
  });

  it("hydrates the EPSS threshold from the URL on first render", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?min_epss=0.8&sort=epss&order=asc"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({
          min_epss: 0.8,
          sort: "epss",
          order: "asc",
        }),
      );
    });
  });

  // ----- CISA KEV signal + priority sort ------------------------------------

  it("renders a KEV badge only on catalog-listed (kev=true) rows", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { kev: true, kev_due_date: "2026-07-15" }),
        vuln("CVE-2024-2222", { kev: false }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );
    // Exactly one row carries the KEV badge, and it pairs the color with the
    // literal "KEV" text label (color is never the only signal).
    const badges = screen.getAllByTestId("kev-badge");
    expect(badges).toHaveLength(1);
    expect(badges[0].textContent).toContain("KEV");
    expect(badges[0].getAttribute("title")).toContain("2026-07-15");
    // The CVE cell exposes the flag as a data hook for the e2e harness.
    const cells = screen.getAllByTestId("vulnerability-row-cve");
    expect(cells.map((c) => c.getAttribute("data-kev"))).toEqual([
      "true",
      "false",
    ]);
  });

  it("defaults to sort=priority (KEV → severity → EPSS) on the wire", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "priority", order: "desc" }),
      );
    });
    // The toolbar select reflects the default.
    expect(
      (
        screen.getByTestId(
          "vulnerabilities-sort-select",
        ) as HTMLSelectElement
      ).value,
    ).toBe("priority");
  });

  it("picking a key from the toolbar sort select forwards it at offset 0", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.selectOptions(
      screen.getByTestId("vulnerabilities-sort-select"),
      "severity",
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "severity", order: "desc", offset: 0 }),
      );
    });

    // Returning to Priority restores the default composite ranking.
    mockedList.mockClear();
    await userEvent.selectOptions(
      screen.getByTestId("vulnerabilities-sort-select"),
      "priority",
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "priority" }),
      );
    });
  });

  it("hydrates an explicit ?sort=priority URL without wedging (fallback intact)", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?sort=bogus"]);
    // Invalid sort tokens fall back to the priority default.
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "priority" }),
      );
    });
  });

  // ----- Reachability surface (v2.3 r2) -----------------------------------

  it("renders a Reachable badge on a reachable row and omits the badge for not-analyzed", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", {
          reachable: true,
          reachability_source: "govulncheck",
        }),
        vuln("CVE-2024-2222", { reachable: null }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );
    // The reachable row carries the loud badge; the not-analyzed row omits it
    // (compact mode renders nothing for null).
    expect(
      screen.getByTestId("reachability-badge-reachable"),
    ).toBeInTheDocument();
    expect(
      screen.queryByTestId("reachability-badge-unknown"),
    ).not.toBeInTheDocument();
  });

  it("renders a 'Not reachable' badge for a proven-unreachable row", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-3333", {
          reachable: false,
          reachability_source: "govulncheck",
        }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(
        screen.getByTestId("reachability-badge-unreachable"),
      ).toBeInTheDocument(),
    );
    expect(
      screen.getByTestId("reachability-badge-unreachable").textContent,
    ).toContain("Not reachable");
  });

  it("selecting the reachable filter forwards ?reachable=true at offset 0", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.selectOptions(
      await mountFilter("reachable", "vulnerabilities-reachable-filter"),
      "true",
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ reachable: "true", offset: 0 }),
      );
    });
  });

  it("resetting the reachable filter to 'any' drops reachable from the query", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?reachable=false"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ reachable: "false" }),
      );
    });
    mockedList.mockClear();

    await userEvent.selectOptions(
      screen.getByTestId("vulnerabilities-reachable-filter"),
      "",
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ reachable: undefined }),
      );
    });
  });

  it("clicking the reachability column header requests sort=reachable from the wire", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111", { reachable: true })]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-reachable"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "reachable" }),
      );
    });
  });

  it("hydrates the reachable filter from the URL on first render", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?reachable=unknown"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ reachable: "unknown" }),
      );
    });
    expect(
      (
        screen.getByTestId(
          "vulnerabilities-reachable-filter",
        ) as HTMLSelectElement
      ).value,
    ).toBe("unknown");
  });

  it("ignores an out-of-range reachable URL value (no wire param)", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?reachable=bogus"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ reachable: undefined }),
      );
    });
  });

  // ----- SLA / aging surface (X1) -----------------------------------------

  it("renders the SLA due cell: badge + date for SLA rows, em-dash for no-SLA rows", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", {
          severity: "critical",
          sla_status: "overdue",
    assignee_user_id: null,
    assignee_is_active: null,
    due_on: null,
    effective_due_date: null,
    due_source: null,
    ticket_url: null,
    ticket_key: null,
          sla_due_date: "2026-05-08T00:00:00Z",
        }),
        vuln("CVE-2024-2222", {
          severity: "info",
          sla_status: null,
    assignee_user_id: null,
    assignee_is_active: null,
    due_on: null,
    effective_due_date: null,
    due_source: null,
    ticket_url: null,
    ticket_key: null,
          sla_due_date: null,
        }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );
    const cells = screen.getAllByTestId("vulnerability-row-sla");
    expect(cells).toHaveLength(2);
    // SLA row: server state verbatim + the due DATE inline (the column IS
    // the deadline). Color is paired with the literal state label.
    expect(cells[0]).toHaveAttribute("data-sla-status", "overdue");
    const badge = within(cells[0]).getByTestId("sla-badge");
    expect(badge.textContent).toContain("Overdue");
    expect(
      within(cells[0]).getByTestId("sla-badge-due-date").textContent,
    ).toContain("2026-05-08");
    // No-SLA row (info severity): em-dash placeholder, no badge.
    expect(cells[1]).toHaveAttribute("data-sla-status", "none");
    expect(within(cells[1]).queryByTestId("sla-badge")).not.toBeInTheDocument();
    expect(cells[1].textContent).toContain("—");
  });

  it("shows a person's date on a row without an SLA, without the SLA badge (unit 3-01)", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-3333", {
          sla_status: null,
          sla_due_date: null,
          effective_due_date: null,
          due_source: null,
          due_on: "2026-12-01",
          manual_due_on: "2026-12-01",
        }),
        vuln("CVE-2024-4444", {
          sla_status: null,
          sla_due_date: null,
          due_on: null,
          manual_due_on: null,
        }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );
    const [withDate, without] = screen.getAllByTestId("vulnerability-row-sla");
    expect(withDate).toHaveAttribute("data-sla-status", "none");
    expect(within(withDate).queryByTestId("sla-badge")).not.toBeInTheDocument();
    const person = within(withDate).getByTestId("person-due-date");
    expect(person).toHaveAttribute("data-person-due-on", "2026-12-01");
    expect(person).toHaveTextContent("2026-12-01");
    expect(person).toHaveTextContent("Set by a person, not an SLA");
    expect(withDate.textContent).not.toContain("\u2014");
    expect(within(without).queryByTestId("person-due-date")).not.toBeInTheDocument();
    expect(without.textContent).toContain("\u2014");
  });

  it("marks a row whose person's verdict differs, that came back, or whose deadline a person set (stage 2b)", async () => {
    mockedList.mockResolvedValue(
      listResponse([
        vuln("CVE-2026-0001", {
          status: "fixed",
          verdict_status: "exploitable",
          verdict_cut_over: true,
          resolved_at: "2026-05-02T00:00:00Z",
          reopened_count: 2,
          due_source: "manual",
        }),
        // Same values on a gate not cut over: nothing to mark.
        vuln("CVE-2026-0002", {
          status: "fixed",
          verdict_status: "exploitable",
          verdict_cut_over: false,
          reopened_count: 0,
        }),
      ]),
    );
    renderTab();
    await waitFor(() =>
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2),
    );
    const [first, second] = screen.getAllByTestId("vulnerability-row");
    const verdict = within(first).getByTestId("vulnerability-row-person-verdict");
    expect(verdict).toHaveAttribute("data-verdict", "exploitable");
    expect(verdict).toHaveAttribute("title", "Person's verdict: Exploitable");
    expect(within(first).getByTestId("vulnerability-row-reopened")).toHaveAttribute(
      "data-reopened-count",
      "2",
    );
    expect(within(first).getByTestId("sla-badge")).toHaveAttribute("data-due-source", "manual");
    expect(within(first).getByTestId("sla-badge-manual").textContent).toContain(
      "Deadline set by a person",
    );
    expect(within(second).queryByTestId("vulnerability-row-person-verdict")).toBeNull();
    expect(within(second).queryByTestId("vulnerability-row-reopened")).toBeNull();
    expect(within(second).queryByTestId("sla-badge-manual")).toBeNull();
  });

  it("selecting the SLA filter forwards ?sla=overdue at offset 0", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.selectOptions(
      await mountFilter("sla", "vulnerabilities-sla-filter"),
      "overdue",
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sla: "overdue", offset: 0 }),
      );
    });
  });

  it("hydrates the SLA filter from the URL on first render", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?sla=imminent"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sla: "imminent" }),
      );
    });
    expect(
      (
        screen.getByTestId(
          "vulnerabilities-sla-filter",
        ) as HTMLSelectElement
      ).value,
    ).toBe("imminent");
  });

  it("ignores an out-of-range sla URL value (no wire param)", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?sla=bogus"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sla: undefined }),
      );
    });
  });

  it("picking 'SLA due' in the sort select requests sort=sla_due ASC (urgent first)", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.selectOptions(
      screen.getByTestId("vulnerabilities-sort-select"),
      "sla_due",
    );
    await waitFor(() => {
      // Unlike every other key (natural desc), sla_due's "most urgent first"
      // is ASC: the soonest / most-overdue due date is the smallest value.
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "sla_due", order: "asc", offset: 0 }),
      );
    });
  });

  it("clicking the SLA due column header requests sort=sla_due from the wire", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-sla-due"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "sla_due" }),
      );
    });
  });

  // ----- License risk axis (W2 #33) ---------------------------------------
  // User-test follow-up (2026-05-27): the row-level License column was
  // dropped — the drawer still carries SPDX + category, and the
  // `?license_category=` filter / chip flow continues to work. Single
  // negation test below; the License chip + filter tests further down keep
  // covering the URL-state flow.

  it("no longer renders a License column / cell on each row", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerabilities-header")).toBeInTheDocument();
    });
    expect(
      screen.getByTestId("vulnerabilities-header").textContent,
    ).not.toContain("License");
    expect(screen.queryByTestId("vuln-row-license")).not.toBeInTheDocument();
  });

  // -----------------------------------------------------------------
  // Follow-up to W4-B — Component@Version + License SPDX wired into the
  // list row from the BE schema bump (affected_component_{name,version,
  // license,license_category}).
  // -----------------------------------------------------------------

  it("renders Component@Version in the new Component column", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", {
          affected_component_name: "lodash",
          affected_component_version: "4.17.20",
        }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerability-row-component"),
      ).toBeInTheDocument();
    });
    const cell = screen.getByTestId("vulnerability-row-component");
    expect(cell.textContent).toContain("lodash@4.17.20");
    expect(cell.getAttribute("data-component-name")).toBe("lodash");
    expect(cell.getAttribute("data-component-version")).toBe("4.17.20");
    // count == 1 → no "+N-1" suffix badge.
    expect(
      screen.queryByTestId("vulnerability-row-component-more"),
    ).not.toBeInTheDocument();
  });

  it("appends a +N-1 suffix when the CVE touches additional cvs", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-2222", {
          affected_component_name: "axios",
          affected_component_version: "0.21.1",
          affected_component_count: 3,
        }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerability-row-component-more"),
      ).toBeInTheDocument();
    });
    const cell = screen.getByTestId("vulnerability-row-component");
    expect(cell.getAttribute("data-affected-count")).toBe("3");
    expect(
      screen.getByTestId("vulnerability-row-component-more").textContent,
    ).toBe("+2");
  });

  it("renders the dash placeholder when the pinned cv is unknown", async () => {
    // Legacy / CASCADE-deleted rows can leave name+version null. The cell
    // must render the localized em-dash, never the bare string "null@null".
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-3333", {
          affected_component_name: null,
          affected_component_version: null,
        }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerability-row-component"),
      ).toBeInTheDocument();
    });
    const cell = screen.getByTestId("vulnerability-row-component");
    expect(cell.textContent).not.toContain("null");
    expect(cell.getAttribute("data-component-name")).toBe("");
    expect(cell.getAttribute("data-component-version")).toBe("");
  });

  // (License-cell tests removed — the column was dropped from the row in the
  // user-test follow-up. The drawer still surfaces SPDX + category; the
  // `?license_category=` filter and its applied chip are covered below.)

  // A deep-linked licence filter mounts its dropdown and shows as a chip.
  it("hydrating ?license_category=forbidden surfaces a removable chip", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?license_category=forbidden"]);
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(mockedList).toHaveBeenCalledWith(
      "proj-1",
      expect.objectContaining({
        license_category: ["forbidden"],
        offset: 0,
      }),
    );
    expect(
      await screen.findByTestId(
        "vulnerabilities-filter-bar-applied-chip-license_category-forbidden",
      ),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("vulnerabilities-license-category-facet"),
    ).toBeInTheDocument();
  });

  it("hydrates the license filter from ?license_category=forbidden,allowed", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?license_category=forbidden,allowed"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({
          license_category: ["forbidden", "allowed"],
        }),
      );
    });
  });

  // ─── W2 #33b — bulk-transition selection + action bar ─────────────────

  it("does not render the bulk action bar until a row is selected", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(
      screen.queryByTestId("vulnerabilities-bulk-action-bar"),
    ).not.toBeInTheDocument();
  });

  it("toggling a row checkbox surfaces the action bar with the selected count", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111"),
        vuln("CVE-2024-2222"),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    const checkboxes = screen.getAllByTestId("vulnerability-row-checkbox");
    await userEvent.click(checkboxes[0]);
    expect(
      screen.getByTestId("vulnerabilities-bulk-action-bar"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("vulnerabilities-bulk-selected-count").textContent,
    ).toContain("1");
    await userEvent.click(checkboxes[1]);
    expect(
      screen.getByTestId("vulnerabilities-bulk-selected-count").textContent,
    ).toContain("2");
  });

  it("checking the header select-all selects every row on the current page", async () => {
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111"),
        vuln("CVE-2024-2222"),
        vuln("CVE-2024-3333"),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(3);
    });
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));
    expect(
      screen.getByTestId("vulnerabilities-bulk-selected-count").textContent,
    ).toContain("3");
    // Re-clicking the header select-all clears the selection.
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));
    expect(
      screen.queryByTestId("vulnerabilities-bulk-action-bar"),
    ).not.toBeInTheDocument();
  });

  it("apply posts the selected ids + target status and shows succeeded/failed counts", async () => {
    // Not `Once`: the bulk mutation invalidates the list, and an infinite
    // query refetches every loaded page rather than the one that was showing.
    mockedList.mockResolvedValue(
      listResponse([
        vuln("CVE-2024-1111", { id: "row-aaaa" }),
        vuln("CVE-2024-2222", { id: "row-bbbb" }),
      ]),
    );
    mockedBulk.mockResolvedValueOnce({
      target_status: "analyzing",
      total: 2,
      succeeded: 1,
      failed: 1,
      results: [
        {
          finding_id: "row-aaaa",
          success: true,
          status_code: 200,
          error: null,
          detail: null,
          allowed_to: null,
        },
        {
          finding_id: "row-bbbb",
          success: false,
          status_code: 422,
          error: "invalid_transition",
          detail: "finding is already in status 'analyzing'",
          allowed_to: null,
        },
      ],
    });
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));
    // Choose the target status from the inline dropdown.
    await userEvent.selectOptions(
      screen.getByTestId("vulnerabilities-bulk-target-select"),
      "analyzing",
    );
    await userEvent.click(screen.getByTestId("vulnerabilities-bulk-apply"));
    await waitFor(() => {
      expect(mockedBulk).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({
          finding_ids: ["row-aaaa", "row-bbbb"],
          target_status: "analyzing",
        }),
      );
    });
    // Result alert reports the per-row outcome counts.
    await waitFor(() => {
      expect(screen.getByTestId("vulnerabilities-bulk-result")).toHaveAttribute(
        "data-succeeded",
        "1",
      );
    });
    expect(screen.getByTestId("vulnerabilities-bulk-result")).toHaveAttribute(
      "data-failed",
      "1",
    );
    // Per-row failure preview surfaces the detail.
    const failure = screen.getByTestId(
      "vulnerabilities-bulk-result-failure",
    );
    expect(failure.textContent).toContain("already in status");
  });

  // (License-column row test removed — the column was dropped from the row
  // in the user-test follow-up.)

  it("does not render an applied filter row when no filter is active", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    // The bar itself is there, so the absence below is the chip row's.
    expect(screen.getByTestId("vulnerabilities-filter-bar")).toBeInTheDocument();
    expect(
      screen.queryByTestId("vulnerabilities-filter-bar-applied"),
    ).not.toBeInTheDocument();
  });

  it("changing a filter clears the selection", async () => {
    mockedList.mockResolvedValue(
      listResponse([
        vuln("CVE-2024-1111"),
        vuln("CVE-2024-2222"),
      ]),
    );
    renderTab(["/projects/proj-1?severity=high"]);
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));
    expect(
      screen.getByTestId("vulnerabilities-bulk-action-bar"),
    ).toBeInTheDocument();

    // Removing a filter from the applied chips changes the row set, which
    // drops the selection.
    await userEvent.click(
      screen.getByTestId("vulnerabilities-filter-bar-applied-remove-severity-high"),
    );
    await waitFor(() => {
      expect(
        screen.queryByTestId("vulnerabilities-bulk-action-bar"),
      ).not.toBeInTheDocument();
    });
  });

  // -------------------------------------------------------------------------
  // W9 #52 — "+ Add filter" dropdown + ColumnsPicker integration. The dropdown
  // mounts an inline MultiSelect for facets that were previously chip-only;
  // the columns picker toggles per-column visibility on the table.
  // -------------------------------------------------------------------------

  it("the Severity dropdown is always in the bar and filters the list", async () => {
    window.localStorage.clear();
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-9999")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-row")).toBeInTheDocument();
    });
    // Labelled by a visible label, not only an aria-label.
    expect(screen.getByLabelText("Severity")).toBe(
      screen.getByTestId("vulnerabilities-severity-filter"),
    );
    mockedList.mockClear();
    await userEvent.click(screen.getByTestId("vulnerabilities-severity-filter"));
    const options = await screen.findAllByTestId(
      "vulnerabilities-severity-filter-option",
    );
    const critical = options.find(
      (o) => o.getAttribute("data-value") === "critical",
    );
    await userEvent.click(critical!);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ severity: ["critical"], offset: 0 }),
      );
    });
  });

  // -------------------------------------------------------------------------
  // DA-3: segment strip, KEV deadline filter, labelled dropdowns, row actions
  // -------------------------------------------------------------------------

  it("draws the segment strip with the counts the list returns", async () => {
    mockedList.mockResolvedValue({
      ...listResponse([vuln("CVE-2024-1111")]),
      segment_counts: {
        all: 4,
        fix_available: 2,
        no_fix: 2,
        kev: 0,
        critical_high: 3,
      },
    });
    renderTab();
    const fix = await screen.findByTestId("vulnerabilities-segment-fix_available");
    await waitFor(() => expect(fix).toHaveAttribute("data-count", "2"));
    expect(screen.getByTestId("vulnerabilities-segment-all")).toHaveAttribute(
      "aria-pressed",
      "true",
    );
    // A zero opens nothing, so it cannot be chosen.
    expect(screen.getByTestId("vulnerabilities-segment-kev")).toBeDisabled();

    mockedList.mockClear();
    await userEvent.click(fix);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ segment: "fix_available", offset: 0 }),
      );
    });
    expect(fix).toHaveAttribute("aria-pressed", "true");

    mockedList.mockClear();
    await userEvent.click(screen.getByTestId("vulnerabilities-segment-all"));
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ segment: undefined }),
      );
    });
  });

  it("hydrates ?segment= and drops a token the server does not know", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?segment=critical_high"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ segment: "critical_high" }),
      );
    });

    mockedList.mockClear();
    renderTab(["/projects/proj-1?segment=everything"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ segment: undefined }),
      );
    });
  });

  it("opens the KEV deadline rows from ?kev_due=1 and lets the chip clear them", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?kev_due=1"]);
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ kev_due: true, offset: 0 }),
      );
    });
    const chip = await screen.findByTestId(
      "vulnerabilities-filter-bar-applied-chip-kev_due",
    );
    expect(chip).toHaveTextContent("KEV deadline");

    mockedList.mockClear();
    await userEvent.click(
      screen.getByTestId("vulnerabilities-filter-bar-applied-remove-kev_due"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ kev_due: undefined }),
      );
    });
    expect(
      screen.queryByTestId("vulnerabilities-filter-bar-applied-chip-kev_due"),
    ).not.toBeInTheDocument();
  });

  it("leaves the segment counts out while the VEX filter narrows in the browser", async () => {
    mockedList.mockResolvedValue({
      ...listResponse([vuln("CVE-2024-1111")]),
      segment_counts: { all: 1, fix_available: 1, no_fix: 0, kev: 0, critical_high: 1 },
    });
    renderTab(["/projects/proj-1?vex_suppressed=1"]);
    const all = await screen.findByTestId("vulnerabilities-segment-all");
    expect(all).not.toHaveAttribute("data-count");
  });

  it("gives every dropdown in the bar a visible label", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    const { container } = renderTab([
      "/projects/proj-1?reachable=true&sla=ok&assignee=me&license_category=allowed",
    ]);
    await screen.findByTestId("vulnerability-row");
    for (const id of [
      "vulnerabilities-status-filter",
      "vulnerabilities-severity-filter",
      "vulnerabilities-sort-select",
      "vulnerabilities-reachable-filter",
      "vulnerabilities-sla-filter",
      "vulnerabilities-assignee-filter",
      "vulnerabilities-license-category-filter",
    ]) {
      const label = container.querySelector(`label[for="${id}"]`);
      expect(label, `${id} has no <label for>`).not.toBeNull();
      expect(label?.textContent?.trim().length).toBeGreaterThan(0);
    }
  });

  it("clear all removes every applied filter at once", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1?severity=high&status=new&kev_due=1"]);
    await screen.findByTestId("vulnerabilities-filter-bar-applied");
    mockedList.mockClear();
    await userEvent.click(
      screen.getByTestId("vulnerabilities-filter-bar-applied-clear"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({
          severity: undefined,
          status: undefined,
          kev_due: undefined,
        }),
      );
    });
    expect(
      screen.queryByTestId("vulnerabilities-filter-bar-applied"),
    ).not.toBeInTheDocument();
  });

  it("puts a light copy action in each row that does not open the drawer", async () => {
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-1111")]));
    renderTab();
    const copy = await screen.findByTestId("vulnerability-row-copy-cve");
    expect(copy.closest("[data-row-actions]")).not.toBeNull();
    await userEvent.click(copy);
    expect(mockedGet).not.toHaveBeenCalled();
  });

  it("hiding the EPSS column via the ColumnsPicker drops the EPSS cell", async () => {
    window.localStorage.clear();
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-8888")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-row")).toBeInTheDocument();
    });
    // EPSS cell is rendered by default.
    expect(
      screen.getByTestId("vulnerability-row-epss"),
    ).toBeInTheDocument();

    await userEvent.click(
      screen.getByTestId("vulnerabilities-filter-bar-view-trigger"),
    );
    const epssOption = await waitFor(() =>
      screen.getByTestId("vulnerabilities-filter-bar-view-column-epss"),
    );
    await userEvent.click(epssOption);

    await waitFor(() => {
      expect(
        screen.queryByTestId("vulnerability-row-epss"),
      ).not.toBeInTheDocument();
    });
    // The required CVE-id cell is still present (header carries cve_id).
    expect(screen.getByTestId("vulnerability-row")).toBeInTheDocument();
  });

  // -------------------------------------------------------------------------
  // M-27 — Title (source: summary) + Discovered (source: discovered_at)
  // columns. Both are ColumnsPicker-toggleable; fresh users (no stored
  // visibility) do not see them, so these tests turn them on first.
  // -------------------------------------------------------------------------

  it("renders Title and Discovered cells once they are turned on", async () => {
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", {
          summary: "Prototype pollution in lodash before 4.17.21",
        }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getByTestId("vulnerability-row")).toBeInTheDocument();
    });

    const title = screen.getByTestId("vulnerability-row-title");
    expect(title.textContent).toBe(
      "Prototype pollution in lodash before 4.17.21",
    );
    // Long summaries truncate — the full text rides on the title tooltip.
    expect(title.getAttribute("title")).toBe(
      "Prototype pollution in lodash before 4.17.21",
    );

    const discovered = screen.getByTestId("vulnerability-row-discovered");
    expect(discovered.getAttribute("data-discovered-at")).toBe(
      "2026-05-01T00:00:00Z",
    );
    // Relative formatting (formatRelativeToNow) — never the raw ISO string.
    expect(discovered.textContent).not.toContain("2026-05-01T");
    expect(discovered.textContent?.length).toBeGreaterThan(0);
    // Header cells are mounted too.
    expect(
      screen.getByTestId("vulnerabilities-header-cell-title"),
    ).toBeInTheDocument();
    expect(
      screen.getByTestId("vulnerabilities-header-cell-discovered"),
    ).toBeInTheDocument();
  });

  it("renders an em-dash Title placeholder when the summary is null", async () => {
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValueOnce(
      listResponse([vuln("CVE-2024-2222", { summary: null })]),
    );
    renderTab();
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerability-row-title"),
      ).toBeInTheDocument();
    });
    const title = screen.getByTestId("vulnerability-row-title");
    expect(title.textContent).toBe("—");
    expect(title.getAttribute("title")).toBeNull();
  });

  it("hiding the Title column via the ColumnsPicker drops the Title cell", async () => {
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-3333")]));
    renderTab();
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerability-row-title"),
      ).toBeInTheDocument();
    });

    await userEvent.click(
      screen.getByTestId("vulnerabilities-filter-bar-view-trigger"),
    );
    const titleOption = await waitFor(() =>
      screen.getByTestId("vulnerabilities-filter-bar-view-column-title"),
    );
    await userEvent.click(titleOption);

    await waitFor(() => {
      expect(
        screen.queryByTestId("vulnerability-row-title"),
      ).not.toBeInTheDocument();
    });
    expect(
      screen.queryByTestId("vulnerabilities-header-cell-title"),
    ).not.toBeInTheDocument();
  });

  it("clicking the Discovered column header requests sort=discovered_at", async () => {
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValue(listResponse([vuln("CVE-2024-4444")]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    mockedList.mockClear();

    await userEvent.click(
      screen.getByTestId("vulnerabilities-sort-header-discovered"),
    );
    await waitFor(() => {
      expect(mockedList).toHaveBeenCalledWith(
        "proj-1",
        expect.objectContaining({ sort: "discovered_at" }),
      );
    });
  });

  // -------------------------------------------------------------------------
  // M-28 — mixed-selection bulk transition gating. The bar intersects
  // STATUS_TRANSITIONS across the selected rows' current statuses; matrix-
  // illegal targets are hidden from the dropdown and an empty intersection
  // disables Apply with an explanatory tooltip.
  // -------------------------------------------------------------------------

  it("disables Apply with a tooltip when a mixed selection has no common target", async () => {
    window.localStorage.clear();
    // new → {analyzing, suppressed}; analyzing → {exploitable, …, suppressed}.
    // Intersection = {suppressed}, which the default developer role cannot
    // pick → empty legal set.
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { id: "row-aaaa", status: "new" }),
        vuln("CVE-2024-2222", { id: "row-bbbb", status: "analyzing" }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));

    const gate = screen.getByTestId("vulnerabilities-bulk-apply-gate");
    expect(gate.getAttribute("data-no-common-target")).toBe("true");
    expect(gate.getAttribute("title")).toContain(
      "no status they can all transition to",
    );
    expect(screen.getByTestId("vulnerabilities-bulk-apply")).toBeDisabled();

    // Only the placeholder option remains — no pickable target at all.
    const select = screen.getByTestId(
      "vulnerabilities-bulk-target-select",
    ) as HTMLSelectElement;
    expect(select).toBeDisabled();
    expect(within(select).getAllByRole("option")).toHaveLength(1);
  });

  it("offers only the transition intersection for a mixed-but-compatible selection", async () => {
    window.localStorage.clear();
    // new → {analyzing, suppressed}; suppressed → {analyzing}.
    // Intersection = {analyzing} — the only option besides the placeholder.
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { id: "row-aaaa", status: "new" }),
        vuln("CVE-2024-2222", { id: "row-bbbb", status: "suppressed" }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));

    const select = screen.getByTestId(
      "vulnerabilities-bulk-target-select",
    ) as HTMLSelectElement;
    const options = within(select).getAllByRole("option");
    expect(options.map((o) => (o as HTMLOptionElement).value)).toEqual([
      "",
      "analyzing",
    ]);
    expect(
      screen
        .getByTestId("vulnerabilities-bulk-apply-gate")
        .getAttribute("data-no-common-target"),
    ).toBe("false");

    await userEvent.selectOptions(select, "analyzing");
    expect(
      screen.getByTestId("vulnerabilities-bulk-apply"),
    ).not.toBeDisabled();
  });

  it("keeps the existing flow for a homogeneous selection (Apply enabled)", async () => {
    window.localStorage.clear();
    mockedList.mockResolvedValueOnce(
      listResponse([
        vuln("CVE-2024-1111", { id: "row-aaaa", status: "new" }),
        vuln("CVE-2024-2222", { id: "row-bbbb", status: "new" }),
      ]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    await userEvent.click(screen.getByTestId("vulnerabilities-select-all"));

    const select = screen.getByTestId(
      "vulnerabilities-bulk-target-select",
    ) as HTMLSelectElement;
    // new → {analyzing, suppressed}; suppressed is role-gated away for the
    // default developer role, leaving analyzing.
    const options = within(select).getAllByRole("option");
    expect(options.map((o) => (o as HTMLOptionElement).value)).toEqual([
      "",
      "analyzing",
    ]);
    await userEvent.selectOptions(select, "analyzing");
    expect(
      screen.getByTestId("vulnerabilities-bulk-apply"),
    ).not.toBeDisabled();
  });

  // The server refuses SCA finding changes from a viewer of the finding's
  // group (403), so the selection that feeds the bulk bar follows the same
  // group-level role as the drawer's transition buttons.
  it("disables row and page selection for a viewer of the group", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1"], "My Project", "viewer");
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(screen.getByTestId("vulnerability-row-checkbox")).toBeDisabled();
    expect(screen.getByTestId("vulnerabilities-select-all")).toBeDisabled();
    expect(
      screen.getByTestId("vulnerability-row-checkbox-cell"),
    ).toHaveAttribute("title", enProjectDetail.vulnerabilities.viewer_gated);
    await userEvent.click(screen.getByTestId("vulnerability-row-checkbox"));
    expect(
      screen.queryByTestId("vulnerabilities-bulk-action-bar"),
    ).not.toBeInTheDocument();
  });

  it("keeps selection enabled for a developer of the group", async () => {
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1111")]));
    renderTab(["/projects/proj-1"], "My Project", "developer");
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    const checkbox = screen.getByTestId("vulnerability-row-checkbox");
    expect(checkbox).not.toBeDisabled();
    expect(
      screen.getByTestId("vulnerability-row-checkbox-cell"),
    ).not.toHaveAttribute("title");
    await userEvent.click(checkbox);
    expect(
      screen.getByTestId("vulnerabilities-bulk-action-bar"),
    ).toBeInTheDocument();
  });

  // ─── W9-#53 "Group by upgrade" ──────────────────────────────────────────
  function clusterResponse(): UpgradeClusterListResponse {
    return {
      scan_id: "scan-1",
      total_findings: 3,
      total_clusters: 3,
      truncated: false,
      clusters: [
        {
          component_version_id: "cv-1",
          component_name: "lodash",
          component_purl: "pkg:npm/lodash",
          current_version: "4.17.20",
          recommended_version: "4.17.21",
          reason: "ok",
          direct: true,
          max_severity: "critical",
          max_epss: 0.9,
          finding_count: 3,
          findings: [
            {
              finding_id: "finding-xyz",
              cve_id: "CVE-2024-7777",
              severity: "critical",
              status: "new",
              epss_score: 0.9,
              kev: false,
              fixed_version: "4.17.21",
            },
          ],
        },
      ],
    };
  }

  it("switching to 'By upgrade' fetches clusters and hides the flat controls", async () => {
    mockedList.mockResolvedValue(
      listResponse([vuln("CVE-2024-1111", { severity: "high" })]),
    );
    mockedClusters.mockResolvedValueOnce(clusterResponse());
    renderTab();
    // Flat mode first: the sort select (flat-only) is present.
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(
      screen.getByTestId("vulnerabilities-sort-select"),
    ).toBeInTheDocument();

    await userEvent.click(screen.getByTestId("vulnerabilities-group-by-upgrade"));

    // The clusters query fired and the grouped summary + card render.
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerabilities-upgrade-list"),
      ).toBeInTheDocument();
    });
    expect(mockedClusters).toHaveBeenCalledWith("proj-1", {
      scanId: undefined,
    });
    expect(
      screen.getByTestId("vulnerabilities-upgrade-summary"),
    ).toHaveAttribute("data-findings", "3");
    // Flat-only controls are gone in upgrade mode.
    expect(
      screen.queryByTestId("vulnerabilities-sort-select"),
    ).not.toBeInTheDocument();
    expect(
      screen.queryByTestId("vulnerability-row"),
    ).not.toBeInTheDocument();
  });

  it("clicking a finding inside a cluster opens the shared drawer (URL ?vuln=)", async () => {
    mockedList.mockResolvedValue(listResponse([]));
    mockedClusters.mockResolvedValueOnce(clusterResponse());
    // The drawer's detail fetch — resolve so the drawer body doesn't throw.
    mockedGet.mockResolvedValue({
      id: "finding-xyz",
      project_id: "proj-1",
      scan_id: "scan-1",
      cve_id: "CVE-2024-7777",
      severity: "critical",
      cvss_score: null,
      cvss_vector: null,
      epss_score: 0.9,
      epss_percentile: 0.99,
      summary: null,
      details: null,
      references: [],
      matching_provenance: null,
      published_at: null,
      status: "new",
      analysis_state: null,
      analysis_justification: null,
      analysis_source: null,
      vex_origin: null,
      analyst_user_id: null,
      analyzed_at: null,
      reachable: null,
      reachability_source: null,
      reachability_analyzed_at: null,
      affected_components: [],
      status_history: [],
      upgrade_recommendation: null,
      first_detected_at: "2026-05-01T00:00:00Z",
      sla_due_date: "2026-05-08T00:00:00Z",
      sla_status: "overdue",
    assignee_user_id: null,
    assignee_is_active: null,
    due_on: null,
    effective_due_date: null,
    due_source: null,
    ticket_url: null,
    ticket_key: null,
    ticket_status: null,
    ticket_resolved: null,
    ticket_checked_at: null,
    ticket_check_error: null,
    manual_due_ignored: false,
      created_at: "2026-05-01T00:00:00Z",
      updated_at: "2026-05-01T00:00:00Z",
    });

    renderTab();
    await userEvent.click(screen.getByTestId("vulnerabilities-group-by-upgrade"));
    await waitFor(() => {
      expect(
        screen.getByTestId("vulnerability-upgrade-cluster-header"),
      ).toBeInTheDocument();
    });
    // Expand the cluster, then click the finding row.
    await userEvent.click(
      screen.getByTestId("vulnerability-upgrade-cluster-header"),
    );
    await userEvent.click(screen.getByTestId("vulnerability-upgrade-finding"));

    // The shared drawer opens keyed by finding_id — its detail fetch fires.
    await waitFor(() => {
      expect(mockedGet).toHaveBeenCalledWith("finding-xyz");
    });
  });

  it("renders the same number of header columns and row cells for every catalog column (#397)", async () => {
    priority.on = true;
    // Regression guard: PR #391 added an "assignee" entry to the column
    // catalog and the row, but not the header, so the header rendered one
    // fewer cell than a row. `tests/e2e/tableColumnAlignment.spec.ts`
    // caught it only on the nightly schedule. This test imports the same
    // catalog the component renders from (no separate hand-maintained id
    // list) so a future column that lands in the catalog + row but not the
    // header fails here, in the PR gate, instead of 24 hours later.
    //
    // Every column is turned on: the maximal case.
    window.localStorage.clear();
    showAllColumns();
    const catalog = getVulnColumnsCatalog((key) => key);

    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-9999", { reachable: true })]));
    renderTab();

    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });

    const header = screen.getByTestId("vulnerabilities-header");
    const row = screen.getByTestId("vulnerability-row");

    const headerColumnCount =
      within(header).getAllByRole("columnheader").length;
    const rowCellCount = within(row).getAllByRole("cell").length;

    // +1 for the leading select checkbox column, which sits outside the
    // catalog but is present in both the header and every row.
    const expectedCount = catalog.length + 1;

    expect(headerColumnCount).toBe(expectedCount);
    expect(rowCellCount).toBe(expectedCount);
    expect(headerColumnCount).toBe(rowCellCount);
  });

  // -------------------------------------------------------------------------
  // Fit at 1440 px. With every column on, the track needed 1636 px against a
  // 1184 px pane, so SLA due was cut at the right edge. A fresh user now
  // starts without Title, Owner and Discovered, and the track floor follows
  // the columns that are showing instead of a fixed 1740 px.
  // -------------------------------------------------------------------------

  it("starts a fresh user without Title, Owner and Discovered, and fits the pane", async () => {
    window.localStorage.clear();
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1212", { reachable: true })]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    for (const id of VULN_DEFAULT_HIDDEN_COLUMNS) {
      expect(VULN_COLUMN_WIDTH_PX[id]).toBeDefined();
    }
    expect(screen.queryByTestId("vulnerability-row-title")).not.toBeInTheDocument();
    expect(screen.queryByTestId("vulnerability-row-assignee")).not.toBeInTheDocument();
    expect(screen.queryByTestId("vulnerability-row-discovered")).not.toBeInTheDocument();
    expect(screen.getByTestId("vulnerability-row-sla")).toBeInTheDocument();
    expect(
      screen.getByTestId("vulnerabilities-header-cell-status"),
    ).toBeInTheDocument();
    // 1184 px is the pane at 1440 px with the 256 px sidebar open.
    const track = screen.getByTestId("vulnerabilities-track");
    expect(track.style.minWidth).toBe("1168px");
    expect(parseInt(track.style.minWidth, 10)).toBeLessThanOrEqual(1184);
  });

  it("respects a stored column selection and widens the track for it", async () => {
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1313", { reachable: true })]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    expect(screen.getByTestId("vulnerability-row-title")).toBeInTheDocument();
    expect(screen.getByTestId("vulnerability-row-assignee")).toBeInTheDocument();
    expect(screen.getByTestId("vulnerability-row-discovered")).toBeInTheDocument();
    expect(screen.getByTestId("vulnerabilities-track").style.minWidth).toBe(
      "1668px",
    );
  });

  it("declares each column at the width the track floor counts", async () => {
    priority.on = true;
    // jsdom does no layout, so read the Tailwind width class off every
    // header cell and row cell and hold it against VULN_COLUMN_WIDTH_PX. The
    // e2e alignment spec measures the same thing in a browser, but only on
    // the nightly run.
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1414", { reachable: true })]));
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(1);
    });
    const declared = (el: HTMLElement): number => {
      const floor = /(?:^|\s)min-w-\[(\d+)px\]/.exec(el.className);
      if (floor) return Number(floor[1]);
      const fixed = /(?:^|\s)w-(\d+)(?:\s|$)/.exec(el.className);
      if (!fixed) throw new Error(`no width class on: ${el.className}`);
      return Number(fixed[1]) * 4;
    };
    const expected = Object.values(VULN_COLUMN_WIDTH_PX);
    const header = within(screen.getByTestId("vulnerabilities-header"))
      .getAllByRole("columnheader")
      .map(declared);
    const row = within(screen.getByTestId("vulnerability-row"))
      .getAllByRole("cell")
      .map(declared);
    expect(header).toEqual(expected);
    expect(row).toEqual(expected);
  });

  it("computes the track floor from the visible columns", () => {
    const all = new Set(Object.keys(VULN_COLUMN_WIDTH_PX));
    // 48 padding + 1664 of cells + 12 gutters of 12.
    expect(vulnTrackMinWidth(all)).toBe(1856);
    const defaults = new Set(
      [...all].filter(
        (id) => id !== "priority" && !VULN_DEFAULT_HIDDEN_COLUMNS.includes(id),
      ),
    );
    expect(vulnTrackMinWidth(defaults)).toBe(1168);
    // Only the required columns: select, CVE, severity.
    expect(vulnTrackMinWidth(new Set(["cve_id", "severity"]))).toBe(
      48 + 16 + 176 + 96 + 2 * 12,
    );
  });

  it("hides Reachability while no loaded finding has a verdict, header and rows together", async () => {
    priority.on = true;
    window.localStorage.clear();
    showAllColumns();
    mockedList.mockResolvedValueOnce(
      listResponse([vuln("CVE-2024-1515"), vuln("CVE-2024-1516")]),
    );
    renderTab();
    await waitFor(() => {
      expect(screen.getAllByTestId("vulnerability-row")).toHaveLength(2);
    });
    expect(
      screen.queryByTestId("vulnerabilities-header-cell-reachable"),
    ).toBeNull();
    expect(screen.queryByTestId("vulnerability-row-reachability")).toBeNull();
    const visible = new Set(
      Object.keys(VULN_COLUMN_WIDTH_PX).filter((id) => id !== "reachable"),
    );
    const headers = within(screen.getByTestId("vulnerabilities-header")).getAllByRole(
      "columnheader",
    );
    const cells = within(screen.getAllByTestId("vulnerability-row")[0]).getAllByRole(
      "cell",
    );
    expect(headers).toHaveLength(visible.size);
    expect(cells).toHaveLength(visible.size);
    expect(
      screen.getByTestId("vulnerabilities-track").style.minWidth,
    ).toBe(`${vulnTrackMinWidth(visible)}px`);
  });

  it("keeps Reachability when the user pinned it in the Columns menu", async () => {
    window.localStorage.clear();
    showAllColumns();
    window.localStorage.setItem(
      "column-pinned:vulnerabilities",
      JSON.stringify(["reachable"]),
    );
    mockedList.mockResolvedValueOnce(listResponse([vuln("CVE-2024-1517")]));
    renderTab();
    await screen.findByTestId("vulnerabilities-header-cell-reachable");
  });
});

describe("VulnerabilitiesTab priority (stage 3)", () => {
  beforeEach(() => {
    mockedList.mockReset();
    window.localStorage.clear();
    priority.on = false;
  });

  const scored = () =>
    listResponse([
      vuln("CVE-2024-7000", {
        reachable: true,
        priority_tier: "urgent",
        priority_reasons: ["kev", "exposure_unknown"],
        priority_computed_at: "2026-12-18T03:35:00Z",
      }),
    ]);

  it("shows no priority column with the switch off", async () => {
    mockedList.mockResolvedValueOnce(scored());
    renderTab();
    await screen.findByTestId("vulnerability-row");
    expect(screen.queryByTestId("vulnerabilities-header-cell-priority")).toBeNull();
    expect(screen.queryByTestId("priority-cell")).toBeNull();
    expect(screen.getByTestId("vulnerability-row-cvss")).toBeInTheDocument();
  });

  it("adds the column, explains a row, and keeps a fresh user's set within the pane", async () => {
    priority.on = true;
    mockedList.mockResolvedValueOnce(scored());
    renderTab();
    await screen.findByTestId("vulnerability-row");
    const cell = screen.getByTestId("priority-cell");
    expect(cell).toHaveAttribute("data-tier", "urgent");
    expect(screen.queryByTestId("vulnerability-row-cvss")).toBeNull();
    expect(screen.queryByTestId("vulnerability-row-epss")).toBeNull();
    const track = screen.getByTestId("vulnerabilities-track");
    expect(parseInt(track.style.minWidth, 10)).toBeLessThanOrEqual(1184);

    await userEvent.click(cell);
    expect(screen.getAllByTestId("priority-reason")).toHaveLength(2);
    // The button opens the explanation, not the drawer.
    expect(screen.queryByTestId("vulnerability-drawer")).toBeNull();

    // The explanation belongs to the row above and spans all of its cells.
    const row = screen.getByTestId("vulnerability-row");
    const expansion = screen.getByTestId("priority-row-expansion");
    expect(expansion.getAttribute("aria-rowindex")).toBe(row.getAttribute("aria-rowindex"));
    const headers = within(screen.getByTestId("vulnerabilities-track")).getAllByRole(
      "columnheader",
    );
    expect(within(expansion).getByRole("cell")).toHaveAttribute(
      "aria-colspan",
      String(headers.length),
    );
  });

  async function toggleColumn(id: string) {
    await userEvent.click(screen.getByTestId("vulnerabilities-filter-bar-view-trigger"));
    await userEvent.click(await screen.findByTestId(`vulnerabilities-filter-bar-view-column-${id}`));
    await userEvent.keyboard("{Escape}");
  }
  const storedColumns = () =>
    JSON.parse(
      window.localStorage.getItem("column-visibility:vulnerabilities") ?? "[]",
    ) as string[];

  it("does not store priority as chosen while the switch is off", async () => {
    mockedList.mockResolvedValue(scored());
    renderTab();
    await screen.findByTestId("vulnerability-row");
    await toggleColumn("title");
    await waitFor(() => expect(storedColumns()).toContain("title"));
    expect(storedColumns()).not.toContain("priority");
  });

  it("keeps a priority column chosen while on through a save with the switch off", async () => {
    window.localStorage.setItem(
      "column-visibility:vulnerabilities",
      JSON.stringify(["cve_id", "priority", "component", "severity", "status"]),
    );
    mockedList.mockResolvedValue(scored());
    renderTab();
    await screen.findByTestId("vulnerability-row");
    await toggleColumn("title");
    await waitFor(() => expect(storedColumns()).toContain("title"));
    expect(storedColumns()).toContain("priority");
  });
});
