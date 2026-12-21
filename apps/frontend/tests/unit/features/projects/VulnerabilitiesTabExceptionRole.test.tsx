/**
 * Through the Vulnerabilities tab (4-22b): a `?vuln=` link opens the drawer
 * before the project overview has said what role the reader has. The tab
 * reads a missing role as `developer` for its own triage gates, but the
 * drawer's exception request must wait for the real role, and stay away when
 * the overview fails.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { VulnerabilitiesTab } from "@/features/projects/components/VulnerabilitiesTab";
import { api } from "@/lib/api";
import i18n from "@/lib/i18n";
import { useAuthStore } from "@/stores/authStore";

vi.mock("@/features/projects/api/vulnerabilitiesApi", async () => ({
  listProjectVulnerabilities: vi.fn(),
  listUpgradeClusters: vi.fn(),
  getVulnerabilityFinding: vi.fn(),
  updateVulnerabilityStatus: vi.fn(),
  bulkTransitionVulnerabilities: vi.fn(),
  extractAllowedTo: vi.fn(() => null),
  isConflictError: vi.fn(() => false),
  BULK_TRANSITION_MAX: 200,
  SLA_STATUS_VALUES: ["overdue", "imminent", "ok"],
  VULN_SEGMENT_VALUES: ["fix_available", "no_fix", "kev", "critical_high"],
}));
vi.mock("@/features/projects/api/vulnReportApi", async () => ({
  fetchVulnerabilityReportPdf: vi.fn(),
}));
vi.mock("react-virtuoso", () => ({
  Virtuoso: () => null,
  TableVirtuoso: () => null,
}));

import {
  getVulnerabilityFinding,
  listProjectVulnerabilities,
  listUpgradeClusters,
} from "@/features/projects/api/vulnerabilitiesApi";

const VULN = "00000000-0000-0000-0000-00000000aaaa";
const FINDING = "11111111-1111-1111-1111-111111111111";

type Overview = "pending" | "failed" | "viewer" | "developer";
let overview: Overview;
let queryClient: QueryClient;

beforeEach(async () => {
  await i18n.changeLanguage("en");
  useAuthStore.setState({
    user: {
      id: "me",
      email: "me@example.com",
      displayName: "Me",
      role: "developer",
      isActive: true,
      isSuperuser: false,
      teamId: "g1",
      teams: [{ id: "g1", name: "G", role: "developer" }],
    },
  });
  vi.mocked(listProjectVulnerabilities).mockResolvedValue({
    items: [],
    total: 0,
    limit: 100,
    offset: 0,
  });
  vi.mocked(listUpgradeClusters).mockResolvedValue({ clusters: [] } as never);
  vi.mocked(getVulnerabilityFinding).mockResolvedValue({
    id: VULN,
    cve_id: "CVE-2024-9999",
    severity: "high",
    status: "new",
    security_finding_id: FINDING,
    affected_components: [],
    status_history: [],
    references: [],
  } as never);
  vi.spyOn(api, "get").mockImplementation(async (url: string) => {
    if (url === "/v1/about") {
      return { data: { product: "x", documents: [], features: { security_finding_states: true } } };
    }
    if (url === "/v1/projects/proj-1/overview") {
      if (overview === "pending") return new Promise(() => {});
      if (overview === "failed") throw new Error("overview failed");
      return { data: { current_user_role: overview, recent_scans: [] } };
    }
    if (url === `/v1/projects/proj-1/findings/${FINDING}`) {
      return {
        data: {
          id: FINDING,
          check_type: "sca",
          rule_id: "CVE-2024-9999",
          location_uri: null,
          active_exception_id: null,
          exception_expires_on: null,
          sla_paused: false,
          secondary_source: false,
        },
      };
    }
    if (url === "/v1/projects/proj-1/finding-exceptions") {
      return { data: { items: [], next_cursor: null } };
    }
    if (url === "/v1/projects/proj-1") {
      return { data: { id: "proj-1", team_id: "g1", archived_at: null } };
    }
    if (url === "/v1/groups/g1/members") return { data: { direct: [], inherited: [] } };
    return { data: {} };
  });
});

afterEach(() => {
  vi.restoreAllMocks();
  useAuthStore.getState().reset();
});

function renderLink() {
  queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter initialEntries={[`/projects/proj-1?vuln=${VULN}`]}>
        <VulnerabilitiesTab projectId="proj-1" projectName="P" />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** The drawer's section has read its finding, the waiting requests and the project. */
async function settledSection() {
  const section = await screen.findByTestId("finding-exception");
  await waitFor(() => expect(section).toHaveAttribute("data-waiting-read", "ready"));
  await waitFor(() =>
    expect(queryClient.getQueryState(["projects", "proj-1", "summary"])?.status).toBe("success"),
  );
}

describe("the exception request in a drawer opened by link", () => {
  it("offers no request while the overview has not said what the role is", async () => {
    overview = "pending";
    renderLink();
    await settledSection();
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
  });

  it("offers none when the overview fails", async () => {
    overview = "failed";
    renderLink();
    await settledSection();
    await waitFor(() =>
      expect(queryClient.getQueryState(["projects", "proj-1", "overview", "latest"])?.status).toBe(
        "error",
      ),
    );
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
  });

  it("offers none to a viewer", async () => {
    overview = "viewer";
    renderLink();
    await settledSection();
    await waitFor(() =>
      expect(queryClient.getQueryState(["projects", "proj-1", "overview", "latest"])?.status).toBe(
        "success",
      ),
    );
    expect(screen.queryByTestId("finding-exception-request")).toBeNull();
  });

  it("offers it to a developer once the role is known", async () => {
    overview = "developer";
    renderLink();
    expect(await screen.findByTestId("finding-exception-request")).toBeInTheDocument();
  });
});
