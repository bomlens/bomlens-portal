/**
 * The Services screens: what the switch hides, what a reader without rights
 * sees, and the not-found answer of a hidden service.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, renderHook, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import {
  useServiceDeployments,
  useServiceHistory,
  type DeploymentRecord,
} from "@/features/services/api";
import { ServiceDetailPage } from "@/features/services/ServiceDetailPage";
import { ServicesGate } from "@/features/services/ServicesGate";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";
import { useAuthStore, type AuthUser } from "@/stores/authStore";

const service = {
  id: "s1",
  organization_id: "o1",
  owner_group_id: "g1",
  owner_group_name: "Platform",
  name: "Web shop",
  owner_team: null,
  exposure: "internet",
  environment: "production",
  data_classification: "unknown",
  linked_project_count: 1,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
  projects: [
    { id: "p1", name: "shop-api", slug: "shop-api", group_id: "g1", linked_at: "2026-12-01T00:00:00Z" },
  ],
};

const deployment: DeploymentRecord = {
  id: "d1",
  service_id: "s1",
  service_name: "Web shop",
  project_id: "p1",
  project_name: "shop-api",
  environment: "production",
  scan_id: null,
  release_label: "v2.4.0",
  resolved_scan_ids: [],
  source: "ci",
  reported_by_user_id: null,
  reported_by_api_key_prefix: "tdo_ab12",
  reported_at: "2026-12-19T00:00:00Z",
  current: true,
};

let deployments: DeploymentRecord[];
let features: Record<string, boolean>;
let detail: () => Promise<unknown>;
let approval: string;

beforeEach(() => {
  features = { services: true };
  deployments = [];
  detail = async () => service;
  approval = "off";
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") return { data: { features, documents: [] } };
    if (url === "/v1/projects") {
      return {
        data: {
          items: [{ id: "p2", name: "sandbox-api", team_name: "Platform" }],
          total: 1,
          page: 1,
          size: 20,
        },
      };
    }
    if (url === "/v1/check-policies/organizations/o1") {
      return { data: { settings: { policy_change_approval: approval } } };
    }
    if (url === "/v1/services/s1") return { data: await detail() };
    if (url === "/v1/services/s1/history") {
      return { data: { items: [], total: 0, page: 1, page_size: 50 } };
    }
    if (url === "/v1/services/s1/deployments") {
      return { data: { items: deployments, total: deployments.length, page: 1, page_size: 20 } };
    }
    return { data: { gates: [] } };
  }) as never);
});

function signIn(role: string) {
  useAuthStore.getState().setUser({
    id: "u1",
    isSuperuser: false,
    teams: [{ id: "g1", name: "Platform", role }],
  } as unknown as AuthUser);
}

function renderAt(path = "/services/s1") {
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route
            path="services/:serviceId"
            element={
              <ServicesGate>
                <ServiceDetailPage />
              </ServicesGate>
            }
          />
        </Routes>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Services screens", () => {
  it("are an unknown path while SERVICES_ENABLED is off", async () => {
    features = {};
    signIn("group_admin");
    renderAt();
    expect(await screen.findByTestId("not-found-page")).toBeInTheDocument();
    expect(api.get).not.toHaveBeenCalledWith("/v1/services/s1");
  });

  it("show the same not-found screen for a hidden or missing service", async () => {
    signIn("developer");
    detail = async () => {
      throw new ProblemError("nf", { status: 404, title: "nf", detail: "nf", problem: null });
    };
    renderAt();
    expect(await screen.findByTestId("not-found-page")).toBeInTheDocument();
  });

  it("offer a Team Admin of the owner group the write controls", async () => {
    signIn("group_admin");
    renderAt();
    expect(await screen.findByTestId("service-edit")).toBeInTheDocument();
    expect(screen.getByTestId("service-link")).toBeInTheDocument();
    expect(screen.getByTestId("service-unlink")).toBeInTheDocument();
    expect(screen.queryByTestId("service-read-only")).toBeNull();
  });

  it("keep the form and say so when a save opens a change request", async () => {
    signIn("group_admin");
    const patch = vi.spyOn(api, "patch").mockResolvedValue({
      status: 202,
      data: { outcome: "requested", change_request_id: "cr1", classification: "loosening" },
    } as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-edit"));
    await userEvent.selectOptions(screen.getByTestId("service-form-exposure"), "internal");
    const reads = () =>
      vi.mocked(api.get).mock.calls.filter((call) => call[0] === "/v1/services/s1").length;
    const before = reads();
    await userEvent.click(screen.getByTestId("service-form-submit"));
    expect(await screen.findByTestId("service-form-requested")).toHaveTextContent(
      "another Team Admin",
    );
    expect(patch).toHaveBeenCalledWith(
      "/v1/services/s1",
      expect.objectContaining({ exposure: "internal" }),
    );
    // Nothing was saved: the dialog stays open with the chosen value, and the
    // service is read again so the page shows what is stored.
    expect(screen.getByTestId("service-form-dialog")).toBeInTheDocument();
    expect(screen.getByTestId("service-form-exposure")).toHaveValue("internal");
    await waitFor(() => expect(reads()).toBeGreaterThan(before));
    expect(screen.getByTestId("service-attributes")).toHaveTextContent("Internet");
  });

  it("send a reason with the save when the organization asks for approval", async () => {
    approval = "loosening_only";
    signIn("group_admin");
    const patch = vi.spyOn(api, "patch").mockResolvedValue({
      status: 202,
      data: { outcome: "requested", change_request_id: "cr1", classification: "loosening" },
    } as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-edit"));
    await userEvent.type(
      await screen.findByTestId("service-form-justification"),
      "  Moved behind the VPN  ",
    );
    await userEvent.selectOptions(screen.getByTestId("service-form-exposure"), "internal");
    await userEvent.click(screen.getByTestId("service-form-submit"));
    await screen.findByTestId("service-form-requested");
    expect(patch).toHaveBeenCalledWith(
      "/v1/services/s1",
      expect.objectContaining({ exposure: "internal", justification: "Moved behind the VPN" }),
    );
  });

  it("offer no reason field and send none while approval is off", async () => {
    signIn("group_admin");
    const patch = vi.spyOn(api, "patch").mockResolvedValue({
      status: 200,
      data: service,
    } as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-edit"));
    await waitFor(() =>
      expect(
        vi.mocked(api.get).mock.calls.some(
          (call) => call[0] === "/v1/check-policies/organizations/o1",
        ),
      ).toBe(true),
    );
    expect(screen.queryByTestId("service-form-justification")).toBeNull();
    await userEvent.click(screen.getByTestId("service-form-submit"));
    await waitFor(() => expect(patch).toHaveBeenCalled());
    expect(patch.mock.calls[0][1]).not.toHaveProperty("justification");
  });

  const requestedLink = {
    status: 202,
    data: { outcome: "requested", change_request_id: "cr2", classification: "loosening" },
  };
  const detailReads = () =>
    vi.mocked(api.get).mock.calls.filter((call) => call[0] === "/v1/services/s1").length;

  it("keep the link dialog open and say so when a link opens a change request", async () => {
    signIn("group_admin");
    const post = vi.spyOn(api, "post").mockResolvedValue(requestedLink as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-link"));
    const before = detailReads();
    await userEvent.click(await screen.findByTestId("service-link-action"));
    expect(await screen.findByTestId("service-link-requested")).toHaveTextContent(
      "another Team Admin",
    );
    expect(post).toHaveBeenCalledWith("/v1/services/s1/projects", { project_id: "p2" });
    expect(screen.getByTestId("service-link-dialog")).toBeInTheDocument();
    await waitFor(() => expect(detailReads()).toBeGreaterThan(before));
  });

  it("close the link dialog when the link applies", async () => {
    signIn("group_admin");
    vi.spyOn(api, "post").mockResolvedValue({
      status: 201,
      data: { id: "p2", name: "sandbox-api", slug: "sandbox-api", group_id: "g1" },
    } as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-link"));
    await userEvent.click(await screen.findByTestId("service-link-action"));
    await waitFor(() => expect(screen.queryByTestId("service-link-dialog")).toBeNull());
  });

  it("keep the unlink dialog open and say so when an unlink opens a change request", async () => {
    signIn("group_admin");
    const remove = vi.spyOn(api, "delete").mockResolvedValue(requestedLink as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-unlink"));
    const before = detailReads();
    await userEvent.click(screen.getByTestId("service-unlink-confirm"));
    expect(await screen.findByTestId("service-unlink-requested")).toHaveTextContent(
      "another Team Admin",
    );
    expect(remove).toHaveBeenCalledWith("/v1/services/s1/projects/p1");
    expect(screen.getByTestId("service-unlink-dialog")).toBeInTheDocument();
    await waitFor(() => expect(detailReads()).toBeGreaterThan(before));
    // Opened again for the same project, the dialog starts without the notice.
    await userEvent.keyboard("{Escape}");
    await waitFor(() => expect(screen.queryByTestId("service-unlink-dialog")).toBeNull());
    await userEvent.click(screen.getByTestId("service-unlink"));
    expect(screen.queryByTestId("service-unlink-requested")).toBeNull();
  });

  it("close the unlink dialog when the unlink applies", async () => {
    signIn("group_admin");
    vi.spyOn(api, "delete").mockResolvedValue({ status: 204, data: "" } as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-unlink"));
    await userEvent.click(screen.getByTestId("service-unlink-confirm"));
    await waitFor(() => expect(screen.queryByTestId("service-unlink-dialog")).toBeNull());
  });

  it("close the form when a save applies", async () => {
    signIn("group_admin");
    vi.spyOn(api, "patch").mockResolvedValue({
      status: 200,
      data: { ...service, exposure: "internet", name: "Web shop 2" },
    } as never);
    renderAt();
    await userEvent.click(await screen.findByTestId("service-edit"));
    await userEvent.click(screen.getByTestId("service-form-submit"));
    await waitFor(() => expect(screen.queryByTestId("service-form-dialog")).toBeNull());
    expect(screen.queryByTestId("service-form-requested")).toBeNull();
  });

  it("are read-only for a developer", async () => {
    signIn("developer");
    renderAt();
    expect(await screen.findByTestId("service-read-only")).toBeInTheDocument();
    expect(screen.queryByTestId("service-edit")).toBeNull();
    expect(screen.queryByTestId("service-link")).toBeNull();
    expect(screen.queryByTestId("service-unlink")).toBeNull();
    expect(screen.getByTestId("service-project-row")).toHaveTextContent("shop-api");
  });

  it("say priority is off instead of asking for a sort the server refuses", async () => {
    // Findings are on, so only the priority switch can be what holds it back.
    features = { services: true, security_finding_states: true };
    signIn("developer");
    renderAt();
    expect(await screen.findByTestId("service-findings-unavailable")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("service-history-empty")).toBeInTheDocument());
    const urls = vi.mocked(api.get).mock.calls.map((call) => call[0]);
    expect(urls).not.toContain("/v1/projects/p1/findings");
  });

  it("leave reported deployments out while DEPLOYMENT_RECORDS_ENABLED is off", async () => {
    signIn("developer");
    renderAt();
    expect(await screen.findByTestId("service-read-only")).toBeInTheDocument();
    await waitFor(() => expect(screen.getByTestId("service-history-empty")).toBeInTheDocument());
    expect(screen.queryByTestId("service-deployments-section")).toBeNull();
    const urls = vi.mocked(api.get).mock.calls.map((call) => call[0]);
    expect(urls).not.toContain("/v1/services/s1/deployments");
  });

  it("show reported deployments as reported, with who reported them", async () => {
    features = { services: true, deployment_records: true };
    deployments = [
      deployment,
      {
        ...deployment,
        id: "d2",
        environment: "non_production",
        scan_id: "0123456789abcdef",
        release_label: null,
        resolved_scan_ids: ["0123456789abcdef"],
        source: "human",
        reported_by_user_id: "u9",
        reported_by_api_key_prefix: null,
      },
    ];
    signIn("viewer");
    renderAt();
    const rows = await screen.findAllByTestId("service-deployment-row");
    expect(rows).toHaveLength(2);
    expect(screen.getByTestId("service-deployments-reported")).toBeInTheDocument();
    expect(rows[0]).toHaveAttribute("data-source", "ci");
    expect(rows[0]).toHaveTextContent("v2.4.0");
    expect(rows[0]).toHaveTextContent("tdo_ab12");
    // A release with no scan carrying it yet is said to name nothing.
    expect(
      rows[0].querySelector("[data-testid='service-deployment-unresolved']"),
    ).not.toBeNull();
    expect(rows[1]).toHaveAttribute("data-source", "human");
    expect(rows[1]).toHaveTextContent("01234567");
    expect(rows[1].querySelector("[data-testid='service-deployment-unresolved']")).toBeNull();
  });

  it("say so when no deployment was reported", async () => {
    features = { services: true, deployment_records: true };
    signIn("viewer");
    renderAt();
    expect(await screen.findByTestId("service-deployments-empty")).toBeInTheDocument();
  });
});

describe("the paged lists of a service", () => {
  it.each([
    ["history", (id: string) => useServiceHistory(id, 1)],
    ["deployments", (id: string) => useServiceDeployments(id, 1, true)],
  ])("never show the %s of another service while it loads", async (_name, useList) => {
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const { result, rerender } = renderHook(({ id }) => useList(id), {
      initialProps: { id: "s1" },
      wrapper: ({ children }) => (
        <QueryClientProvider client={client}>{children}</QueryClientProvider>
      ),
    });
    await waitFor(() => expect(result.current.isSuccess).toBe(true));
    vi.spyOn(api, "get").mockReturnValue(new Promise(() => {}) as never);
    rerender({ id: "s2" });
    expect(result.current.isPending).toBe(true);
    expect(result.current.data).toBeUndefined();
  });
});
