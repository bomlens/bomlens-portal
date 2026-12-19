/**
 * The dashboard's per-service view (stage 3, unit 3-12): hidden unless both
 * services and the per-check risk model are on, and never drawing an unknown
 * score as zero or as complete.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ServicesRiskPanel } from "@/features/dashboard/ServicesRiskPanel";
import { summarizeServiceRisk } from "@/features/dashboard/serviceRisk";
import type { RiskV2 } from "@/features/risk/riskVocabulary";
import { api } from "@/lib/api";

function risk(overall: number | null, unknown = 0): RiskV2 {
  return { model: "v2", overall, unknown_axes: unknown, axes: [] };
}

function service(id: string, linked: number) {
  return { id, name: `Service ${id}`, linked_project_count: linked };
}

let features: Record<string, boolean>;
let services: ReturnType<typeof service>[];
let projects: Record<string, string[]>;
let bands: Record<string, RiskV2>;

beforeEach(() => {
  features = { services: true, risk_v2: true };
  services = [service("a", 2), service("b", 1), service("c", 0)];
  projects = { a: ["p1", "p2"], b: ["p3"], c: [] };
  bands = { p1: risk(30), p2: risk(77.6), p3: risk(null, 7) };
  vi.restoreAllMocks();
  vi.spyOn(api, "get").mockImplementation((async (url: string) => {
    if (url === "/v1/about") return { data: { features, documents: [] } };
    if (url === "/v1/services") {
      return { data: { items: services, total: services.length, page: 1, page_size: 50 } };
    }
    const detail = /^\/v1\/services\/(\w+)$/.exec(url);
    if (detail) {
      return { data: { projects: projects[detail[1]].map((id) => ({ id })) } };
    }
    const band = /^\/v1\/projects\/(\w+)\/governance$/.exec(url);
    if (band && bands[band[1]]) return { data: { risk_v2: bands[band[1]] } };
    throw new Error(`unstubbed GET ${url}`);
  }) as never);
});

function renderPanel() {
  render(
    <QueryClientProvider
      client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}
    >
      <MemoryRouter>
        <ServicesRiskPanel />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

async function rowOf(name: string) {
  const link = await screen.findByRole("link", { name });
  return link.closest("tr") as HTMLElement;
}

describe("ServicesRiskPanel", () => {
  it("shows each service's highest project score and links to it", async () => {
    renderPanel();

    const a = await rowOf("Service a");
    await waitFor(() => expect(a).toHaveAttribute("data-note", "complete"));
    expect(within(a).getByTestId("dashboard-service-risk")).toHaveTextContent("78");
    expect(within(a).getByRole("link")).toHaveAttribute("href", "/services/a");

    const b = await rowOf("Service b");
    await waitFor(() => expect(b).toHaveAttribute("data-note", "unknown"));
    expect(within(b).getByTestId("dashboard-service-risk")).toHaveTextContent("Unknown");

    const c = await rowOf("Service c");
    await waitFor(() => expect(c).toHaveAttribute("data-note", "none"));
    expect(within(c).getByTestId("dashboard-service-risk")).toHaveTextContent("Unknown");
  });

  it("says a project could not be read instead of scoring around it silently", async () => {
    delete bands.p2;
    renderPanel();

    const a = await rowOf("Service a");
    await waitFor(() => expect(a).toHaveAttribute("data-note", "failed"));
    expect(within(a).getByTestId("dashboard-service-risk")).toHaveTextContent("30");
  });

  it.each([
    ["services", { risk_v2: true }],
    ["risk_v2", { services: true }],
  ])("is absent while %s is off, and asks for no service", async (_name, off) => {
    features = off;
    renderPanel();
    await waitFor(() => expect(api.get).toHaveBeenCalledWith("/v1/about"));
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(screen.queryByTestId("dashboard-services")).toBeNull();
    expect(api.get).not.toHaveBeenCalledWith("/v1/services", expect.anything());
  });

  it("says the list failed rather than showing an empty one", async () => {
    vi.mocked(api.get).mockImplementation((async (url: string) => {
      if (url === "/v1/about") return { data: { features, documents: [] } };
      throw new Error("boom");
    }) as never);
    renderPanel();
    expect(await screen.findByTestId("dashboard-services-error")).toBeInTheDocument();
    expect(screen.queryByTestId("dashboard-services-empty")).toBeNull();
  });
});

describe("summarizeServiceRisk", () => {
  it("notes the projects past the read limit", () => {
    expect(summarizeServiceRisk([risk(10)], 2)).toEqual({ score: 10, note: "capped" });
  });
});
