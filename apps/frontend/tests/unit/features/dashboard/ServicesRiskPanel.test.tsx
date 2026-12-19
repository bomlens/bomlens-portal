/**
 * The dashboard's per-service view (stage 3, unit 3-12): hidden unless both
 * services and the per-check risk model are on, and never drawing an unknown
 * score as zero or as complete.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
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

let client: QueryClient;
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
  // The app's own default retries once, which the panel must not do.
  client = new QueryClient({ defaultOptions: { queries: { retry: 1, retryDelay: 0 } } });
  render(
    <QueryClientProvider client={client}>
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
    // No retry: the failed read was sent once.
    const sent = vi.mocked(api.get).mock.calls.filter(([u]) => u === "/v1/projects/p2/governance");
    expect(sent).toHaveLength(1);
  });

  it("says v2 is not available, not that the read failed, for an answer without it", async () => {
    bands.p2 = undefined as unknown as RiskV2;
    const get = vi.mocked(api.get).getMockImplementation()!;
    vi.mocked(api.get).mockImplementation((async (url: string) =>
      url === "/v1/projects/p2/governance" ? { data: {} } : get(url)) as never);
    renderPanel();

    const a = await rowOf("Service a");
    await waitFor(() => expect(a).toHaveAttribute("data-note", "unavailable"));
    expect(a).toHaveTextContent("Risk v2 not available for some projects");
  });

  it("reads 8 services and 10 projects of each, 4 governance requests at a time", async () => {
    services = Array.from({ length: 9 }, (_, i) => service(`s${i}`, 11));
    projects = Object.fromEntries(
      services.map((s, i) => [s.id, Array.from({ length: 11 }, (_, j) => `p${i}_${j}`)]),
    );
    const get = vi.mocked(api.get).getMockImplementation()!;
    let inFlight = 0;
    let most = 0;
    const waiting: (() => void)[] = [];
    vi.mocked(api.get).mockImplementation((async (url: string) => {
      if (!url.endsWith("/governance")) return get(url);
      inFlight += 1;
      most = Math.max(most, inFlight);
      await new Promise<void>((resolve) => waiting.push(resolve));
      inFlight -= 1;
      return { data: { risk_v2: risk(10) } };
    }) as never);
    renderPanel();

    const urls = () => vi.mocked(api.get).mock.calls.map(([u]) => String(u));
    const governance = () => urls().filter((u) => u.endsWith("/governance"));
    for (let answered = 0; answered < 80; answered += 1) {
      await waitFor(() => expect(waiting.length).toBeGreaterThan(0));
      await act(async () => waiting.shift()!());
    }

    expect(most).toBe(4);
    expect(governance()).toHaveLength(80);
    expect(urls().filter((u) => /^\/v1\/services\/\w+$/.test(u))).toHaveLength(8);
    expect(screen.getAllByTestId("dashboard-service-row")).toHaveLength(8);
    const first = await rowOf("Service s0");
    await waitFor(() => expect(first).toHaveAttribute("data-note", "capped"));
  });

  it.each([
    ["both are off", {}],
    ["only risk_v2 is on", { risk_v2: true }],
    ["only services is on", { services: true }],
  ])("is absent while %s, and asks for no service", async (_name, on) => {
    features = on as Record<string, boolean>;
    renderPanel();
    // Absence means something only once the switches have arrived and drawn.
    await waitFor(() => expect(client.getQueryData(["about"])).toBeDefined());
    await act(async () => {
      await new Promise((resolve) => setTimeout(resolve, 0));
    });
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
