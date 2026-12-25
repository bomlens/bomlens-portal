/**
 * The Vulnerabilities table draws its columns from the priority switch, which
 * `/v1/about` reports. The table must not be drawn for "off" and then redrawn
 * once the answer arrives: the header holds still, whichever answer comes.
 */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { About } from "@/features/about/api/aboutApi";
import type { VulnerabilityListItem } from "@/features/projects/api/vulnerabilitiesApi";
import { useAbout } from "@/features/about/api/useAbout";
import { PRIORITY_ANSWER_WAIT_MS } from "@/features/priority/usePriorityEnabled";
import { VulnerabilitiesTab } from "@/features/projects/components/VulnerabilitiesTab";

const VULN_COLUMNS_STORAGE_KEY = "column-visibility:vulnerabilities";

const wire = vi.hoisted(() => ({
  getAbout: vi.fn(),
  listProjectVulnerabilities: vi.fn(),
}));

vi.mock("@/features/about/api/aboutApi", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/features/about/api/aboutApi")>()),
  getAbout: wire.getAbout,
}));

vi.mock("@/features/projects/api/vulnerabilitiesApi", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@/features/projects/api/vulnerabilitiesApi")
  >()),
  listProjectVulnerabilities: wire.listProjectVulnerabilities,
}));

vi.mock("@/features/projects/api/useProjectOverview", async (importOriginal) => ({
  ...(await importOriginal<
    typeof import("@/features/projects/api/useProjectOverview")
  >()),
  useProjectOverview: vi.fn(() => ({ data: undefined })),
}));

function about(features: Record<string, boolean>): About {
  return { features } as unknown as About;
}

const ITEM = {
  id: "f1",
  cve_id: "CVE-2099-0001",
  severity: "high",
  cvss_score: 7.5,
  epss_score: 0.1,
  epss_percentile: 0.5,
  kev: false,
  kev_due_date: null,
  summary: "s",
  status: "new",
  component_name: "pkg",
  component_version: "1.0.0",
  priority_tier: "urgent",
  priority_reasons: [],
  priority_model: "p1",
} as unknown as VulnerabilityListItem;

function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}

/** Another screen part that reads `/v1/about`, mounted later (a drawer). */
function AboutReader() {
  useAbout();
  return null;
}

function Screen() {
  const [drawer, setDrawer] = useState(false);
  return (
    <>
      <button type="button" data-testid="open-drawer" onClick={() => setDrawer(true)} />
      {drawer ? <AboutReader /> : null}
      <VulnerabilitiesTab projectId="p1" />
    </>
  );
}

function mount(retry: number | false = false) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry, retryDelay: 5 } },
  });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter>
        <Screen />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

/** Every distinct header text the table showed, in order. */
function watchHeaders(container: HTMLElement): string[] {
  const seen: string[] = [];
  const read = () => {
    const header = container.querySelector(
      '[data-testid="vulnerabilities-header"]',
    );
    const text = header?.textContent ?? null;
    if (text !== null && seen[seen.length - 1] !== text) seen.push(text);
  };
  new MutationObserver(read).observe(container, {
    childList: true,
    subtree: true,
    characterData: true,
  });
  read();
  return seen;
}

describe("VulnerabilitiesTab columns follow the priority switch", () => {
  beforeEach(() => {
    window.localStorage.clear();
    wire.listProjectVulnerabilities.mockReset();
    wire.getAbout.mockReset();
  });
  afterEach(() => window.localStorage.clear());

  it("draws no header until the features answer, then draws it once", async () => {
    const features = deferred<About>();
    wire.getAbout.mockReturnValue(features.promise);
    wire.listProjectVulnerabilities.mockResolvedValue({
      items: [ITEM],
      total: 1,
    });
    const { container } = mount();
    const seen = watchHeaders(container);

    // The list has answered; the features have not.
    await waitFor(() =>
      expect(wire.listProjectVulnerabilities).toHaveBeenCalled(),
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByTestId("vulnerabilities-header")).toBeNull();
    expect(screen.getByTestId("vulnerabilities-loading")).toBeInTheDocument();

    features.resolve(about({ finding_priority: true }));
    await screen.findByTestId("vulnerabilities-header");
    await waitFor(() =>
      expect(screen.getByTestId("vulnerabilities-header-cell-priority")),
    );
    expect(seen).toHaveLength(1);
    expect(seen[0]).toContain("Priority");
    expect(seen[0]).not.toContain("CVSS");
  });

  it("keeps a stored column choice that has priority from changing", async () => {
    window.localStorage.setItem(
      VULN_COLUMNS_STORAGE_KEY,
      JSON.stringify(["priority", "cvss", "epss"]),
    );
    const features = deferred<About>();
    wire.getAbout.mockReturnValue(features.promise);
    wire.listProjectVulnerabilities.mockResolvedValue({
      items: [ITEM],
      total: 1,
    });
    const { container } = mount();
    const seen = watchHeaders(container);
    await waitFor(() =>
      expect(wire.listProjectVulnerabilities).toHaveBeenCalled(),
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByTestId("vulnerabilities-header")).toBeNull();

    features.resolve(about({ finding_priority: true }));
    await screen.findByTestId("vulnerabilities-header");
    expect(seen).toHaveLength(1);
    expect(seen[0]).toContain("Priority");
  });

  it("draws the table without the priority column when the request fails", async () => {
    const features = deferred<About>();
    wire.getAbout.mockReturnValue(features.promise);
    wire.listProjectVulnerabilities.mockResolvedValue({
      items: [ITEM],
      total: 1,
    });
    const { container } = mount();
    const seen = watchHeaders(container);
    await waitFor(() =>
      expect(wire.listProjectVulnerabilities).toHaveBeenCalled(),
    );
    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByTestId("vulnerabilities-header")).toBeNull();

    features.reject(new Error("about unavailable"));
    await screen.findByTestId("vulnerabilities-header");
    expect(seen).toHaveLength(1);
    expect(seen[0]).not.toContain("Priority");
    expect(seen[0]).toContain("CVSS");
  });

  it.each([
    { retry: false, failures: 1 },
    { retry: 1, failures: 2 },
  ] as const)(
    "keeps the table when a second about reader mounts after a failure (retry $retry)",
    async ({ retry, failures }) => {
      // The query fails once (twice with a retry); every later request waits.
      for (let i = 0; i < failures; i += 1) {
        wire.getAbout.mockRejectedValueOnce(new Error("about unavailable"));
      }
      wire.getAbout.mockReturnValue(new Promise(() => undefined));
      wire.listProjectVulnerabilities.mockResolvedValue({
        items: [ITEM],
        total: 1,
      });
      mount(retry);
      await screen.findByTestId("vulnerabilities-header");

      // The drawer's reader refetches the failed query: pending again.
      fireEvent.click(screen.getByTestId("open-drawer"));
      await act(async () => {
        await new Promise((resolve) => setTimeout(resolve, 50));
      });
      expect(screen.getByTestId("vulnerabilities-header")).toBeInTheDocument();
      expect(screen.queryByTestId("vulnerabilities-loading")).toBeNull();
    },
  );

  it("draws the table after the wait when about never answers", async () => {
    wire.getAbout.mockReturnValue(new Promise(() => undefined));
    wire.listProjectVulnerabilities.mockResolvedValue({
      items: [ITEM],
      total: 1,
    });
    mount();
    await waitFor(() =>
      expect(wire.listProjectVulnerabilities).toHaveBeenCalled(),
    );
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(screen.queryByTestId("vulnerabilities-header")).toBeNull();
    const busy = screen.getByTestId("vulnerabilities-loading");
    expect(busy).toHaveAttribute("aria-busy", "true");

    await screen.findByTestId(
      "vulnerabilities-header",
      {},
      { timeout: PRIORITY_ANSWER_WAIT_MS + 2000 },
    );
    expect(screen.getByTestId("vulnerabilities-header").textContent).not.toContain(
      "Priority",
    );
  }, 10000);

  it("shows the list error without a skeleton while about is pending", async () => {
    wire.getAbout.mockReturnValue(new Promise(() => undefined));
    wire.listProjectVulnerabilities.mockRejectedValue(new Error("list failed"));
    mount();
    await screen.findByTestId("vulnerabilities-error");
    expect(screen.queryByTestId("vulnerabilities-loading")).toBeNull();
  });

  it("keeps the column menu entries off until the switch is settled", async () => {
    const features = deferred<About>();
    wire.getAbout.mockReturnValue(features.promise);
    wire.listProjectVulnerabilities.mockResolvedValue({
      items: [ITEM],
      total: 1,
    });
    mount();
    await waitFor(() =>
      expect(wire.listProjectVulnerabilities).toHaveBeenCalled(),
    );
    const trigger = await screen.findByRole("button", { name: /view/i });
    await userEvent.click(trigger);
    const cvss = await screen.findByTestId(/view-menu-column-cvss|view-column-cvss/);
    expect(cvss).toHaveAttribute("aria-disabled", "true");
    await userEvent.keyboard("{Escape}");

    features.resolve(about({ finding_priority: true }));
    await screen.findByTestId("vulnerabilities-header");
    await userEvent.click(screen.getByRole("button", { name: /view/i }));
    const after = await screen.findByTestId(/view-menu-column-cvss|view-column-cvss/);
    expect(after).not.toHaveAttribute("aria-disabled", "true");
  });

  it("keeps Priority in a column choice made before a late answer, then shows it", async () => {
    const features = deferred<About>();
    wire.getAbout.mockReturnValue(features.promise);
    wire.listProjectVulnerabilities.mockResolvedValue({
      items: [ITEM],
      total: 1,
    });
    mount();
    // Past the wait: the table is drawn with the switch off, the answer is not in.
    await screen.findByTestId(
      "vulnerabilities-header",
      {},
      { timeout: PRIORITY_ANSWER_WAIT_MS + 2000 },
    );
    expect(screen.getByTestId("vulnerabilities-header").textContent).not.toContain(
      "Priority",
    );

    // The reader hides a column now.
    await userEvent.click(screen.getByRole("button", { name: /view/i }));
    await userEvent.click(
      await screen.findByTestId(/view-menu-column-cvss|view-column-cvss/),
    );
    await userEvent.keyboard("{Escape}");
    const saved = JSON.parse(
      window.localStorage.getItem(VULN_COLUMNS_STORAGE_KEY) ?? "[]",
    ) as string[];
    expect(saved).toContain("priority");

    // The late answer says on: the column is there.
    await act(async () => {
      features.resolve(about({ finding_priority: true }));
    });
    await waitFor(() =>
      expect(
        screen.getByTestId("vulnerabilities-header-cell-priority"),
      ).toBeInTheDocument(),
    );
  }, 10000);

  it("shows no empty state while about is pending and the list is empty", async () => {
    wire.getAbout.mockReturnValue(new Promise(() => undefined));
    wire.listProjectVulnerabilities.mockResolvedValue({ items: [], total: 0 });
    mount();
    await waitFor(() =>
      expect(wire.listProjectVulnerabilities).toHaveBeenCalled(),
    );
    await new Promise((resolve) => setTimeout(resolve, 100));
    expect(screen.queryByTestId("vulnerabilities-empty")).toBeNull();
    expect(screen.getByTestId("vulnerabilities-loading")).toBeInTheDocument();
    // After the wait the empty state is the answer.
    await screen.findByTestId(
      "vulnerabilities-empty",
      {},
      { timeout: PRIORITY_ANSWER_WAIT_MS + 2000 },
    );
  }, 10000);
});
