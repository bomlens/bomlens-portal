import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AdminDownloadsPage } from "@/features/admin/downloads/AdminDownloadsPage";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

import { download, page, PROJECT_ID, TEAM_ID, USER_ID } from "./fixtures";

vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { get: vi.fn() },
}));

const mocked = vi.mocked(api.get);
const LIST = "/v1/admin/report-downloads";

/** The list answers with `list`; the lookups and pickers with one name each. */
function respond(list: (params: Record<string, unknown>) => unknown) {
  mocked.mockImplementation((url: string, config?: unknown) => {
    const params = (config as { params?: Record<string, unknown> } | undefined)?.params ?? {};
    if (url === LIST) return Promise.resolve({ data: list(params) });
    if (url === `/v1/admin/users/${USER_ID}`)
      return Promise.resolve({ data: { id: USER_ID, email: "dev@example.com" } });
    if (url === "/v1/admin/users")
      return Promise.resolve({
        data: {
          total: 1,
          items: [{ id: USER_ID, email: "dev@example.com", full_name: "Dev Person" }],
        },
      });
    return Promise.reject(new Error(`unexpected ${url}`));
  });
}

let search = "";
function Location() {
  search = useLocation().search;
  return null;
}

function renderPage(path = "/admin/downloads") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <AdminDownloadsPage />
        <Location />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const listCalls = () =>
  mocked.mock.calls
    .filter(([url]) => url === LIST)
    .map(([, config]) => (config as { params: Record<string, unknown> }).params);
const rows = () => screen.queryAllByTestId("admin-downloads-row");

describe("AdminDownloadsPage", () => {
  beforeEach(() => {
    mocked.mockReset();
  });

  it("lists who downloaded what from where", async () => {
    respond(() => page([download(), download({ id: "d2", user: null, scan_id: null })]));
    renderPage();
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(listCalls()).toEqual([{ limit: 50 }]);
    expect(rows()[0]).toHaveTextContent("dev@example.com");
    expect(rows()[0]).toHaveTextContent("SBOM");
    expect(rows()[0]).toHaveTextContent("2.0 KiB");
    expect(screen.getAllByRole("link", { name: "payments" })[0]).toHaveAttribute(
      "href",
      `/projects/${PROJECT_ID}`,
    );
    expect(rows()[1]).toHaveTextContent("Deleted user");
  });

  it("sends every filter the address holds", async () => {
    respond(() => page([]));
    renderPage(
      `/admin/downloads?user=${USER_ID}&project=${PROJECT_ID}&team=${TEAM_ID}` +
        "&type=vuln_xlsx&from=2026-11-01&to=2026-11-30",
    );
    await screen.findByTestId("admin-downloads-empty");
    expect(listCalls()).toEqual([
      {
        limit: 50,
        user_id: USER_ID,
        project_id: PROJECT_ID,
        team_id: TEAM_ID,
        type: "vuln_xlsx",
        from: "2026-11-01T00:00:00Z",
        to: "2026-11-30T23:59:59.999999Z",
      },
    ]);
  });

  it.each([
    "type=nope",
    "user=someone",
    "project=1",
    "team=x",
    "from=2026-02-30",
    "to=today",
  ])("asks nothing and says so for an address it cannot read (%s)", async (query) => {
    respond(() => page([download()]));
    renderPage(`/admin/downloads?${query}`);
    expect(await screen.findByTestId("admin-downloads-unreadable")).toBeInTheDocument();
    expect(listCalls()).toEqual([]);
    expect(rows()).toHaveLength(0);

    await userEvent.click(screen.getByTestId("admin-downloads-clear"));
    await waitFor(() => expect(rows()).toHaveLength(1));
    expect(search).toBe("");
  });

  it.each([
    ["download_period_required", "at most 31 days"],
    ["download_filter_unknown", "no longer exists"],
    ["download_filter_invalid", "cannot be read"],
  ])("explains a refusal (%s)", async (problem, text) => {
    mocked.mockRejectedValue(
      new ProblemError("refused", {
        status: 422,
        title: "t",
        detail: "d",
        problem: {
          type: `urn:trustedoss:problem:${problem}`,
          title: "t",
          status: 422,
          detail: "d",
          instance: LIST,
        },
      }),
    );
    renderPage("/admin/downloads?type=sbom");
    expect(await screen.findByTestId("admin-downloads-error")).toHaveTextContent(text);
  });

  it("narrows to a user picked by name, keeping the id in the address", async () => {
    respond(() => page([download()]));
    renderPage();
    await userEvent.click(screen.getByTestId("admin-downloads-user"));
    await userEvent.click(await screen.findByTestId("admin-downloads-user-option"));
    await waitFor(() => expect(search).toBe(`?user=${USER_ID}`));
    await waitFor(() => expect(listCalls().at(-1)).toEqual({ limit: 50, user_id: USER_ID }));
    await waitFor(() =>
      expect(screen.getByTestId("admin-downloads-user")).toHaveTextContent("dev@example.com"),
    );
  });

  it("asks for the next page from where the last one ended", async () => {
    respond((params) =>
      params.cursor ? page([download({ id: "d2" })]) : page([download()], "after-d1"),
    );
    renderPage();
    await userEvent.click(await screen.findByTestId("admin-downloads-more"));
    await waitFor(() => expect(rows()).toHaveLength(2));
    expect(listCalls().at(-1)).toEqual({ limit: 50, cursor: "after-d1" });
    expect(screen.queryByTestId("admin-downloads-more")).not.toBeInTheDocument();
  });

  it("counts the preset ranges in UTC days, as the server does", async () => {
    // Already the 10th in UTC, still the 9th here.
    const zone = process.env.TZ;
    process.env.TZ = "America/Los_Angeles";
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-12-10T01:00:00Z"));
    try {
      respond(() => page([]));
      renderPage();
      await userEvent.click(screen.getByTestId("admin-downloads-range"));
      await userEvent.click(await screen.findByTestId("admin-downloads-range-30"));
      await waitFor(() => expect(search).toBe("?from=2026-11-10"));
    } finally {
      vi.useRealTimers();
      if (zone === undefined) delete process.env.TZ;
      else process.env.TZ = zone;
    }
  });

  it("says what is not recorded", async () => {
    respond(() => page([]));
    renderPage();
    expect(await screen.findByTestId("admin-downloads-empty")).toHaveTextContent(
      "No downloads recorded",
    );
    expect(screen.getByTestId("admin-downloads-notes")).toHaveTextContent("Not recorded");
  });

  it("does not call the list empty once a refresh has failed", async () => {
    respond(() => page([]));
    renderPage();
    await screen.findByTestId("admin-downloads-empty");

    mocked.mockRejectedValue(new Error("down"));
    await userEvent.click(screen.getByTestId("admin-downloads-refresh"));

    expect(await screen.findByTestId("admin-downloads-error")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-downloads-empty")).not.toBeInTheDocument();
  });

  it("shows no empty state before the first read answers, nor after it fails", async () => {
    let fail: (reason: Error) => void = () => {};
    mocked.mockImplementation(
      () =>
        new Promise((_resolve, reject) => {
          fail = reject;
        }),
    );
    renderPage();
    await waitFor(() => expect(listCalls()).toHaveLength(1));
    expect(screen.queryByTestId("admin-downloads-empty")).not.toBeInTheDocument();

    fail(new Error("down"));

    expect(await screen.findByTestId("admin-downloads-error")).toBeInTheDocument();
    expect(screen.queryByTestId("admin-downloads-empty")).not.toBeInTheDocument();
  });

  it("titles an empty filtered list as no match, not as nothing recorded", async () => {
    respond(() => page([]));
    renderPage("/admin/downloads?type=sbom");
    const empty = await screen.findByTestId("admin-downloads-empty");
    expect(empty).toHaveTextContent("No download matches");
    expect(empty).not.toHaveTextContent("No downloads recorded");
  });

  it("offers archived projects in the project filter", async () => {
    // Answers as the server does: an archived project only when asked for.
    mocked.mockImplementation((url: string, config?: unknown) => {
      const params = (config as { params?: Record<string, unknown> } | undefined)?.params ?? {};
      if (url === LIST) return Promise.resolve({ data: page([]) });
      if (url === "/v1/projects") {
        const items = params.include_archived
          ? [{ id: PROJECT_ID, name: "retired-app", slug: "retired-app" }]
          : [];
        return Promise.resolve({ data: { total: items.length, items } });
      }
      return Promise.reject(new Error(`unexpected ${url}`));
    });
    renderPage();

    await userEvent.click(screen.getByTestId("admin-downloads-project"));

    expect(await screen.findByTestId("admin-downloads-project-option")).toHaveTextContent(
      "retired-app",
    );
  });
});
