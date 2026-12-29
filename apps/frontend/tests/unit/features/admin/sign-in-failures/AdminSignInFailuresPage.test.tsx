import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AdminSignInFailuresPage } from "@/features/admin/sign-in-failures/AdminSignInFailuresPage";
import { api } from "@/lib/api";
import { ProblemError } from "@/lib/problem";

import { EMPTY, report } from "./fixtures";

vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { get: vi.fn() },
}));

const mocked = vi.mocked(api.get);

function renderPage(path = "/admin/sign-in-failures") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <AdminSignInFailuresPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const cells = (row: HTMLElement) =>
  within(row)
    .getAllByRole("cell")
    .slice(1)
    .map((cell) => cell.textContent);

describe("AdminSignInFailuresPage", () => {
  beforeEach(() => {
    mocked.mockReset();
  });

  it("shows the newest period first and every way an attempt ended", async () => {
    mocked.mockResolvedValue({ data: report() });
    renderPage();
    const rows = within(await screen.findByTestId("sign-in-failure-periods")).getAllByRole("row");
    expect(rows.map((row) => row.querySelector("time")?.dateTime)).toEqual([
      "2026-03-04T00:00:00Z",
      "2026-03-03T00:00:00Z",
    ]);
    expect(cells(rows[0])).toEqual(["1,200", "3", "4", "50", "1,257"]);
    expect(cells(rows[1])).toEqual(["0", "0", "0", "0", "0"]);
    // A UTC day names the same day in every time zone.
    expect(rows[0]).toHaveTextContent("Mar 4, 2026");
    expect(mocked).toHaveBeenCalledWith("/v1/admin/sign-in-failures", { params: { days: 7 } });
  });

  it("lists addresses and accounts, and what has no line of its own", async () => {
    mocked.mockResolvedValue({ data: report() });
    renderPage();
    expect(cells(await screen.findByTestId("sign-in-failure-address"))).toEqual([
      "900", "0", "0", "50", "950",
    ]);
    const account = screen.getByTestId("sign-in-failure-account");
    expect(cells(account)).toEqual(["80", "3", "4", "87"]);
    expect(account).toHaveTextContent("First Last · Inactive");
    expect(within(account).getByRole("link")).toHaveAttribute(
      "href",
      "/admin/users?user=00000000-0000-4000-8000-000000000001",
    );
    const rest = (name: string) => cells(screen.getByTestId(`rest-${name}`));
    expect(rest("other-addresses")).toEqual(["27"]);
    expect(rest("unknown")).toEqual(["1,100"]);
    expect(rest("unresolved")).toEqual(["12"]);
    expect(rest("other_accounts")).toEqual(["8"]);
    expect(screen.getByText("Most failures first, showing 1 of 31 on record.")).toBeInTheDocument();
    expect(screen.getByTestId("sign-in-failure-address-note")).toHaveTextContent("X-Forwarded-For");
  });

  it("asks for the period in the URL and for the one that is chosen", async () => {
    mocked.mockResolvedValue({ data: report({ period: "hour" }) });
    renderPage("/admin/sign-in-failures?days=1");
    await screen.findByTestId("sign-in-failure-periods");
    expect(mocked).toHaveBeenLastCalledWith("/v1/admin/sign-in-failures", { params: { days: 1 } });
    // An hour is a moment, shown with the reader's offset.
    expect(screen.getByTestId("sign-in-failure-periods")).toHaveTextContent("UTC");
    await userEvent.click(screen.getByTestId("admin-sign-in-failures-days-90"));
    await waitFor(() =>
      expect(mocked).toHaveBeenLastCalledWith("/v1/admin/sign-in-failures", {
        params: { days: 90 },
      }),
    );
  });

  it("says there were none instead of showing empty tables", async () => {
    mocked.mockResolvedValue({ data: EMPTY });
    renderPage();
    expect(await screen.findByTestId("admin-sign-in-failures-empty")).toBeInTheDocument();
    expect(screen.queryByRole("table")).toBeNull();
  });

  const TOO_SLOW = "urn:trustedoss:problem:sign_in_failures_too_slow";
  it.each([
    [503, TOO_SLOW, "Choose a shorter period", 1],
    [503, "about:blank", "Something went wrong", 2],
    [500, "about:blank", "Something went wrong", 2],
  ])("explains a %i of type %s and shows no counts", async (status, type, text, calls) => {
    const problem = { type, title: "", status, detail: "", instance: "" };
    mocked.mockRejectedValue(new ProblemError("no", { status, title: "", detail: "", problem }));
    renderPage();
    expect(
      await screen.findByTestId("admin-sign-in-failures-error", {}, { timeout: 4000 }),
    ).toHaveTextContent(text);
    // Only a failure that may pass is asked again.
    expect(mocked).toHaveBeenCalledTimes(calls);
    expect(screen.queryByRole("table")).toBeNull();
    expect(screen.queryByTestId("admin-sign-in-failures-empty")).toBeNull();
  });
});
