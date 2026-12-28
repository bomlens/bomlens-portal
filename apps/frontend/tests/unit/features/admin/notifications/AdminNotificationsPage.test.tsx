import { focusManager, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { AdminNotificationsPage } from "@/features/admin/notifications/AdminNotificationsPage";
import { api } from "@/lib/api";

import { channel, delivery, page } from "./fixtures";

vi.mock("@/lib/api", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/api")>()),
  api: { get: vi.fn() },
}));

const mocked = vi.mocked(api.get);

const REFUSED = delivery({
  id: "bad",
  status: "permanent",
  channels: [
    channel({
      channel: "email",
      state: "permanent",
      sent: 2,
      permanent: 1,
      codes: ["recipient_rejected"],
      statuses: { recipient_rejected: [550] },
    }),
    channel({ channel: "teams", state: "not_configured", sent: 0, not_configured: 1 }),
  ],
});

/** Answers by the `status` asked for. */
function respond(
  failed = [REFUSED],
  everything = [REFUSED, delivery()],
  unrecorded: ReturnType<typeof delivery>[] = [],
) {
  mocked.mockImplementation((_url: string, config?: unknown) => {
    const { status } = (config as { params: Record<string, unknown> }).params;
    const items =
      status === "failed" ? failed : status === "no_record" ? unrecorded : everything;
    return Promise.resolve({ data: page(items) });
  });
}

function renderPage(path = "/admin/notifications") {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={client}>
      <MemoryRouter initialEntries={[path]}>
        <AdminNotificationsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const statuses = () =>
  screen
    .queryAllByTestId("admin-notifications-row")
    .map((row) => row.getAttribute("data-status"));

describe("AdminNotificationsPage", () => {
  beforeEach(() => {
    mocked.mockReset();
  });

  it("opens on the failures and says what to check", async () => {
    respond();
    renderPage();
    await waitFor(() => expect(statuses()).toEqual(["permanent"]));
    expect(mocked).toHaveBeenCalledWith("/v1/admin/notifications/deliveries", {
      params: { status: "failed", limit: 50 },
    });
    const email = screen.getByTestId("admin-notifications-channel-email");
    expect(email).toHaveTextContent("sent to 2, 1 refused");
    expect(email).toHaveTextContent("Recipient refused 550");
    // What to check is not in the row, which stays one line.
    expect(screen.queryByText("Check that the recipient addresses still exist.")).toBeNull();
    expect(screen.getByTestId("admin-notifications-channel-teams")).toHaveTextContent(
      "Not configured",
    );
  });

  it("says what to check in the drawer, each number with its own code", async () => {
    respond([
      delivery({
        status: "temporary",
        run_outcome: "succeeded",
        channels: [
          channel({
            channel: "email",
            state: "temporary",
            sent: 0,
            permanent: 1,
            temporary: 1,
            codes: ["recipient_rejected", "recipient_deferred"],
            statuses: { recipient_rejected: [550], recipient_deferred: [451] },
          }),
        ],
      }),
    ]);
    renderPage();
    await userEvent.click(await screen.findByTestId("admin-notifications-row"));
    const drawer = await screen.findByTestId("admin-notification-drawer");
    expect(drawer).toHaveTextContent("Recipient refused 550 Check that the recipient");
    expect(drawer).toHaveTextContent("Recipient put off 451 The mail server asked");
    expect(screen.getByTestId("admin-notification-next")).toHaveTextContent(
      "no further attempt is scheduled",
    );
  });

  it("words an outcome it does not know", async () => {
    respond([
      delivery({
        status: "temporary",
        run_outcome: "lost" as never,
        channels: [channel({ state: "temporary", sent: 0, temporary: 1, codes: ["timeout"] })],
      }),
    ]);
    renderPage();
    await userEvent.click(await screen.findByTestId("admin-notifications-row"));
    expect(await screen.findByTestId("admin-notification-next")).toHaveTextContent(
      "How the latest attempt ended is not known.",
    );
  });

  it("says a channel was not tried, without a count", async () => {
    respond([
      delivery({
        status: "permanent",
        channels: [
          channel({ state: "permanent", sent: 0, permanent: 1, codes: ["not_tried"] }),
        ],
      }),
    ]);
    renderPage();
    const line = await screen.findByTestId("admin-notifications-channel-slack");
    expect(line).toHaveTextContent("Slack: Not tried");
  });

  it("changes both ends of the period at once", async () => {
    respond();
    renderPage("/admin/notifications?show=all&from=2026-12-01&to=2026-12-02");
    await waitFor(() => expect(statuses()).toHaveLength(2));
    mocked.mockClear();
    await userEvent.click(screen.getByTestId("admin-notifications-range"));
    await userEvent.click(await screen.findByTestId("admin-notifications-range-7"));
    await waitFor(() => expect(mocked).toHaveBeenCalled());
    const { params } = mocked.mock.calls.at(-1)?.[1] as { params: Record<string, string> };
    // "Last 7 days" moves the start and clears the end.
    expect(params.from).toBeDefined();
    expect(params.from).not.toBe("2026-12-01T00:00:00Z");
    expect(params.to).toBeUndefined();
  });

  it("says a channel may be incomplete when an earlier result was lost", async () => {
    const lost = delivery({
      status: "no_record",
      channels: [channel({ channel: "slack", state: "no_record", sent: 1 })],
    });
    respond([], [lost]);
    renderPage("/admin/notifications?show=all");
    await waitFor(() => expect(statuses()).toEqual(["no_record"]));
    await userEvent.click(screen.getByTestId("admin-notifications-row"));
    expect(await screen.findByTestId("admin-notification-drawer")).toHaveTextContent(
      "An earlier attempt left no result, so this may be incomplete.",
    );
  });

  it("does not say all got through when some left no record", async () => {
    const unknown = delivery({ id: "unknown", status: "no_record", channels: [] });
    respond([], [delivery(), unknown], [unknown]);
    renderPage();
    await screen.findByTestId("admin-notifications-empty-unrecorded");
    expect(screen.queryByTestId("admin-notifications-empty-no_failures")).toBeNull();
    await userEvent.click(screen.getByTestId("admin-notifications-show-unrecorded"));
    await waitFor(() => expect(statuses()).toEqual(["no_record"]));
  });

  it("shows an error when the history cannot be read a second time", async () => {
    mocked.mockImplementation((_url: string, config?: unknown) => {
      const { status } = (config as { params: Record<string, unknown> }).params;
      return status === "failed"
        ? Promise.resolve({ data: page([]) })
        : Promise.reject(new Error("down"));
    });
    renderPage();
    await screen.findByTestId("admin-notifications-error");
  });

  it("asks for everything, by channel and period, from the URL", async () => {
    respond();
    renderPage(
      "/admin/notifications?show=all&channel=email&kind=scan_failed&from=2026-12-01&to=2026-12-02",
    );
    await waitFor(() => expect(statuses()).toHaveLength(2));
    expect(mocked).toHaveBeenCalledWith("/v1/admin/notifications/deliveries", {
      params: {
        limit: 50,
        channel: "email",
        kind: "scan_failed",
        from: "2026-12-01T00:00:00Z",
        to: "2026-12-02T23:59:59.999999Z",
      },
    });
    await userEvent.click(screen.getByTestId("admin-notifications-status-failed"));
    await waitFor(() => expect(statuses()).toEqual(["permanent"]));
  });

  it("tells no failures from nothing sent", async () => {
    respond([], [delivery()]);
    const first = renderPage();
    await screen.findByTestId("admin-notifications-empty-no_failures");
    first.unmount();

    respond([], []);
    renderPage();
    await screen.findByTestId("admin-notifications-empty-nothing");
  });

  it("says a filtered list is only filtered", async () => {
    respond([], []);
    renderPage("/admin/notifications?channel=teams");
    await screen.findByTestId("admin-notifications-empty-filtered");
    expect(mocked).toHaveBeenCalledTimes(1);
  });

  it("does not judge a run that left no record", async () => {
    respond([], [delivery({ status: "no_record", kind: null, channels: [] })]);
    renderPage("/admin/notifications?show=all");
    await waitFor(() => expect(statuses()).toEqual(["no_record"]));
    expect(screen.getByTestId("admin-notifications-row")).toHaveTextContent("No delivery result");
  });

  it("asks again on return, and never on a timer", async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      respond();
      const client = new QueryClient({
        defaultOptions: { queries: { retry: false, staleTime: 3_600_000 } },
      });
      const show = () =>
        render(
          <QueryClientProvider client={client}>
            <MemoryRouter initialEntries={["/admin/notifications"]}>
              <AdminNotificationsPage />
            </MemoryRouter>
          </QueryClientProvider>,
        );
      const first = show();
      await waitFor(() => expect(statuses()).toHaveLength(1));
      const asked = () => mocked.mock.calls.length;
      expect(asked()).toBe(1);

      await act(() => vi.advanceTimersByTimeAsync(10 * 60_000));
      expect(asked()).toBe(1);

      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });
      await waitFor(() => expect(asked()).toBe(2));

      first.unmount();
      show();
      await waitFor(() => expect(asked()).toBe(3));
    } finally {
      focusManager.setFocused(undefined);
      vi.useRealTimers();
    }
  });

  it("loads the next page", async () => {
    mocked.mockImplementation((_url: string, config?: unknown) => {
      const { cursor } = (config as { params: { cursor?: string } }).params;
      return Promise.resolve({
        data: cursor ? page([delivery({ id: "two" })]) : page([delivery()], "next"),
      });
    });
    renderPage("/admin/notifications?show=all");
    await userEvent.click(await screen.findByTestId("admin-notifications-more"));
    await waitFor(() => expect(statuses()).toHaveLength(2));
  });

  it.each([
    ["/admin/notifications?show=all", "nothing"],
    // The default view, whose wording comes from two more reads.
    ["/admin/notifications", "nothing"],
  ])("does not call the list empty once a refresh has failed (%s)", async (path, kind) => {
    respond([], []);
    renderPage(path);
    await screen.findByTestId(`admin-notifications-empty-${kind}`);

    mocked.mockRejectedValue(new Error("down"));
    await userEvent.click(screen.getByTestId("admin-notifications-refresh"));

    expect(await screen.findByTestId("admin-notifications-error")).toBeInTheDocument();
    expect(
      screen.queryByTestId(`admin-notifications-empty-${kind}`),
    ).not.toBeInTheDocument();
  });
});
