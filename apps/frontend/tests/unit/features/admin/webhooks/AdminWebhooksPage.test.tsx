import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter, useLocation } from "react-router-dom";
import { beforeEach, describe, expect, it, vi } from "vitest";

import { ToastProvider } from "@/components/primer/toast";
import { AdminWebhooksPage } from "@/features/admin/webhooks/AdminWebhooksPage";
import {
  listWebhookDeliveries,
  type WebhookDeliveryItem,
} from "@/features/admin/webhooks/api/adminWebhooksApi";
import { ProblemError } from "@/lib/problem";

vi.mock("@/features/admin/webhooks/api/adminWebhooksApi", async (original) => ({
  ...(await original<object>()),
  listWebhookDeliveries: vi.fn(),
}));

const mocked = vi.mocked(listWebhookDeliveries);

function item(over: Partial<WebhookDeliveryItem>): WebhookDeliveryItem {
  return {
    id: "1",
    provider: "github",
    delivery_id: "d-1",
    event_type: "push",
    received_at: "2026-12-01T00:00:00Z",
    outcome: "enqueued",
    kind: "scan",
    project_id: "p-1",
    project_name: "Alpha",
    enqueued_scan_id: "abcdef12-0000-0000-0000-000000000000",
    redelivery_reprocesses: false,
    redelivery_refused: false,
    ...over,
  };
}

function page(items: WebhookDeliveryItem[]) {
  return {
    items,
    total: items.length,
    page: 1,
    page_size: 50,
    has_more: false,
  };
}

let search = "";
function Location() {
  search = useLocation().search;
  return null;
}

function mount(url = "/admin/webhooks") {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <ToastProvider>
        <MemoryRouter initialEntries={[url]}>
          <AdminWebhooksPage />
          <Location />
        </MemoryRouter>
      </ToastProvider>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  mocked.mockReset();
  mocked.mockResolvedValue(page([item({})]));
});

describe("AdminWebhooksPage", () => {
  it("shows the refused-delivery note with an empty list", async () => {
    mocked.mockResolvedValue(page([]));
    mount();
    expect(await screen.findByTestId("admin-webhooks-empty")).toBeVisible();
    expect(screen.getByTestId("admin-webhooks-refused-note")).toHaveTextContent(
      /wrong signature or token/,
    );
  });

  it("writes a chosen filter to the URL and asks for it", async () => {
    mount("/admin/webhooks?page=2");
    await userEvent.selectOptions(
      await screen.findByTestId("admin-webhooks-outcome"),
      "none",
    );
    await waitFor(() => expect(search).toBe("?outcome=none"));
    expect(mocked).toHaveBeenLastCalledWith(
      expect.objectContaining({ outcome: "none", page: 1 }),
    );
  });

  it("sends an unknown filter in the URL as written, not as all", async () => {
    mount("/admin/webhooks?outcome=nope&provider=other");
    await waitFor(() =>
      expect(mocked).toHaveBeenCalledWith(
        expect.objectContaining({ outcome: "nope", provider: "other" }),
      ),
    );
  });

  it("opens the advice for a delivery that a redelivery runs again", async () => {
    mocked.mockResolvedValue(
      page([
        item({
          outcome: "skipped_disk_full",
          enqueued_scan_id: null,
          redelivery_reprocesses: true,
        }),
      ]),
    );
    mount();
    await userEvent.click(await screen.findByTestId("admin-webhooks-row"));
    expect(
      screen.getByTestId("admin-webhooks-drawer-action"),
    ).toHaveTextContent("Free disk space.");
    expect(
      screen.getByTestId("admin-webhooks-drawer-redelivery"),
    ).toHaveTextContent("The portal processes it again.");
    expect(
      screen.getByTestId("admin-webhooks-drawer-delivery-id"),
    ).toHaveTextContent("d-1");
  });

  it("shows an outcome it does not know as sent", async () => {
    mocked.mockResolvedValue(page([item({ outcome: "brand_new" })]));
    mount();
    await waitFor(() =>
      expect(screen.getByTestId("admin-webhooks-row")).toHaveTextContent(
        "brand_new",
      ),
    );
  });

  it("links the project and the scan", async () => {
    mount();
    expect(await screen.findByRole("link", { name: "Alpha" })).toHaveAttribute(
      "href",
      "/projects/p-1",
    );
    expect(screen.getByTestId("admin-webhooks-scan-link")).toHaveAttribute(
      "href",
      "/scans/abcdef12-0000-0000-0000-000000000000",
    );
  });

  it("chooses an outcome after the rows are drawn", async () => {
    mount();
    await screen.findByTestId("admin-webhooks-row");
    await userEvent.selectOptions(
      screen.getByTestId("admin-webhooks-outcome"),
      "ignored",
    );
    await waitFor(() => expect(search).toBe("?outcome=ignored"));
  });

  it.each(["{Enter}", " "])("opens a focused row with %j", async (key) => {
    mount();
    (await screen.findByTestId("admin-webhooks-row")).focus();
    await userEvent.keyboard(key);
    expect(
      await screen.findByTestId("admin-webhooks-drawer-delivery-id"),
    ).toHaveTextContent("d-1");
  });

  it("shows a failed request as an error, not as an empty list", async () => {
    mocked.mockRejectedValue(new Error("boom"));
    mount();
    expect(await screen.findByTestId("admin-webhooks-error")).toBeVisible();
    expect(screen.queryByTestId("admin-webhooks-empty")).toBeNull();
    expect(screen.queryByTestId("admin-webhooks-clear-filters")).toBeNull();
  });

  it("says a refused filter is the address's fault and clears it", async () => {
    mocked.mockRejectedValueOnce(
      new ProblemError("Unprocessable", {
        status: 422,
        title: "Unprocessable",
        detail: "",
        problem: null,
      }),
    );
    mount("/admin/webhooks?outcome=nope");
    expect(await screen.findByTestId("admin-webhooks-error")).toHaveTextContent(
      "A filter value in this address is not valid.",
    );
    await userEvent.click(screen.getByTestId("admin-webhooks-clear-filters"));
    await waitFor(() => expect(search).toBe(""));
    expect(await screen.findByTestId("admin-webhooks-row")).toBeVisible();
  });

  it("keeps an unknown URL value among the choices", async () => {
    mount("/admin/webhooks?outcome=nope&provider=other");
    await screen.findByTestId("admin-webhooks-row");
    expect(screen.getByTestId("admin-webhooks-outcome")).toHaveValue("nope");
    expect(screen.getByTestId("admin-webhooks-provider")).toHaveValue("other");
  });

  it("reads all in the URL as no filter", async () => {
    mount("/admin/webhooks?outcome=all&provider=all");
    await screen.findByTestId("admin-webhooks-row");
    expect(mocked).toHaveBeenLastCalledWith(
      expect.objectContaining({ outcome: "", provider: "" }),
    );
  });

  it("narrows to the project from the drawer", async () => {
    mount();
    await userEvent.click(await screen.findByTestId("admin-webhooks-row"));
    await userEvent.click(
      screen.getByTestId("admin-webhooks-drawer-filter-project"),
    );
    await waitFor(() => expect(search).toBe("?project_id=p-1"));
    expect(screen.queryByTestId("admin-webhooks-drawer")).toBeNull();
  });

  it("says a redelivery would be refused", async () => {
    mocked.mockResolvedValue(
      page([
        item({
          outcome: "skipped_disk_full",
          enqueued_scan_id: null,
          redelivery_refused: true,
        }),
      ]),
    );
    mount();
    await userEvent.click(await screen.findByTestId("admin-webhooks-row"));
    expect(
      screen.getByTestId("admin-webhooks-drawer-action"),
    ).toHaveTextContent("does not accept this webhook now");
    expect(
      screen.getByTestId("admin-webhooks-drawer-redelivery"),
    ).toHaveTextContent("refused (401)");
  });

  it("links the guide where a resend may be a new delivery", async () => {
    mocked.mockResolvedValue(
      page([item({ outcome: "skipped_active_scan", enqueued_scan_id: null })]),
    );
    mount();
    await userEvent.click(await screen.findByTestId("admin-webhooks-row"));
    expect(screen.getByTestId("admin-webhooks-drawer-guide")).toHaveAttribute(
      "href",
      expect.stringMatching(
        /docs\/ci-integration\/webhooks#redeliver-skipped-active-scan$/,
      ),
    );
  });
});
