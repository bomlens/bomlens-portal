/**
 * The period filter: what the server is asked for is the local time the screen
 * shows. Run in a zone away from UTC, or the conversion cannot be seen.
 */
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import {
  listWebhookDeliveries,
  withLocalOffset,
} from "@/features/admin/webhooks/api/adminWebhooksApi";
import { api } from "@/lib/api";

const zone = process.env.TZ;
beforeAll(() => {
  process.env.TZ = "America/New_York";
});
afterAll(() => {
  process.env.TZ = zone;
});

describe("webhook delivery range", () => {
  it("carries the browser's offset for that date", () => {
    expect(withLocalOffset("2026-01-15T09:30")).toBe(
      "2026-01-15T09:30:00-05:00",
    );
    expect(withLocalOffset("2026-07-15T09:30:45")).toBe(
      "2026-07-15T09:30:45-04:00",
    );
    process.env.TZ = "Asia/Kolkata";
    expect(withLocalOffset("2026-01-15T09:30")).toBe(
      "2026-01-15T09:30:00+05:30",
    );
    process.env.TZ = "America/New_York";
  });

  it("leaves anything else for the server to judge", () => {
    expect(withLocalOffset("2026-13-01T00:00")).toBe("2026-13-01T00:00");
    expect(withLocalOffset("yesterday")).toBe("yesterday");
  });

  it("is applied to both bounds of the request", async () => {
    const get = vi.spyOn(api, "get").mockResolvedValue({ data: {} });
    await listWebhookDeliveries({
      from: "2026-01-15T09:30",
      to: "2026-01-16T09:30",
      event_type: "push",
    });
    expect(get).toHaveBeenCalledWith("/v1/admin/webhook-deliveries", {
      params: {
        from: "2026-01-15T09:30:00-05:00",
        to: "2026-01-16T09:30:00-05:00",
        event_type: "push",
      },
    });
    get.mockRestore();
  });
});
