/**
 * Notification delivery E2E: the failures first, then everything. The list is
 * fixed in the browser, since the dev stack sends nothing outward.
 *
 * Pre-requisites: the docker-compose dev stack.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";
import { channel, delivery, page as pageOf } from "../unit/features/admin/notifications/fixtures";

const REFUSED = delivery({
  id: "bad",
  status: "permanent",
  channels: [
    channel({ state: "permanent", sent: 0, permanent: 1, codes: ["http_4xx"], statuses: { http_4xx: [404] } }),
  ],
});

test.describe("@critical admin notification delivery", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("failures first, then everything", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["admin-e2e-notifications"], superAdmin: true });
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await page.route("**/v1/admin/notifications/deliveries?*", (route) => {
      const failed = new URL(route.request().url()).searchParams.get("status") === "failed";
      return route.fulfill({
        json: pageOf(failed ? [REFUSED] : [REFUSED, delivery({ id: "good" })]),
      });
    });

    const screen = await new PortalPage(page).gotoAdminNotifications();
    expect(await screen.listStatuses()).toEqual(["permanent"]);
    expect(await screen.channelText("slack")).toContain("404");

    await screen.showResult("all");
    expect(await screen.listStatuses()).toEqual(["permanent", "sent"]);
  });

  test("the real API answers the screen", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["admin-e2e-notifications"], superAdmin: true });
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const screen = await new PortalPage(page).gotoAdminNotifications();
    await screen.showResult("all");
    await expect(page.getByTestId("admin-notifications-error")).toHaveCount(0);
  });
});
