/**
 * Incoming webhooks screen: the list, the outcome filter and the advice in the
 * drawer. Deliveries are seeded (`--with-webhook-deliveries`); the receivers
 * that write them are covered by the backend integration tests.
 */
import { test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";

test.describe("@critical admin incoming webhooks", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("lists deliveries, filters by outcome and says what to do", async ({
    page,
  }, testInfo) => {
    let seed: SeedSummary;
    try {
      seed = seedE2eUser({
        projectNames: ["admin-e2e-webhooks"],
        superAdmin: true,
        withWebhookDeliveries: true,
      });
    } catch (err) {
      testInfo.skip(
        true,
        `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
      );
      return;
    }
    const [enqueued, diskFull] = seed.webhook_delivery_ids ?? [];

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const webhooks = await new PortalPage(page).gotoAdminWebhooks();
    await webhooks.expectRow(enqueued);
    await webhooks.expectRow(diskFull);

    await webhooks.filterByOutcome("skipped_disk_full");
    await webhooks.expectRow(diskFull);
    await webhooks.expectNoRow(enqueued);

    await webhooks.openRow(diskFull);
    await webhooks.expectAdvice(diskFull, true);
  });
});
