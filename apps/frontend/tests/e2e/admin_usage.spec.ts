/**
 * Admin usage screen against the live stack.
 *
 * Pre-requisites (auto-skip otherwise): the dev compose stack, and python3
 * with a reachable DATABASE_URL for the seed helper.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";

test.describe("@critical admin usage", () => {
  test("a super admin reads the tables and the period stays in the URL", async ({
    page,
  }, testInfo) => {
    let seed: SeedSummary;
    try {
      seed = seedE2eUser({
        projectNames: ["admin-e2e-usage"],
        superAdmin: true,
        withScan: true,
      });
    } catch (err) {
      testInfo.skip(true, `seed precondition failed: ${String(err)}`);
      return;
    }

    const auth = new AuthHarness(page);
    await auth.clearAuthState();
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const usage = await new PortalPage(page).gotoAdminUsage();
    await expect(usage.monthRows()).toHaveCount(6);
    // The seeded scan is in the current month, the first row.
    await expect(usage.monthRows().first().locator('[data-col="scans"]')).not.toHaveText("0");

    await usage.selectPeriod("3");
    await expect(page).toHaveURL(/months=3/);
    await page.reload();
    await usage.expectMounted();
    await expect(usage.monthRows()).toHaveCount(3);
  });
});
