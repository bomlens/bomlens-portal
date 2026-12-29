/**
 * Failed sign-ins E2E: a failure made on the sign-in screen shows up for a
 * super admin, and the tables link on to the account. The tables themselves
 * are fixed in the browser, since what a live stack has counted depends on the
 * specs that ran before.
 *
 * Pre-requisites: the docker-compose dev stack.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";
import { report } from "../unit/features/admin/sign-in-failures/fixtures";

test.describe("@critical admin sign-in failures", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("periods, addresses and the way to an account", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["admin-e2e-sign-in-failures"], superAdmin: true });
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await page.route("**/v1/admin/sign-in-failures?*", (route) => route.fulfill({ json: report() }));

    const failures = await new PortalPage(page).gotoAdminSignInFailures();
    expect(await failures.addresses()).toEqual(["203.0.113.7"]);
    expect(await failures.periodCount()).toBe(2);
    await failures.openAccount("first+last@example.com");
    await expect(page.getByTestId("admin-users-page")).toBeVisible();
    // Opening the account adds one entry, so one step back returns here. The
    // search box writes to the address 300 ms after the screen opens.
    await page.waitForTimeout(600);
    await page.goBack();
    await expect(page).toHaveURL(/\/admin\/sign-in-failures/);
    await failures.expectSettled();
  });

  test("the real API counts a wrong password", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["admin-e2e-sign-in-failures"], superAdmin: true });
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.submitLoginExpectingError(seed.email, "not the password 1");
    await auth.expectAlert();
    await auth.login(seed.email, seed.password);

    const failures = await new PortalPage(page).gotoAdminSignInFailures();
    // Counts are saved every fifteen seconds.
    await expect(async () => {
      await page.getByTestId("admin-sign-in-failures-refresh").click();
      await failures.expectSettled();
      expect(await failures.accountsWithFailures()).toContain(seed.email);
    }).toPass({ timeout: 25_000 });
    await failures.choosePeriod(1);
    expect(await failures.periodCount()).toBe(24);
  });
});
