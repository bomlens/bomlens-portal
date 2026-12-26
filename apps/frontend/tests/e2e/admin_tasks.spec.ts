/**
 * Scheduled task history E2E: the list, the state filter and the cause in the
 * drawer. The API responses are fixed in the browser, since which task is late
 * or failed on a live stack depends on the time the run starts.
 *
 * Pre-requisites (auto-skip otherwise): the docker-compose dev stack.
 */
import { expect, test, type Page } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { list, run, task } from "../unit/features/admin/tasks/fixtures";

function tryAcquireSeed(
  testInfo: import("@playwright/test").TestInfo,
): SeedSummary | null {
  try {
    return seedE2eUser({ projectNames: ["admin-e2e-tasks"], superAdmin: true });
  } catch (err) {
    testInfo.skip(
      true,
      `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return null;
  }
}

const FAILED = task({
  name: "trivy-db-refresh-weekly",
  state: "failed",
  needs_attention: true,
  last_run: run({ id: "bad", outcome: "failed", error: "ValueError: database download failed" }),
});

async function fixResponses(page: Page): Promise<void> {
  await page.route("**/v1/admin/tasks/schedules", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: { "access-control-allow-origin": "*" },
      body: JSON.stringify(list([FAILED, task()])),
    }),
  );
  await page.route("**/v1/admin/tasks/runs?*", (route) =>
    route.fulfill({
      status: 200,
      contentType: "application/json",
      headers: { "access-control-allow-origin": "*" },
      body: JSON.stringify({ items: [FAILED.last_run], has_more: false, next_cursor: null }),
    }),
  );
}

test.describe("@critical admin scheduled tasks", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("list, filter by state, and read the cause", async ({ page }, testInfo) => {
    const seed = tryAcquireSeed(testInfo);
    if (seed === null) return;
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await fixResponses(page);

    const tasks = await new PortalPage(page).gotoAdminTasks();
    expect(await tasks.listNames()).toEqual([
      "trivy-db-refresh-weekly",
      "kev-catalog-refresh-daily",
    ]);
    expect(await tasks.beatState()).toBe("ok");

    await tasks.filterBy("failed");
    expect(await tasks.listStates()).toEqual(["failed"]);

    await tasks.openTask("trivy-db-refresh-weekly");
    expect(await tasks.actionText()).toContain("task ID");
    await expect(page.getByTestId("admin-task-run-error")).toContainText("download failed");
  });

  test("the real API answers the screen", async ({ page }, testInfo) => {
    const seed = tryAcquireSeed(testInfo);
    if (seed === null) return;
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const tasks = await new PortalPage(page).gotoAdminTasks();
    expect((await tasks.listNames()).length).toBeGreaterThan(30);
  });
});
