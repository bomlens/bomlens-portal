/**
 * Download history E2E against the real API: download a report, then find it in
 * the organization-wide list by project and type.
 *
 * Pre-requisites: the docker-compose dev stack.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";

// Unique per run, so picking by name finds this run's project.
const PROJECT = `admin-e2e-downloads-${Date.now()}`;

test.describe("@critical admin download history", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a downloaded NOTICE file is listed, narrowed by project and type", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: [PROJECT], superAdmin: true });
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    // The NOTICE file is made from whatever the project holds, so it needs no
    // finished scan. The request carries the signed-in session's token.
    const signedIn = page.waitForRequest((request) =>
      Boolean(request.headers()["authorization"]),
    );
    await page.reload();
    const request = await signedIn;
    const api = new URL(request.url());
    const response = await page.request.get(
      `${api.origin}/v1/projects/${seed.project_ids[0]}/notice?format=text`,
      { headers: { authorization: request.headers()["authorization"] } },
    );
    expect(response.status()).toBe(200);

    const screen = await new PortalPage(page).gotoAdminDownloads();
    await screen.chooseProject(seed.project_names[0]);
    await screen.chooseType("notice");
    const rows = await screen.rowTexts();
    expect(rows.length).toBeGreaterThan(0);
    expect(rows[0]).toContain(seed.email);
    expect(rows[0]).toContain(seed.project_names[0]);

    await screen.chooseType("sbom");
    await expect(page.getByTestId("admin-downloads-empty")).toBeVisible();
    expect(new URL(page.url()).searchParams.get("type")).toBe("sbom");
  });
});
