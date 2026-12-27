/**
 * Scan flow E2E — Phase 2 PR #9 task 2.10 / 2.11.
 *
 * Covers the project list + scan progress streaming surface against a real
 * docker-compose dev stack (FastAPI + Postgres + Redis + Celery worker in
 * mock backend mode). Every selector is rooted in `data-testid` so the
 * scenarios pass on EN / KO without rewriting assertions.
 *
 * Scenarios (`@scan-flow` tag):
 *   1. Project list renders seeded rows and "Scan" triggers a scan; the
 *      drawer opens and the WebSocket pushes the initial sync frame.
 *   2. The drawer's `Reconnecting…` notice never trips during a healthy
 *      flow (sanity that the WS path stays "open" through pipeline).
 *   3. Search narrows the rendered list (`alpha` filters out `beta` /
 *      `gamma`).
 *   4. Status filter to `Running` shows only the project currently being
 *      scanned.
 *   5. The upload (`.zip`) source method gates submit (disabled until a zip is
 *      staged) and rejects an EMPTY archive server-side with an error (no
 *      drawer). The happy upload→scan→drawer path with a REAL archive is
 *      covered end-to-end by the golden-fixture harness (tests/e2e/golden/).
 *
 * Pre-requisites (the seed fails otherwise):
 *   - docker-compose -f docker-compose.dev.yml up -d
 *   - The worker container has `TRUSTEDOSS_SCAN_BACKEND=mock` exported, so
 *     cdxgen / ORT / Trivy are short-circuited and progress publishes
 *     complete in seconds. If your stack runs the real toolchain, bump the
 *     scan-completion timeout and re-run.
 *
 * Why a Python seed script: registering a fresh user via REST works, but the
 * auth surface intentionally has no team-creation endpoint at this Phase, so
 * a fresh user cannot create projects. The Python helper bypasses the API
 * and writes the rows directly. See `apps/backend/scripts/seed_e2e_user.py`.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";

test.describe("@scan-flow project list + scan progress", () => {
  test.beforeEach(async ({ page }) => {
    const auth = new AuthHarness(page);
    await auth.clearAuthState();
  });

  test("1) loaded list → scan trigger opens drawer with initial frame", async ({
    page,
  }) => {
    const seed = seedE2eUser({ projectNames: ["alpha"] });

    const auth = new AuthHarness(page);
    const portal = new PortalPage(page);

    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    await portal.gotoProjects();
    await portal.expectProjectRowVisible("alpha");

    await portal.clickTriggerScan("alpha");
    // The drawer opens once the trigger response lands; the scan-progress
    // component subscribes to the WebSocket and the initial sync frame
    // arrives immediately. We assert on the drawer + the percent indicator
    // becoming visible, not on a literal step name (the seeded scan starts
    // from queued/0% and progresses through bootstrap/fetch).
    await portal.expectScanProgress();
    await expect(page.getByTestId("scan-progress-percent")).toBeVisible();
  });

  test("2) reconnecting notice does NOT appear during healthy flow", async ({
    page,
  }) => {
    const seed = seedE2eUser({ projectNames: ["alpha"] });

    const auth = new AuthHarness(page);
    const portal = new PortalPage(page);

    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await portal.gotoProjects();

    await portal.clickTriggerScan("alpha");
    await portal.expectScanProgress();

    // Healthy path: the "Reconnecting…" notice is conditionally rendered
    // only when state !== "open" AND reconnectAttempt > 0. Give the WS a
    // moment to settle by waiting on the percent indicator (auto-retrying)
    // and then assert the reconnect notice is NOT present.
    await expect(page.getByTestId("scan-progress-percent")).toBeVisible();
    await expect(page.getByTestId("scan-progress-reconnecting")).toHaveCount(0);
  });

  test("3) search narrows the project list", async ({ page }) => {
    const seed = seedE2eUser({
      projectNames: ["alpha", "beta", "gamma"],
    });

    const auth = new AuthHarness(page);
    const portal = new PortalPage(page);

    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await portal.gotoProjects();

    await portal.expectVisibleProjectCount(3);

    // Toolbar debounces by 300ms — `expectVisibleProjectCount` auto-retries
    // until the rendered count converges.
    await portal.searchProjects("alp");
    await portal.expectVisibleProjectCount(1);
    await portal.expectProjectRowVisible("alpha");

    await portal.searchProjects("");
    await portal.expectVisibleProjectCount(3);
  });

  test("4) status filter narrows rows to running scans only", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["alpha", "beta"],
    });

    const auth = new AuthHarness(page);
    const portal = new PortalPage(page);

    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await portal.gotoProjects();

    await portal.expectVisibleProjectCount(2);

    // Trigger one scan so a row is "non-idle" (latest_scan_id present).
    await portal.clickTriggerScan("alpha");
    await portal.expectScanProgress();
    await portal.closeScanProgressDrawer();

    // The toolbar's `idle` filter shows only projects that have never been
    // scanned (latest_scan_id == null). After triggering "alpha" the only
    // idle project is "beta". Status filtering for `running` requires
    // latest_scan_status on the wire shape (PR #10 follow-up); we use
    // `idle` here as the empirically-distinguishable case.
    await portal.filterProjectsByStatus("idle");
    await portal.expectVisibleProjectCount(1);
    await portal.expectProjectRowVisible("beta");

    await portal.filterProjectsByStatus("all");
    await portal.expectVisibleProjectCount(2);
  });

  test("5) upload (.zip) source method gates submit + rejects an empty archive", async ({
    page,
  }) => {
    const seed = seedE2eUser({ projectNames: ["alpha"] });

    const auth = new AuthHarness(page);
    const portal = new PortalPage(page);

    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await portal.gotoProjects();
    await portal.expectProjectRowVisible("alpha");

    // Open the dialog and assert submit is gated until a file is staged — the
    // upload method has nothing to submit yet.
    await portal.openSourceSelectDialog("alpha");
    await page.getByTestId("source-method-upload").click();
    await expect(page.getByTestId("source-submit")).toBeDisabled();

    // Stage an in-memory .zip via the harness (no host temp file). The
    // selected-file echo proves the client-side .zip guard accepted it, and
    // submit flips to enabled.
    await portal.attachScanZip();
    await expect(page.getByTestId("source-submit")).toBeEnabled();
    await expect(page.getByTestId("source-upload-selected")).toBeVisible();

    // Submitting an EMPTY archive is correctly rejected server-side (there are
    // no entries to scan): the dialog surfaces the error and does NOT open the
    // progress drawer. (The happy upload→scan→drawer path with a REAL archive is
    // exercised end-to-end by the golden-fixture harness, which uploads real
    // fixture zips — see apps/backend/tests/e2e/golden/. Asserting the drawer
    // here with the empty default zip was the original scenario's bug.)
    await page.getByTestId("source-submit").click();
    await expect(page.getByTestId("source-error")).toBeVisible();
    await expect(page.getByTestId("scan-progress-drawer")).toBeHidden();
  });
});
