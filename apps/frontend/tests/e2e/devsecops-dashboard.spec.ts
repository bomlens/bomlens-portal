/**
 * The company-wide DevSecOps screens and the project evidence view, against
 * the docker-compose dev stack. Selectors live in
 * `tests/_harness/DevSecOpsDashboardHarness.ts`.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { DevSecOpsDashboardHarness } from "../_harness/DevSecOpsDashboardHarness";
import { ProjectDevSecOpsHarness } from "../_harness/ProjectDevSecOpsHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";

function acquireSeed(): SeedSummary {
  return seedE2eUser({
    projectNames: ["devsecops-dashboard"],
    extraMembers: 1,
    extraTeamAdmin: true,
  });
}

test.describe("@devsecops company-wide view", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a declaration on the project tab shows in the matrix, and the evidence reads as records", async ({
    page,
  }) => {
    const seed = acquireSeed();
    const admin = seed.extra_members?.find((m) => m.role === "group_admin");
    expect(admin).toBeDefined();
    const projectId = seed.project_ids[0];

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(admin!.email, seed.password);

    const tab = new ProjectDevSecOpsHarness(page);
    await tab.open(projectId);
    await tab.expandGate("iac");
    await tab.changeApplicability("iac", "No infrastructure code here");
    await tab.expectGateState("iac", "not_applicable");

    const dashboard = new DevSecOpsDashboardHarness(page);
    await dashboard.openFromSidebar();
    await dashboard.expectProjectRow(projectId);
    await dashboard.expectCellState(projectId, "iac", "not_applicable");
    await dashboard.expectCellState(projectId, "dast", "never");
    await dashboard.expectRowCellsLabelled(projectId);
    await dashboard.expectLevelThreeSplit();
    await dashboard.expectFailurePanel();
    await dashboard.pickFailureWindow(30);

    await dashboard.expectStateExcludesRow("stale", projectId);
    await dashboard.filterByState("not_applicable");
    await dashboard.expectProjectRow(projectId);

    await dashboard.openEvidenceFromOverview();
    await dashboard.expectNotCertificationNotice();
    await dashboard.expectEvidenceItemState("4.1.1", "out_of_scope");
    await dashboard.expectSecretDetectionUnlinked();

    await dashboard.open();
    await dashboard.openProjectFromRow(projectId);
    await tab.openEvidenceView();
    await dashboard.expectNotCertificationNotice();
    await dashboard.expectEvidenceItemState("4.1.4.2", "none");
    await dashboard.expectSecretDetectionUnlinked();
  });

  for (const language of ["en", "ko"]) {
    test(`a developer reaches the view from the sidebar at 1024 px (${language})`, async ({
      page,
    }) => {
      const seed = acquireSeed();
      await page.setViewportSize({ width: 1024, height: 800 });
      await page.addInitScript((value) => {
        window.localStorage.setItem("trustedoss.lang", value);
      }, language);

      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(seed.email, seed.password);

      const dashboard = new DevSecOpsDashboardHarness(page);
      await dashboard.openFromSidebar();
      await dashboard.expectProjectRow(seed.project_ids[0]);
      await dashboard.openProjectEvidence(seed.project_ids[0]);
      await dashboard.expectNotCertificationNotice();

      const tab = new ProjectDevSecOpsHarness(page);
      await tab.expectTabStripOnOneLine();
    });
  }
});
