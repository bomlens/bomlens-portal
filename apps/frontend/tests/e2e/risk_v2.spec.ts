/**
 * Risk v2 on the Overview tab and the dashboard's service view (stage 3, unit
 * 3-12), against the docker-compose dev stack. `RISK_V2_ENABLED` is off there,
 * so the harness adds `risk_v2` to the server's answers; services answer from
 * the services stub. Sign-in, projects and the rest are the real stack.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import type { RiskV2 } from "@/features/risk/riskVocabulary";

import { AuthHarness } from "../_harness/auth";
import { RiskV2Harness } from "../_harness/RiskV2Harness";
import { seedE2eUser } from "../_harness/seed";
import { ServicesHarness } from "../_harness/ServicesHarness";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

const RISK: RiskV2 = {
  model: "v2",
  overall: 62,
  unknown_axes: 2,
  axes: [
    { axis: "dependency", state: "covered", score: 62, reason: null },
    { axis: "secret", state: "failed", score: null, reason: "failed" },
    { axis: "runtime", state: "never", score: null, reason: "never" },
    { axis: "license", state: "stale", score: 25, reason: null },
  ],
};

async function expectNoAxeViolations(page: Page) {
  await page.waitForFunction(() =>
    document.getAnimations().every((a) => a.playState !== "running"),
  );
  const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

test.describe("@services risk v2", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  for (const theme of THEMES) {
    test(`overview and dashboard show v2 in the ${theme} theme`, async ({
      page,
    }) => {
      const seed = seedE2eUser({
        projectNames: ["risk-v2-screens"],
        extraMembers: 1,
        extraTeamAdmin: true,
      });
      const admin = seed.extra_members!.find((m) => m.role === "group_admin")!;
      const projectId = seed.project_ids[0];

      await pinTheme(page, theme);
      const services = new ServicesHarness(page);
      await services.stubServices({
        actor: {
          id: admin.user_id,
          isSuperuser: true,
          teams: [{ id: seed.team_id, name: seed.team_name }],
        },
        projects: [
          {
            id: projectId,
            name: seed.project_names[0],
            slug: seed.project_names[0],
            team_id: seed.team_id,
            team_name: seed.team_name,
          },
        ],
      });
      const risk = new RiskV2Harness(page);
      await risk.stubRiskV2(RISK);

      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(admin.email, seed.password);
      await services.openFromSidebar();
      const id = await services.createService({
        name: "Web shop",
        exposure: "internet",
        environment: "production",
      });
      await services.linkProject(projectId);

      await risk.openOverview(projectId);
      await expectThemeApplied(page, theme);
      await risk.expectVersions("62");
      await risk.expectUnknownChecks(2);
      await risk.expectAxis("dependency", { score: "62" });
      await risk.expectAxis("secret", { reason: "failed" });
      await risk.expectAxis("runtime", { reason: "never" });
      await expectNoAxeViolations(page);

      await risk.openDashboard();
      await risk.expectDashboardService(id, "62");
      await expectNoAxeViolations(page);
      await risk.openDashboardService(id);
    });
  }

  for (const [name, on] of [
    ["both off", { services: false, risk_v2: false }],
    ["only services on", { services: true, risk_v2: false }],
    ["only risk v2 on", { services: false, risk_v2: true }],
  ] as const) {
    test(`with ${name} the dashboard has no service view`, async ({ page }) => {
      const seed = seedE2eUser({ projectNames: ["risk-v2-off"] });
      const risk = new RiskV2Harness(page);
      await risk.stubFeatures(on);
      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(seed.email, seed.password);
      await risk.openDashboard();
      await risk.expectNoDashboardServices();
    });
  }
});
