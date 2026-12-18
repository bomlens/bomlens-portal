/**
 * The screens of the SCA verdict layer (stage 2b, unit 2b-14).
 *
 *   V1 - the Vulnerabilities tab marks a row the default branch resolved
 *        while a person had called it exploitable, that came back twice and
 *        whose deadline a person set; the drawer shows the resolution time,
 *        the recurrence count and the person's verdict.
 *   V2 - a project whose SCA gate has no default branch scan asks for a
 *        default branch on the Overview, and the hint opens Settings, where
 *        it shows again beside the field.
 *   V3 - a super admin sees the cutover panel on /admin/health: a count row
 *        per pair state and the consistency box.
 *   A  - each of those passes the accessibility scan in both themes.
 *
 * No baseline scan judges the e2e seed's findings, so they have no lifecycle
 * and no deadline: V1 and V2 patch the stage 2b fields onto the real
 * responses (`tests/_harness/ScaVerdictHarness.ts`); V3 reads the real
 * endpoint.
 * Selectors live in the harness.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { ScaVerdictHarness } from "../_harness/ScaVerdictHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

function acquireSeed(
  testInfo: TestInfo,
  opts: Parameters<typeof seedE2eUser>[0],
): SeedSummary | null {
  try {
    return seedE2eUser(opts);
  } catch (err) {
    testInfo.skip(
      true,
      `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return null;
  }
}

async function signIn(page: Page, seed: SeedSummary): Promise<PortalPage> {
  const auth = new AuthHarness(page);
  await auth.clearAuthState();
  await auth.gotoLogin();
  await auth.login(seed.email, seed.password);
  return new PortalPage(page);
}

async function axe(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(AXE_TAGS)
    .exclude(".tsqd-parent-container")
    .analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

function vulnerabilitySeed(name: string): Parameters<typeof seedE2eUser>[0] {
  return { projectNames: [name], withScan: true, vulnerabilityCount: 4 };
}

test.describe("@vulnerabilities SCA verdict layer screens", () => {
  test("V1) the list and the drawer show the lifecycle beside the person's verdict", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo, vulnerabilitySeed("sca-verdict-v1"));
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const portal = await signIn(page, seed);
    const verdict = new ScaVerdictHarness(page);
    const patched = await verdict.stubLifecycle(projectId);

    await portal.gotoProjectDetail(projectId, { tab: "vulnerabilities" });
    const row = await verdict.expectRowLifecycle();
    expect(patched()).not.toBeNull();
    expect(row).toEqual({ verdict: "exploitable", reopened: "2" });
    await verdict.expectRowPersonDeadline();

    await verdict.openFirstRowDrawer();
    expect(await verdict.expectDrawerLifecycle()).toEqual({
      verdict: "exploitable",
      reopened: "2",
    });
    expect(await verdict.drawerStatus()).toBe("fixed");
  });

  test("V2) a project without a default branch scan asks for a default branch", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo, { projectNames: ["sca-verdict-v2"] });
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const portal = await signIn(page, seed);
    const verdict = new ScaVerdictHarness(page);
    await verdict.stubNeedsDefaultBranch(projectId);

    await portal.gotoProjectDetail(projectId, { tab: "overview" });
    expect(await verdict.expectOverviewHint()).toBe("sca");
    await verdict.openSettingsFromHint();
    expect(new URL(page.url()).searchParams.get("tab")).toBe("settings");
    expect(await verdict.expectSettingsHint()).toBe("sca");
  });

  test("V3) a super admin sees the cutover panel on the health page", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo, {
      projectNames: ["sca-verdict-v3"],
      superAdmin: true,
    });
    if (seed === null) return;
    const portal = await signIn(page, seed);
    await portal.gotoAdminHealth();
    const verdict = new ScaVerdictHarness(page);
    const panel = await verdict.expectCutoverPanel();
    expect(["true", "false"]).toContain(panel.statesEnabled);
    for (const state of [
      "cut_over",
      "pending",
      "unlinked_rows",
      "no_baseline_scan",
      "stale_baseline_scan",
      "upload_only",
      "no_unit_target",
      "units_held",
      "states_disabled",
      "unit_already_judged",
    ]) {
      expect(await verdict.pairCount(state)).toBeGreaterThanOrEqual(0);
    }
    await verdict.expectConsistencyBox();
  });

  for (const theme of THEMES) {
    test(`A) the stage 2b screens pass the accessibility scan (${theme})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo, {
        ...vulnerabilitySeed("sca-verdict-a11y"),
        superAdmin: true,
      });
      if (seed === null) return;
      const projectId = seed.project_ids[0];
      await pinTheme(page, theme);
      const portal = await signIn(page, seed);
      const verdict = new ScaVerdictHarness(page);
      await verdict.stubLifecycle(projectId);
      await verdict.stubNeedsDefaultBranch(projectId);

      await portal.gotoProjectDetail(projectId, { tab: "vulnerabilities" });
      await expectThemeApplied(page, theme);
      await verdict.expectRowLifecycle();
      await axe(page);
      await verdict.openFirstRowDrawer();
      await verdict.expectDrawerLifecycle();
      await axe(page);

      await portal.gotoProjectDetail(projectId, { tab: "overview" });
      await verdict.expectOverviewHint();
      await axe(page);

      await portal.gotoAdminHealth();
      await verdict.expectCutoverPanel();
      await axe(page);
    });
  }
});
