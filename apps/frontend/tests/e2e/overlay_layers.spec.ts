// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What opens above a table can be used: every entry of a filter or view menu,
 * and the links inside a drawer. The checks ask the browser which element is
 * on top at the middle of an entry, so a table header drawn over a menu fails
 * them although the entry counts as visible.
 */
import { expect, test, type Page } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";

const ENTRY =
  '[role="menuitem"],[role="menuitemcheckbox"],[role="menuitemradio"],[role="option"]';

async function openSeededProject(page: Page): Promise<PortalPage> {
  // A super admin sees every project, so the name is this run's own.
  const name = `overlay-${Date.now().toString(36)}`;
  const seed = seedE2eUser({
    projectNames: [name],
    superAdmin: true,
    withScan: true,
    componentCount: 40,
    componentPrefix: name,
    vulnerabilityCount: 20,
    withObligations: true,
  });
  const auth = new AuthHarness(page);
  await auth.clearAuthState();
  await auth.gotoLogin();
  await auth.login(seed.email, seed.password);
  const portal = new PortalPage(page);
  await portal.gotoProjects();
  await portal.openProjectDetail(name);
  return portal;
}

/** Opens each menu of the page in turn and names the entries that are covered. */
async function coveredMenuEntries(page: Page): Promise<{
  menus: number;
  covered: string[];
}> {
  const covered: string[] = [];
  let menus = 0;
  for (const trigger of await page
    .locator("main button[aria-haspopup]")
    .all()) {
    if (!(await trigger.isVisible()) || !(await trigger.isEnabled())) continue;
    const name = await trigger.getAttribute("data-testid");
    await trigger.click();
    const entries = page.locator(ENTRY);
    try {
      await entries.first().waitFor({ state: "visible", timeout: 3_000 });
    } catch {
      // A trigger of something that is not a menu.
      await page.keyboard.press("Escape");
      continue;
    }
    menus += 1;
    covered.push(
      ...(await entries.evaluateAll(
        (nodes, menu) =>
          nodes
            .filter((node) => {
              const box = node.getBoundingClientRect();
              if (box.height === 0 || box.bottom > window.innerHeight) {
                return false;
              }
              const top = document.elementFromPoint(
                box.x + box.width / 2,
                box.y + box.height / 2,
              );
              return top === null || !node.contains(top);
            })
            .map((node) => `${menu}: ${node.textContent}`),
        name,
      )),
    );
    await page.keyboard.press("Escape");
    await expect(entries).toHaveCount(0);
  }
  return { menus, covered };
}

test.describe("@overlays menus and drawers above tables", () => {
  for (const viewport of [
    { width: 1280, height: 720 },
    { width: 1920, height: 1080 },
  ]) {
    test(`every menu entry above a table can be clicked at ${viewport.width}x${viewport.height}`, async ({
      page,
    }) => {
      test.setTimeout(90_000);
      await page.setViewportSize(viewport);
      const portal = await openSeededProject(page);

      await portal.selectTab("components");
      await portal.expectComponentsTabReady();
      const components = await coveredMenuEntries(page);
      expect(components.covered).toEqual([]);
      expect(components.menus).toBeGreaterThanOrEqual(5);

      await portal.selectLicensesTab();
      await expect(page.getByTestId("compliance-row").first()).toBeVisible();
      const compliance = await coveredMenuEntries(page);
      expect(compliance.covered).toEqual([]);
      expect(compliance.menus).toBeGreaterThanOrEqual(2);

      await portal.selectVulnerabilitiesTab();
      await expect(
        page.getByTestId("vulnerability-row").first(),
      ).toBeVisible();
      const vulnerabilities = await coveredMenuEntries(page);
      expect(vulnerabilities.covered).toEqual([]);
      expect(vulnerabilities.menus).toBeGreaterThanOrEqual(4);

      // A plain table in the shared frame.
      await page.goto("/admin/users");
      await expect(page.locator("main table tbody tr").first()).toBeVisible();
      const users = await coveredMenuEntries(page);
      expect(users.covered).toEqual([]);
      expect(users.menus).toBeGreaterThanOrEqual(1);
    });
  }

  for (const { drawer, open } of [
    { drawer: "license", open: "compliance-row-open" },
    { drawer: "obligation", open: "compliance-obligation-chip-open" },
  ]) {
    test(`the ${drawer} drawer's component link opens the component, and Back returns`, async ({
      page,
    }) => {
      const portal = await openSeededProject(page);
      await portal.selectLicensesTab();
      await page.getByTestId(open).first().click();

      const row = page.getByTestId(`${drawer}-drawer-affected-row`).first();
      const component = await row.getAttribute("data-component-version-id");
      expect(component).toBeTruthy();
      await row.getByTestId(`${drawer}-drawer-affected-link`).click();

      await expect(page.getByTestId("component-drawer")).toBeVisible();
      const query = new URL(page.url()).searchParams;
      expect(query.get("tab")).toBe("components");
      expect(query.get("drawer")).toBe(component);
      expect(query.get(drawer)).toBeNull();

      await page.goBack();
      await expect(page.getByTestId(`${drawer}-drawer`)).toBeVisible();
      await expect(page.getByTestId("component-drawer")).toHaveCount(0);
    });
  }
});
