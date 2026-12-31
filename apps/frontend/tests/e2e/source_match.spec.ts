/**
 * Source matching, from registering a service to releasing what it found, in
 * the browser. The routes are a stub in the harness (see
 * `tests/_harness/SourceMatchHarness.ts` for why); sign-in, the project and the
 * license exception are the real stack.
 *
 * Pre-requisites: the docker-compose dev stack.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { seedE2eUser } from "../_harness/seed";
import { waitForSettledScreen } from "../_harness/settle";
import { LIBRARY, SourceMatchHarness } from "../_harness/SourceMatchHarness";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const KEY = "e2e-placeholder-match-key";

async function expectNoAxeViolations(page: Page) {
  await waitForSettledScreen(page);
  const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

test.describe("@critical source matching", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("an install without it shows nothing of it", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["source-match-none"], superAdmin: true });
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    const match = new SourceMatchHarness(page);
    await match.expectNoNavEntry();
    await match.gotoProjectDetail(seed.project_ids[0], { tab: "settings" });
    await match.expectNoIdentificationTab();
    await expect(page.getByTestId("settings-save-button")).toBeVisible();
    await expect(page.getByTestId("settings-source-match-section")).toHaveCount(0);
  });

  test("register, turn on, except, turn off and release", async ({ page }) => {
    test.setTimeout(90_000);
    const seed = seedE2eUser({
      projectNames: ["source-match"],
      superAdmin: true,
      withScan: true,
    });
    const [project] = seed.project_ids;
    const match = new SourceMatchHarness(page);
    await match.stubSourceMatch();
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    // The service.
    await match.openFromSidebar();
    await match.expectNoRegistration();
    await expectNoAxeViolations(page);
    await match.startRegistration("https://match.example.test", KEY);
    await expectNoAxeViolations(page);
    await match.agreeAndRegister();
    expect(match.writes.at(-1)).toMatchObject({
      method: "PUT",
      ifMatch: '"none"',
      body: { api_key: KEY, agreed: true, apply_to: "selected", enabled: true },
    });
    await match.testConnection();
    await match.expectSecretAbsent(KEY);
    await expectNoAxeViolations(page);

    // The project.
    await match.gotoProjectDetail(project, { tab: "settings" });
    await match.expectNoIdentificationTab();
    await match.startTurningOn();
    await expectNoAxeViolations(page);
    await match.agreeAndTurnOn();
    expect(match.writes.at(-1)).toMatchObject({
      method: "PUT",
      ifMatch: '"1.1"',
      body: { enabled: true, default_branch: "main", agreed: true },
    });

    // A confirmed match, then one the service did not answer.
    match.scanEnds("verified");
    await match.gotoProjectDetail(project);
    await match.openProjectTab("identification");
    await match.expectIdentification([]);
    match.scanEnds("unverified");
    await match.gotoProjectDetail(project);
    await match.openProjectTab("identification");
    await match.expectIdentification([LIBRARY.name]);
    await expectNoAxeViolations(page);
    await match.openProjectTab("overview");
    await match.expectGate("fail");
    await match.expectGateNames(LIBRARY.name);

    // The exception is written to the group's real policy.
    await match.addExceptionOnGateCard("used in tests only", inDays(30));
    await match.expectGate("pass");

    // Off and released.
    await match.openProjectTab("settings");
    await match.turnOff();
    await match.release("the copy was removed");
    expect(match.writes.at(-1)).toMatchObject({
      method: "POST",
      body: { justification: "the copy was removed" },
    });
    await match.openFromSidebar();
    await match.deleteRegistration();
  });
});

function inDays(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}
