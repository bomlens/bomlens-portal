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
import { SourceMatchReviewHarness } from "../_harness/SourceMatchReviewHarness";
import { expectThemeApplied, pinTheme } from "../_harness/theme";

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

  for (const [language, theme] of [
    ["en", "light"],
    ["ko", "dark"],
  ] as const) {
    test(`decide, preview and confirm, alone and with a second person (${language}, ${theme})`, async ({
      page,
    }) => {
      test.setTimeout(120_000);
      const seed = seedE2eUser({
        projectNames: ["source-match-review"],
        superAdmin: true,
        withScan: true,
      });
      const [project] = seed.project_ids;
      await pinTheme(page, theme);
      await page.addInitScript((value) => {
        window.localStorage.setItem("trustedoss.lang", value);
      }, language);
      const match = new SourceMatchReviewHarness(page);
      await match.stubSourceMatch();
      await match.stubReview(project);
      match.scanEnds("verified");
      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(seed.email, seed.password);
      await expectThemeApplied(page, theme);

      await match.gotoProjectDetail(project);
      await match.openReview();
      await match.expectStates({ all: 3, decide: 2, recheck: 1, decided: 0 });
      await match.expectConfirmedAndUnused("changed");
      await expectNoAxeViolations(page);

      // A decision of one's own, and one suggested by the default branch.
      await match.openItem("copied");
      await expectNoAxeViolations(page);
      await match.decide("ours", "we wrote this");
      expect(match.writes.at(-1)).toMatchObject({
        ifMatch: '"1.1"',
        body: {
          decisions: [
            { item_number: "group:copied", decision: "ours", reason: "we wrote this" },
          ],
        },
      });
      await match.openItem("suggested");
      await match.useSuggestion();
      await expectNoAxeViolations(page);
      await match.saveDecision();
      await match.expectStates({ decide: 0, decided: 2 });

      // Without a second person.
      await match.openPreview();
      await match.expectRemoved(["copied", "suggested"]);
      await expectNoAxeViolations(page);
      await match.confirm("");
      await match.expectBundle("effective");
      await expectNoAxeViolations(page);

      // With one, who sees what was decided in the meantime.
      match.needsApproval = true;
      await match.gotoProjectDetail(project);
      await match.openReview();
      await match.openPreview();
      await expectNoAxeViolations(page);
      await match.confirm("checked with the authors");
      await match.expectBundle("pending_approval");
      match.somebodyDecides();
      await match.openRequest();
      await match.expectSinceThePreview();
      await match.expectRemoved(["copied", "suggested"]);
      await expectNoAxeViolations(page);
      await match.approve();
      await match.gotoProjectDetail(project);
      await match.openReview();
      await page.getByTestId("source-match-open-bundle").click();
      await match.expectBundle("effective");

      // Somebody decides about the match that is open, so it leaves the list.
      await match.gotoProjectDetail(project);
      await match.openReview();
      await match.filterBy("recheck");
      await match.openItem("changed");
      await page.getByTestId("source-match-decide-ours").check();
      await page.getByTestId("source-match-decide-reason").fill("ours");
      match.somebodyDecides("changed");
      await match.expectSomebodyWasFaster("it is a template");
      await expectNoAxeViolations(page);
      const sent = match.writes.length;
      await match.saveDecision();
      expect(match.writes.slice(sent - 1).map((write) => write.ifMatch)).toEqual([
        '"1.4"',
        '"1.5"',
      ]);
    });
  }

  test("say where a file came from and correct a version", async ({ page }) => {
    test.setTimeout(90_000);
    const seed = seedE2eUser({
      projectNames: ["source-match-origin"],
      superAdmin: true,
      withScan: true,
    });
    const [project] = seed.project_ids;
    const match = new SourceMatchReviewHarness(page);
    match.addContest("shared.c");
    await match.stubSourceMatch();
    await match.stubReview(project);
    match.scanEnds("verified");
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await match.gotoProjectDetail(project);
    await match.openReview();

    await match.openItem("shared.c");
    await match.decideOrigin("pkg:github/acme/light", "from its release");
    await expectNoAxeViolations(page);
    await match.saveDecision();
    expect(match.writes.at(-1)).toMatchObject({
      body: {
        decisions: [
          {
            item_number: "contest:shared.c",
            decision: "origin",
            choice: "light",
            reason: "from its release",
          },
        ],
      },
    });
    await match.openItem("copied");
    await match.decideVersion("3.0.9");
    expect(match.writes.at(-1)).toMatchObject({
      body: { decisions: [{ decision: "version", version: "3.0.9" }] },
    });

    await match.openPreview();
    await match.expectChanged("copied 3.0.9");
    await match.expectMarks(["weaker_choice", "unlisted_version"]);
    await expectNoAxeViolations(page);
  });
});

function inDays(days: number): string {
  return new Date(Date.now() + days * 86_400_000).toISOString().slice(0, 10);
}
