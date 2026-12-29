/**
 * Code host connections screen (stage 4, unit 4-18), against the
 * docker-compose dev stack. The first scenario reads the real screen, which has
 * no connection; the second one answers the switch off, and the lifecycle runs
 * on a stub in the harness (see `tests/_harness/ConnectionsHarness.ts`).
 * Selectors live in the harness.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { ConnectionsHarness } from "../_harness/ConnectionsHarness";
import { seedE2eUser } from "../_harness/seed";
import { waitForSettledScreen } from "../_harness/settle";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const TOKEN_A = "e2e-placeholder-token-first";
const TOKEN_B = "e2e-placeholder-token-second";

async function expectNoAxeViolations(page: Page) {
  await waitForSettledScreen(page);
  const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

test.describe("@connections code host connections", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a super admin finds the screen without turning anything on", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["connections-default"], superAdmin: true });
    const connections = new ConnectionsHarness(page);
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await connections.openFromSidebar();
    await connections.expectEmpty();
  });

  test("with the switch off the screen is not there", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["connections-off"], superAdmin: true });
    const connections = new ConnectionsHarness(page);
    await connections.answerSwitch(false);
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await connections.expectNoNavEntry();
    await connections.goto("/admin/connections");
    await connections.expectNotFound();
  });

  test("a non super admin gets the 404 page", async ({ page }) => {
    const seed = seedE2eUser({ projectNames: ["connections-denied"] });
    const connections = new ConnectionsHarness(page);
    await connections.stubConnections();
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await connections.goto("/admin/connections");
    await connections.expectNotFound();
  });

  test("create, bind, rotate and delete without the token showing again", async ({
    page,
  }) => {
    const seed = seedE2eUser({ projectNames: ["connections-screen"], superAdmin: true });
    const connections = new ConnectionsHarness(page);
    await connections.stubConnections();
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    await connections.openFromSidebar();
    await connections.expectEmpty();
    await expectNoAxeViolations(page);

    await connections.create({
      name: "Internal GitLab",
      baseUrl: "https://gitlab.example.test",
      token: TOKEN_A,
      group: seed.team_name,
      namespaces: "platform/api\nplatform/web",
    });
    await connections.expectRow("Internal GitLab", {
      group: seed.team_name,
      account: "portal-bot",
    });
    expect(connections.writes[0].body).toMatchObject({
      token: TOKEN_A,
      bindings: [
        { group_id: seed.team_id, allowed_namespaces: ["platform/api", "platform/web"] },
      ],
    });
    await connections.expectSecretAbsent(TOKEN_A);

    await connections.rotate("Internal GitLab", TOKEN_B);
    expect(connections.writes.at(-1)).toMatchObject({
      method: "PUT",
      body: { token: TOKEN_B },
    });
    await connections.expectSecretAbsent(TOKEN_B);
    await expectNoAxeViolations(page);

    await connections.rename("Internal GitLab", "Company GitLab");
    await connections.expectRow("Company GitLab", {
      group: seed.team_name,
      account: "portal-bot",
    });
    await connections.remove("Company GitLab");
    await connections.expectEmpty();
  });
});
