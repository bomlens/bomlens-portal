/**
 * The Services screens (stage 3, unit 3-10), against the docker-compose dev
 * stack. The first scenario runs on the real services API, so the stack needs
 * `SERVICES_ENABLED=true` (ci.yml sets it). In the rest the services
 * endpoints answer from a stub in the harness, so their data is fixed; sign-in,
 * groups, projects and their checks are the real stack either way. Selectors
 * live in `tests/_harness/ServicesHarness.ts`.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PolicyChangesHarness } from "../_harness/PolicyChangesHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { ServicesHarness, type ServicesStub } from "../_harness/ServicesHarness";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

function acquireSeed(testInfo: TestInfo): SeedSummary | null {
  try {
    // The primary user is a developer; the first extra member a Group Admin.
    return seedE2eUser({
      projectNames: ["services-screen"],
      extraMembers: 1,
      extraTeamAdmin: true,
    });
  } catch (err) {
    testInfo.skip(
      true,
      `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return null;
  }
}

function stubFor(seed: SeedSummary, userId: string): ServicesStub {
  return {
    // The stub's write rule is a super admin's; a developer is read-only.
    actor: {
      id: userId,
      isSuperuser: userId !== seed.user_id,
      teams: [{ id: seed.team_id, name: seed.team_name }],
    },
    projects: seed.project_ids.map((id, index) => ({
      id,
      name: seed.project_names[index],
      slug: seed.project_names[index],
      team_id: seed.team_id,
      team_name: seed.team_name,
    })),
  };
}

async function expectNoAxeViolations(page: Page) {
  // A page or dialog still fading in reads as low contrast.
  await page.waitForFunction(() =>
    document.getAnimations().every((a) => a.playState !== "running"),
  );
  const results = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.help}`)).toEqual([]);
}

test.describe("@services services screen", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("on the real API a Team Admin writes and a viewer only reads", async ({
    page,
  }) => {
    test.setTimeout(90_000); // four sign-ins
    // No skip: a stack that cannot seed or has services off must fail here.
    const seed = seedE2eUser({
      projectNames: ["services-real"],
      superAdmin: true,
      extraMembers: 2,
      extraTeamAdmin: true,
      extraViewer: true,
    });
    const admin = seed.extra_members!.find((m) => m.role === "group_admin")!;
    const viewer = seed.extra_members!.find((m) => m.role === "viewer")!;
    const projectId = seed.project_ids[0];

    const services = new ServicesHarness(page);
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(admin.email, seed.password);
    await services.openFromSidebar();
    await services.expectEmpty();
    const id = await services.createService({
      name: "Web shop",
      exposure: "internet",
      environment: "production",
    });
    await services.linkProject(projectId);
    // The seeded organization is new, so lowering the exposure waits for a
    // second person; the primary user, a super admin, approves it.
    await services.editExposureHeld("internal");
    const changes = new PolicyChangesHarness(page);
    const superToken = await changes.apiLogin(seed.email, seed.password);
    const requestId = await changes.apiPendingRequestId(superToken, seed.team_id);
    await auth.clearAuthState();
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await changes.openChangeRequest(requestId);
    await changes.approve();
    await changes.expectState("applied");

    await auth.clearAuthState();
    await auth.gotoLogin();
    await auth.login(admin.email, seed.password);
    await services.openFromSidebar();
    await services.open(id);
    await services.expectLoweredHistory();
    await services.open();
    await services.expectRow(id);

    await auth.clearAuthState();
    await auth.gotoLogin();
    await auth.login(viewer.email, seed.password);
    await services.openFromSidebar();
    await services.expectRow(id);
    await services.expectNoCreate();
    await services.open(id);
    await services.expectReadOnly();
    await services.expectLinked(projectId);
  });

  test("a Team Admin creates a service, links a project and sees a lowering change", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const admin = seed.extra_members?.find((m) => m.role === "group_admin");
    expect(admin).toBeDefined();
    const projectId = seed.project_ids[0];

    const services = new ServicesHarness(page);
    await services.stubServices(stubFor(seed, admin!.user_id));
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(admin!.email, seed.password);

    await services.openFromSidebar();
    await services.expectEmpty();
    const id = await services.createService({
      name: "Web shop",
      exposure: "internet",
      environment: "production",
    });
    await services.linkProject(projectId);
    await services.editExposure("internal");
    await services.expectLoweredHistory();
    await services.expectDetailSections();

    await services.open();
    await services.expectRow(id);
  });

  test("a developer reads the service and gets no write controls", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const admin = seed.extra_members!.find((m) => m.role === "group_admin")!;

    const services = new ServicesHarness(page);
    await services.stubServices(stubFor(seed, admin.user_id));
    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(admin.email, seed.password);
    await services.openFromSidebar();
    const id = await services.createService({
      name: "Payments",
      exposure: "internal",
      environment: "production",
    });
    await services.linkProject(seed.project_ids[0]);

    await auth.clearAuthState();
    await services.useStub(stubFor(seed, seed.user_id));
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await services.openFromSidebar();
    await services.expectNoCreate();
    await services.open(id);
    await services.expectReadOnly();
    await services.expectLinked(seed.project_ids[0]);
    await services.expectNotFound("/services/00000000-0000-4000-8000-000000000000");
  });

  for (const theme of THEMES) {
    test(`the list and the detail pass axe (${theme})`, async ({ page }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      const admin = seed.extra_members!.find((m) => m.role === "group_admin")!;

      await pinTheme(page, theme);
      const services = new ServicesHarness(page);
      await services.stubServices(stubFor(seed, admin.user_id));
      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(admin.email, seed.password);
      await services.openFromSidebar();
      await expectThemeApplied(page, theme);
      await expectNoAxeViolations(page);
      await services.createService({
        name: "Web shop",
        exposure: "internet",
        environment: "production",
      });
      await services.linkProject(seed.project_ids[0]);
      await expectNoAxeViolations(page);
    });
  }
});
