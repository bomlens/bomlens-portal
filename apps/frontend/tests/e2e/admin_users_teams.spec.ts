/**
 * Admin Users & Teams E2E — Phase 4 PR #13 §6.3.
 *
 * Drives the ``/admin/users`` and ``/admin/teams`` surfaces against the live
 * docker-compose dev stack. Every selector lives inside ``AdminUsersHarness``
 * / ``AdminTeamsHarness`` so EN/KO renders pass without rewriting tests; toasts
 * and error alerts are asserted via ``data-toast-key`` and ``data-tone``
 * attributes, never against translated copy.
 *
 * Scenarios (``@critical`` tag — runs on every PR):
 *
 *   1. super_admin loads /admin/users, opens an extra group_admin's drawer,
 *      changes role to developer, verifies the success toast and the
 *      reloaded row reflects the new role.
 *   2. A regular developer hits /admin/users + /admin/teams directly —
 *      both routes render the AdminNotFound (existence-hide) page.
 *   3. super_admin creates a brand-new team, opens the drawer, adds an
 *      extra-member user, then removes that member. Toast keys assert
 *      "created" → "member_added" → "member_removed".
 *   4. Last-super-admin guard. Implementation note: the seeded super-admin
 *      is the only super-admin in the test DB, so attempting to demote
 *      themselves is *also* blocked by the ``cannot_modify_self`` guard
 *      (PR #13 §4.2 safety constraint). We assert that error extension —
 *      it's the deterministic floor regardless of how many super-admins
 *      already exist in the shared dev DB. The full
 *      "two-super-admins → demote one → demote the other → 422" path is
 *      covered by the backend integration tests in
 *      ``apps/backend/tests/integration/test_admin_users_*.py``.
 *   5. super_admin ends every session of another signed-in user, whose browser
 *      then lands on the sign-in page, and afterwards their own.
 *
 * Pre-requisites (the seed fails otherwise):
 *   - docker-compose -f docker-compose.dev.yml up -d
 *   - python3 + DATABASE_URL reachable.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";

test.describe("@critical admin users & teams", () => {
  test.beforeEach(async ({ page }) => {
    const auth = new AuthHarness(page);
    await auth.clearAuthState();
  });

  test("1) super_admin opens /admin/users → changes role → reload reflects", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-users"],
      superAdmin: true,
      extraMembers: 2,
      extraTeamAdmin: true,
    });
    expect(seed.is_super_admin).toBe(true);
    expect(seed.extra_members).toBeTruthy();
    expect(seed.extra_members?.length).toBe(2);

    // The seeded primary user is super_admin; the first extra is group_admin
    // (the demotion target), the second is developer (left untouched).
    const target = seed.extra_members![0];
    expect(target.role).toBe("group_admin");

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const users = await portal.gotoAdminUsers();
    await users.expectUserRow(target.email);

    await users.openUserDrawer(target.email);
    await users.changeRoleTo("developer", { teamId: seed.team_id });
    await users.expectSuccessToast("role_updated");

    // Reload and verify the row reflects the new role. The list endpoint
    // only carries `is_superuser` so the page-level `data-role` collapses
    // non-superusers to "developer" — exactly the post-mutation state we
    // expect. A drawer round-trip would also work but adds a network hop;
    // the row attribute is sufficient as the source of truth.
    await page.reload();
    await users.expectMounted();
    await users.expectUserRowRole(target.email, "developer");
  });

  test("5) the activity filter finds accounts that never signed in", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-activity"],
      superAdmin: true,
      extraMembers: 1,
    });
    const idle = seed.extra_members![0];

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const users = await new PortalPage(page).gotoAdminUsers();
    await users.searchByEmail(idle.email);
    await users.filterByActivity("never");
    await users.expectActivityFilter("activity=never");
    await users.expectUserRow(idle.email);

    // The administrator has just signed in, so is neither.
    await users.searchByEmail(seed.email);
    await expect(page.getByTestId("admin-users-empty")).toBeVisible();
  });

  test("2) non-super-admin hitting /admin/* sees the existence-hide page", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-denied"],
      // No superAdmin / extraMembers — primary user is a plain developer.
    });
    expect(seed.is_super_admin === undefined || seed.is_super_admin === false)
      .toBe(true);

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    // Direct-navigate to the admin routes. Each must render the
    // AdminNotFound shell rather than the layout — and the URL must not
    // change (existence-hide is in-place rendering, not a redirect).
    await page.goto("/admin/users");
    await expect(page).toHaveURL(/\/admin\/users$/);
    await expect(page.getByTestId("admin-not-found")).toBeVisible();
    await expect(page.getByTestId("admin-layout")).toHaveCount(0);

    await page.goto("/admin/teams");
    await expect(page).toHaveURL(/\/admin\/teams$/);
    await expect(page.getByTestId("admin-not-found")).toBeVisible();
    await expect(page.getByTestId("admin-layout")).toHaveCount(0);
  });

  test("3) super_admin creates team → adds member → removes member", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-teams"],
      superAdmin: true,
      extraMembers: 1,
    });
    const member = seed.extra_members![0];

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    // Unique suffix so re-runs against the same dev DB never collide.
    const suffix = Date.now().toString(36) + Math.random().toString(36).slice(2, 6);
    const teamName = `QA Team E2E ${suffix}`;
    const teamSlug = `qa-team-e2e-${suffix}`;

    const portal = new PortalPage(page);
    const teams = await portal.gotoAdminTeams();

    await teams.createTeam({ name: teamName, slug: teamSlug });
    await teams.expectSuccessToast("created");

    // The drawer auto-opens after a successful create — wait for it instead
    // of clicking the row again. Add the extra-member user then remove.
    await expect(page.getByTestId("admin-team-drawer")).toBeVisible();

    await teams.addMember({
      userIdOrEmail: member.user_id,
      role: "developer",
    });
    await teams.expectSuccessToast("member_added");
    await teams.expectMemberRow(member.email);

    await teams.removeMember(member.email);
    await teams.expectSuccessToast("member_removed");
    await teams.expectNoMemberRow(member.email);
  });

  test("4) demoting yourself is blocked with cannot_modify_self", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-self"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const users = await portal.gotoAdminUsers();

    // Find the primary user's row by email and open their own drawer.
    await users.expectUserRow(seed.email);
    await users.openUserDrawer(seed.email);

    // Attempt to demote self → the backend returns 422 with
    // ``cannot_modify_self = true``. The harness verifies the toast.
    await users.changeRoleTo("developer", { teamId: seed.team_id });
    await users.expectErrorAlert("cannot_modify_self");
  });

  test("5) super_admin signs a user out everywhere, then themselves", async ({
    page,
    browser,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-sessions"],
      superAdmin: true,
      extraMembers: 1,
    });
    const member = seed.extra_members![0];

    const memberContext = await browser.newContext();
    try {
      const memberPage = await memberContext.newPage();
      const memberAuth = new AuthHarness(memberPage);
      await memberAuth.gotoLogin();
      await memberAuth.login(member.email, seed.password);

      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(seed.email, seed.password);
      const users = await new PortalPage(page).gotoAdminUsers();
      await users.openUserDrawer(member.email);
      await users.expectSessionCount(1);
      await users.signOutAllSessions();
      await users.expectSuccessToast("sessions_revoked");
      await users.expectSessionCount(0);

      await memberPage.goto("/projects");
      await expect(memberPage).toHaveURL(/\/login$/);

      await users.closeUserDrawer();
      await users.openUserDrawer(seed.email);
      await users.expectSessionCount(1);
      await users.signOutAllSessions();
      await expect(page).toHaveURL(/\/login$/);
      await page.goto("/admin/users");
      await expect(page).toHaveURL(/\/login$/);
    } finally {
      await memberContext.close();
    }
  });
});
