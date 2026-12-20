// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * A loosening needs two people (stage 4, unit 4-16): one administrator
 * loosens a gate, is refused their own approval, and another approves it,
 * after which the looser value applies. Skips where the backend does not serve
 * the two APIs (`CHECK_POLICIES_WRITE_ENABLED`, `CHANGE_REQUESTS_ENABLED`).
 *
 * Tagged `@policy-changes`.
 */
import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PolicyChangesHarness } from "../_harness/PolicyChangesHarness";
import { seedE2eUser } from "../_harness/seed";

test.describe("@policy-changes a loosening two people agree on", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("an observing gate says what it would have blocked", async ({ page }, testInfo) => {
    const seed = seedE2eUser({ projectNames: [`p415-${Date.now().toString(36)}`] });
    const policies = new PolicyChangesHarness(page);
    const token = await policies.apiLogin(seed.email, seed.password);
    testInfo.skip(
      !(await policies.apiObservationCountsServed(token)),
      "the backend does not serve the observation counts",
    );

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await policies.gotoPolicies();
    // A new project has no stored verdict.
    await policies.expectObservation(seed.team_id, "sast", "No commits observed in 30 days");
  });

  test("one administrator asks, another approves, then it applies", async ({
    page,
  }, testInfo) => {
    // A seed that fails is a failure here: a skip would leave the two-person
    // rule untested without anybody noticing.
    const seed = seedE2eUser({
      projectNames: [`p416-${Date.now().toString(36)}`],
      superAdmin: true,
      extraMembers: 1,
      extraTeamAdmin: true,
    });
    const approver = seed.extra_members?.[0];
    expect(approver, "the seed did not produce a second team admin").toBeTruthy();

    const policies = new PolicyChangesHarness(page);
    const token = await policies.apiLogin(seed.email, seed.password);
    testInfo.skip(
      !(await policies.apiPolicyChangesServed(token)),
      "the backend does not serve the per-gate policy and change request APIs",
    );
    await policies.apiRequireApproval(token, seed.team_id);
    // Tightening applies at once, and gives the group a value to loosen.
    await policies.apiSetGroupEnforcement(token, seed.team_id, "sast", "warn");

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await policies.gotoPolicies();
    await policies.loosenEnforcement(seed.team_id, "sast", "observe");
    expect(await policies.apiEnforcement(token, seed.team_id, "sast")).toBe("warn");

    const requestId = await policies.apiPendingRequestId(token, seed.team_id);
    await policies.openChangeRequest(requestId);
    await policies.expectDiff("enforcement_mode", "Warn", "Observe");
    // The requester is offered no decision, and the server refuses one.
    await policies.expectNoDecision();
    expect(await policies.apiApproveRefusal(token, requestId)).toBe("self_decision");
    await policies.expectState("pending");

    await auth.clearAuthState();
    await auth.gotoLogin();
    await auth.login(approver!.email, seed.password);
    await policies.openChangeRequest(requestId);
    await policies.approve();
    await policies.expectState("applied");

    const approverToken = await policies.apiLogin(approver!.email, seed.password);
    await expect
      .poll(() => policies.apiEnforcement(approverToken, seed.team_id, "sast"))
      .toBe("observe");
  });
});
