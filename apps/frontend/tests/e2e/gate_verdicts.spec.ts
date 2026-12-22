// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The verdict history and the verdict page (stage 4, unit 4-17). The verdicts
 * and the flag come from a stub (see `GateVerdictHarness`); sign-in, the
 * project and the shell are the real stack.
 *
 * Tagged `@gate-verdicts`.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { GateVerdictHarness, type VerdictsStub } from "../_harness/GateVerdictHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const VERDICT = "11111111-1111-4111-8111-111111111111";
const SHA = "a".repeat(40);

const zero = { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 };

function stubOf(projectId: string): VerdictsStub {
  const summary = {
    id: VERDICT,
    project_id: projectId,
    commit_sha: SHA,
    status_name: "bomlens-portal/e2e",
    is_head: true,
    overall: "fail",
    target_state: "failure",
    posted: true,
    delivery_state: "posted",
    reason: null,
    failed_checks: ["sast"],
    excepted_count: 1,
    created_at: "2026-12-20T00:00:00Z",
  };
  const gate = {
    check_type: "sast",
    state: "violation",
    verdict: "fail",
    decides_overall: true,
    counts: { ...zero, high: 2 },
    excepted_counts: { ...zero, critical: 1 },
    excepted_count: 1,
    blocking_count: 2,
    policy: {
      block_severity: "high",
      enforcement_mode: "block",
      missing_run_mode: "failed",
      commit_status_enforcement_mode: "block",
      commit_status_observe_reason: null,
    },
    scan_id: null,
    run_ids: [],
    reason_codes: [],
  };
  return {
    items: [summary],
    details: {
      [VERDICT]: {
        ...summary,
        description: "Blocked: sast 2 findings at or above high",
        sha_source: "caller",
        evidence_scan_id: null,
        evidence_run_ids: [],
        checks: [gate],
      },
    },
  };
}

function acquireSeed(testInfo: TestInfo): SeedSummary | null {
  try {
    return seedE2eUser({ projectNames: ["gate-verdicts"] });
  } catch (err) {
    testInfo.skip(
      true,
      `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return null;
  }
}

async function axe(page: Page): Promise<void> {
  // The page fades in; contrast is measured once it has.
  await new GateVerdictHarness(page).expectSettled();
  const results = await new AxeBuilder({ page })
    .withTags(AXE_TAGS)
    .exclude(".tsqd-parent-container")
    .analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test.describe("@gate-verdicts stored verdicts", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a deep link signs in, shows the verdict and leads to its findings", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0]!;
    const verdicts = new GateVerdictHarness(page);
    await verdicts.stubVerdictApi(projectId, stubOf(projectId));

    await verdicts.openVerdict(projectId, VERDICT);
    const auth = new AuthHarness(page);
    await auth.login(seed.email, seed.password, /\/gate-verdicts\//);
    await verdicts.expectVerdict("fail");
    await verdicts.expectExcepted("sast", 1);

    const listed = await verdicts.followFindingsOf("sast", projectId);
    await verdicts.expectFindingsFiltered(listed, "sast", ["critical", "high"]);
  });

  test("the history opens a verdict, and an unknown one is a plain not found", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0]!;
    const verdicts = new GateVerdictHarness(page);
    await verdicts.stubVerdictApi(projectId, stubOf(projectId));

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);
    await verdicts.openHistory(projectId);
    await verdicts.openFirstVerdictOfHistory();
    await verdicts.expectVerdict("fail");

    await verdicts.openVerdict(projectId, "22222222-2222-4222-8222-222222222222");
    await verdicts.expectNotFound();
  });

  test("signing in with OIDC returns to the verdict", async ({ page }) => {
    const projectId = "33333333-3333-4333-8333-333333333333";
    const verdicts = new GateVerdictHarness(page);
    const stub = stubOf(projectId);
    await verdicts.stubOidc(stub);

    await verdicts.openVerdict(projectId, VERDICT);
    await verdicts.chooseOidc();
    await verdicts.expectOidcReturnsTo(
      stub,
      `/projects/${projectId}/gate-verdicts/${VERDICT}`,
    );
  });

  for (const theme of THEMES) {
    test(`axe: history and verdict in the ${theme} theme`, async ({ page }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      const projectId = seed.project_ids[0]!;
      await pinTheme(page, theme);
      const verdicts = new GateVerdictHarness(page);
      await verdicts.stubVerdictApi(projectId, stubOf(projectId));
      const auth = new AuthHarness(page);
      await auth.gotoLogin();
      await auth.login(seed.email, seed.password);

      await verdicts.openHistory(projectId);
      await expectThemeApplied(page, theme);
      await axe(page);
      await verdicts.openFirstVerdictOfHistory();
      await verdicts.expectVerdict("fail");
      await axe(page);
    });
  }
});
