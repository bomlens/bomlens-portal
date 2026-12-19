/**
 * The "Findings" sub view of a project's DevSecOps tab (stage 2a, unit
 * 2a-14a), against the docker-compose dev stack.
 *
 * The first scenario reads the live server's flag from `/v1/about`
 * (`SECURITY_FINDING_STATES_ENABLED`, on by default since stage 2a ended)
 * and holds the tab to it, whichever way it is set. The others answer the
 * findings API, and the flag in `/v1/about`, from a stub in the harness, so
 * they do not depend on uploads the stack would have to judge first;
 * everything else on the page is the real stack. Selectors live in `tests/_harness/ProjectDevSecOpsHarness.ts`.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import {
  ProjectDevSecOpsHarness,
  type FindingsStub,
} from "../_harness/ProjectDevSecOpsHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

function acquireSeed(testInfo: TestInfo): SeedSummary | null {
  try {
    return seedE2eUser({ projectNames: ["devsecops-findings"] });
  } catch (err) {
    testInfo.skip(
      true,
      `seed precondition failed: ${err instanceof Error ? err.message : String(err)}`,
    );
    return null;
  }
}

function finding(id: string, patch: Record<string, unknown> = {}) {
  return {
    id,
    check_type: "sast",
    tool_family: "semgrep",
    rule_id: `python.rule.${id}`,
    severity: "high",
    fingerprint_basis: "resource",
    secret: false,
    location_uri: "app/handlers.py",
    start_line: 42,
    resource_key: null,
    package_purl: null,
    package_ref: null,
    vulnerability_ref: null,
    status: "analyzing",
    pr_only: false,
    assignee_user_id: null,
    assignee_display_name: null,
    due_on: null,
    ticket_key: null,
    ticket_url: null,
    ticket_status: null,
    ticket_resolved: null,
    first_seen_at: "2026-12-01T09:00:00Z",
    last_seen_at: "2026-12-08T09:00:00Z",
    first_detected_at: "2026-12-01T09:00:00Z",
    sla_started_at: "2026-12-01T09:00:00Z",
    resolved_at: null,
    resolution_context: null,
    reopened_count: 0,
    seen_run_count: 3,
    held: false,
    hold_reasons: [],
    no_longer_detected: null,
    active_exception_id: null,
    revocation_confirmed_at: null,
    secondary_source: false,
    source_switched_at: null,
    ...patch,
  };
}

function detailOf(item: Record<string, unknown>) {
  return {
    ...item,
    gate_baseline_source: null,
    first_seen_run_id: null,
    last_seen_run_id: null,
    first_seen_baseline_at: item.first_detected_at,
    last_seen_baseline_at: item.last_seen_at,
    last_seen_baseline_run_id: null,
    analysis_justification: null,
    analyst_user_id: null,
    analyzed_at: null,
    ticket_checked_at: null,
    ticket_check_error: null,
    revocation_confirmed_by_user_id: null,
    revocation_note: null,
    units: [],
    occurrences: [],
    occurrence_total: 0,
  };
}

function stub(): FindingsStub {
  const items = [
    finding("f1"),
    finding("f2", { severity: "critical", status: "new", rule_id: "python.rule.f2" }),
    finding("f3", {
      check_type: "secret_detection",
      secret: true,
      rule_id: "aws-access-key",
      status: "analyzing",
      no_longer_detected: true,
    }),
    finding("f9", { status: null, pr_only: true, first_detected_at: null }),
  ];
  return {
    page: {
      items,
      next_cursor: null,
      baseline_key_missing_check_types: [],
      baseline_sources: [
        { check_type: "sca", baseline_source: "self_scan", configured_source: null, secondary_total: 3 },
        { check_type: "container", baseline_source: "sarif_upload", configured_source: null, secondary_total: 0 },
      ],
    },
    details: Object.fromEntries(items.map((item) => [item.id, detailOf(item)])),
    approvalTargets: ["false_positive"],
    busyOnce: true,
    bulkRefuses: ["f2"],
  };
}

function priorityStub(): FindingsStub {
  const scored = (tier: string, reasons: string[]) => ({
    priority_tier: tier,
    priority_reasons: reasons,
    priority_model: "p1",
    priority_computed_at: "2026-12-18T03:35:00Z",
    service_priorities: [],
  });
  const base = stub();
  const fields: Record<string, ReturnType<typeof scored>> = {
    f1: scored("medium", ["exposure_unknown", "environment_unknown"]),
    f2: scored("urgent", ["kev", "exposure_unknown"]),
    f3: scored("high", ["secret", "exposure_unknown"]),
  };
  for (const item of base.page.items) Object.assign(item, fields[String(item.id)] ?? {});
  return { ...base, priority: true, listQueries: [] };
}

async function signIn(page: Page, seed: SeedSummary): Promise<ProjectDevSecOpsHarness> {
  const auth = new AuthHarness(page);
  await auth.gotoLogin();
  await auth.login(seed.email, seed.password);
  return new ProjectDevSecOpsHarness(page);
}

async function axe(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(AXE_TAGS)
    .exclude(".tsqd-parent-container")
    .analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test.describe("@devsecops findings view", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("the tab offers the view exactly when the server enables findings", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed);
    const enabled = await tab.apiFindingsEnabled(seed.email, seed.password, projectId);

    await tab.open(projectId);
    await tab.expectFindingsViewOffered(enabled);
    await tab.openFindings(projectId);
    await tab.expectFindingsLoaded();
    if (!enabled) await tab.expectFindingsUnavailable();
  });

  test("a developer triages findings: drawer by URL, refusals, approval and bulk", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed);
    await tab.stubFindingsApi(projectId, stub());

    await tab.open(projectId);
    await tab.expectFindingsViewOffered(true);
    await tab.openFindings(projectId);
    await tab.expectFindingRows(3);
    await tab.expectSecondaryBanner(3);
    await tab.openPrOnlySection();

    // The drawer follows the URL, also across a reload.
    await tab.openFinding("f1");
    await tab.reload();
    await tab.expectDrawerFor("f1");
    await tab.expectTransitionTargetAbsent("suppressed");

    // An upload being judged answers 503 with Retry-After first; the drawer
    // names the wait, and the second try goes through.
    await tab.changeStatus("fixed");
    await tab.expectTransitionError("busy", /5/);
    await page.getByTestId("finding-transition-submit").click();
    await tab.closeDrawer();
    await tab.expectFindingStatus("f1", "fixed");

    // The policy gives false positive to two people: a request, no change.
    await tab.openFinding("f2");
    await tab.changeStatus("analyzing");
    await tab.expectFindingStatus("f2", "analyzing");
    await tab.changeStatus("false_positive", {
      justification: "The input is a constant here.",
    });
    await tab.expectApprovalRequested();
    await tab.closeDrawer();
    await tab.expectFindingStatus("f2", "analyzing");

    // A secret's fixed needs the revocation confirmed.
    await tab.openFinding("f3");
    await tab.changeStatus("fixed", {
      justification: "Key revoked in the provider console.",
      revoked: true,
    });
    await tab.closeDrawer();
    await tab.expectFindingStatus("f3", "fixed");

    // A batch answers per finding.
    await tab.selectFindings(["f1", "f2"]);
    await tab.bulkChange("analyzing");
    await tab.expectBulkResult(1, 1);
  });

  for (const theme of THEMES) {
    test(`the list and the drawer pass the accessibility scan (${theme})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      const projectId = seed.project_ids[0];
      await pinTheme(page, theme);
      const tab = await signIn(page, seed);
      await tab.stubFindingsApi(projectId, stub());

      await tab.openFindings(projectId);
      await expectThemeApplied(page, theme);
      await tab.expectFindingRows(3);
      await axe(page);

      await tab.openFinding("f3");
      await axe(page);
    });
  }

  test("priority: column, reasons, sort with open statuses and tier filter", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed);
    const stubbed = priorityStub();
    await tab.stubFindingsApi(projectId, stubbed);

    await tab.openFindings(projectId);
    await tab.expectPriorityOffered(true);
    await tab.expectPriorityTier("f1", "medium");
    await tab.expectPriorityReasons("f1", ["exposure_unknown", "environment_unknown"]);

    await tab.sortFindings("priority");
    await tab.expectRowOrder(["f2", "f3", "f1"]);
    expect(stubbed.listQueries?.at(-1)).toContain(
      "status=new&status=analyzing&status=exploitable",
    );

    await tab.filterTiers(["urgent"]);
    await tab.expectRowOrder(["f2"]);

    await page.setViewportSize({ width: 390, height: 844 });
    await tab.expectNoPageOverflow();
  });

  test("priority stays out of the list while the server does not compute it", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed);
    await tab.stubFindingsApi(projectId, stub());

    await tab.openFindings(projectId);
    await tab.expectPriorityOffered(false);
  });

  for (const theme of THEMES) {
    test(`an explained priority row passes the accessibility scan (${theme})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      const projectId = seed.project_ids[0];
      await pinTheme(page, theme);
      const tab = await signIn(page, seed);
      await tab.stubFindingsApi(projectId, priorityStub());

      await tab.openFindings(projectId);
      await expectThemeApplied(page, theme);
      await tab.expectPriorityReasons("f2", ["kev", "exposure_unknown"]);
      await axe(page);
    });
  }
});
