/**
 * Held resolutions, scan target retirement and the "no baseline key" banner
 * in the Findings view of a project's DevSecOps tab (stage 2a, unit 2a-14b),
 * against the docker-compose dev stack.
 *
 * The findings and hold endpoints, and the flag in `/v1/about`, answer from
 * stubs in the harness, so the scenario does not depend on uploads that would
 * have to make holds first, nor on the server's
 * `SECURITY_FINDING_STATES_ENABLED`. Roles, sign-in and the
 * rest of the page are the real stack. Selectors live in
 * `tests/_harness/ProjectDevSecOpsHarness.ts`.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import {
  ProjectDevSecOpsHarness,
  type FindingsStub,
  type HoldsStub,
} from "../_harness/ProjectDevSecOpsHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const REASON = "The legacy service was deleted in PR 412.";

function acquireSeed(testInfo: TestInfo): SeedSummary | null {
  try {
    // The primary user is a developer; the first extra member a Group Admin.
    return seedE2eUser({
      projectNames: ["devsecops-holds"],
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

function finding(): Record<string, unknown> {
  return {
    id: "f1",
    check_type: "sast",
    tool_family: "semgrep",
    rule_id: "python.rule.f1",
    severity: "high",
    fingerprint_basis: "resource",
    secret: false,
    location_uri: "legacy/handlers.py",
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
    held: true,
    hold_reasons: ["drop"],
    no_longer_detected: null,
    active_exception_id: null,
    revocation_confirmed_at: null,
    secondary_source: false,
    source_switched_at: null,
  };
}

function findingsStub(): FindingsStub {
  const item = finding();
  return {
    page: {
      items: [item],
      next_cursor: null,
      baseline_key_missing_check_types: ["iac"],
      baseline_sources: [],
    },
    details: {
      f1: {
        ...item,
        gate_baseline_source: null,
        first_seen_run_id: null,
        last_seen_run_id: null,
        first_seen_baseline_at: null,
        last_seen_baseline_at: null,
        last_seen_baseline_run_id: null,
        analysis_justification: null,
        analyst_user_id: null,
        analyzed_at: null,
        ticket_checked_at: null,
        ticket_check_error: null,
        revocation_confirmed_by_user_id: null,
        revocation_note: null,
        units: [
          {
            unit_id: "u1",
            tool_family: "semgrep",
            scan_target: "legacy/",
            state: "held",
            hold_reason: "drop",
            hold_id: "h1",
            evidence_run_id: null,
            changed_at: "2026-12-08T09:00:00Z",
            unit_current_run_id: null,
            unit_retired_at: null,
          },
        ],
        occurrences: [],
        occurrence_total: 0,
      },
    },
  };
}

function hold(id: string, patch: Record<string, unknown> = {}) {
  return {
    id,
    check_type: "sast",
    unit: { unit_id: "u1", tool_family: "semgrep", scan_target: "legacy/", retired_at: null },
    run_id: `run-${id}`,
    run_received_at: "2026-12-10T08:00:00Z",
    reason: "drop",
    status: "open",
    finding_count: 21,
    held_count: 21,
    pending_approval_id: null,
    designator_known: true,
    decided_by_user_id: null,
    decided_at: null,
    created_at: "2026-12-10T08:00:05Z",
    ...patch,
  };
}

function holdsStub(): HoldsStub {
  return {
    holds: {
      sast: [
        hold("h1"),
        hold("h2", { reason: "tool_version_changed", designator_known: false }),
        hold("h3", { reason: "unit_retired", pending_approval_id: "approval-x" }),
        hold("h4", { status: "released", held_count: 0 }),
      ],
    },
    pageSize: 2,
    releaseRefusals: {
      h2: [403, "designator_unknown"],
      h3: [409, "approval_required"],
    },
    retireBusyOnce: true,
    retireHeld: 2,
    requests: [],
  };
}

async function signIn(page: Page, email: string, password: string): Promise<ProjectDevSecOpsHarness> {
  const auth = new AuthHarness(page);
  await auth.gotoLogin();
  await auth.login(email, password);
  return new ProjectDevSecOpsHarness(page);
}

function groupAdmin(seed: SeedSummary): string {
  const admin = seed.extra_members?.find((member) => member.role === "group_admin");
  expect(admin, "the seed has no Group Admin member").toBeDefined();
  return admin!.email;
}

async function axe(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(AXE_TAGS)
    .exclude(".tsqd-parent-container")
    .analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test.describe("@devsecops held resolutions", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a Group Admin releases, dismisses, asks a second person and retires a target", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, groupAdmin(seed), seed.password);
    const holds = holdsStub();
    await tab.stubFindingsApi(projectId, findingsStub());
    await tab.stubHoldsApi(projectId, holds);

    await tab.openFindings(projectId);
    await tab.expectFindingRows(1);
    await tab.expectBaselineKeyBanner(["iac"]);

    // Open holds only, a page of two at a time.
    await tab.openHolds("sast");
    await tab.expectHoldRows(2);
    await tab.loadMoreHolds();
    await tab.expectHoldRows(3);

    // Each hold is answered on its own.
    await tab.selectHolds(["h1", "h2", "h3"]);
    await tab.decideHolds("release", REASON);
    await tab.expectHoldOutcome(1, { h2: "designator_unknown", h3: "approval_required" });
    // h1 left the open list; h2 and h3 stay.
    await tab.expectHoldRows(2);

    // The policy gives the release of h3 to two people: one request.
    await tab.requestHoldReleases(1);
    expect(holds.requests).toEqual([
      { hold_id: "h3", target_status: "fixed", justification: REASON },
    ]);

    // Dismissing has no designator limit.
    await tab.selectHolds(["h2"]);
    await tab.decideHolds("dismiss", REASON);
    await tab.expectHoldOutcome(1);

    // The panel survives a reload through the URL; every status on demand.
    await tab.reload();
    await tab.openHolds("sast");
    await tab.filterHolds(["open", "released", "dismissed"]);
    await tab.expectHoldRows(2);
    await tab.loadMoreHolds();
    await tab.expectHoldRows(4);
    await tab.expectHoldStatus("h2", "dismissed");
    await tab.expectHoldStatus("h4", "released");

    // Retire the scan target from the drawer. An upload being judged answers
    // 503 with Retry-After first; the form names the wait.
    await tab.openFinding("f1");
    await tab.retireTargetFromDrawer("u1", REASON);
    await tab.expectRetireError("busy", /5/);
    await page.getByTestId("retire-submit").click();
    await tab.expectRetired(2);
  });

  test("a developer reads the holds and cannot decide them or retire a target", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed.email, seed.password);
    await tab.stubFindingsApi(projectId, findingsStub());
    await tab.stubHoldsApi(projectId, holdsStub());

    await tab.openFindings(projectId);
    await tab.expectBaselineKeyBanner(["iac"]);
    await tab.openHolds("sast");
    await tab.expectHoldRows(2);
    await tab.expectHoldsReadOnly();

    await tab.openFinding("f1");
    await tab.expectRetireOffered(false);
  });

  test("a Group Admin retires a scan target with no findings from the status view", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, groupAdmin(seed), seed.password);
    const unit = (unit_id: string, scan_target: string, unit_retired_at: string | null) => ({
      unit_id,
      unit_retired_at,
      tool_family: "semgrep",
      scan_target,
      run_id: `run-${unit_id}`,
      ref: "main",
      commit_sha: null,
      received_at: "2026-12-10T08:00:00Z",
    });
    await tab.stubBaselineUnits(projectId, "sast", [
      unit("u-old", "legacy/", null),
      unit("u-gone", "removed/", "2026-12-12T08:00:00Z"),
    ]);
    await tab.stubHoldsApi(projectId, { holds: {}, retireHeld: 0 });

    await tab.open(projectId);
    await tab.expandGate("sast");
    await tab.expectBaselineUnits("sast", 2);
    // A retired target is not offered again.
    await tab.expectStatusRetireOffered("sast", "u-gone", false);
    await tab.retireTargetFromStatus("sast", "u-old", REASON);
    await tab.expectRetired(0);
  });

  for (const theme of THEMES) {
    test(`the holds panel passes the accessibility scan (${theme})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      const projectId = seed.project_ids[0];
      await pinTheme(page, theme);
      const tab = await signIn(page, groupAdmin(seed), seed.password);
      await tab.stubFindingsApi(projectId, findingsStub());
      await tab.stubHoldsApi(projectId, holdsStub());

      await tab.openFindings(projectId);
      await expectThemeApplied(page, theme);
      await tab.openHolds("sast");
      await tab.expectHoldRows(2);
      await tab.selectHolds(["h1", "h2"]);
      await tab.decideHolds("release", REASON);
      await tab.expectHoldOutcome(1, { h2: "designator_unknown" });
      await axe(page);
    });
  }
});
