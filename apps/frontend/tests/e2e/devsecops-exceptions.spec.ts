/**
 * Finding exceptions in the Findings view of a project's DevSecOps tab and on
 * the group page (stage 2a, unit 2a-14c), against the docker-compose dev
 * stack.
 *
 * The findings and exception endpoints, and the flag in `/v1/about`, answer
 * from stubs in the harness, so the scenario does not depend on how the
 * server's `SECURITY_FINDING_STATES_ENABLED` is set or on uploads it would
 * have to judge first. Roles, sign-in, group members (the approver picker)
 * and the rest of the page are the real stack. Selectors live in
 * `tests/_harness/ProjectDevSecOpsHarness.ts`.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page, type TestInfo } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import {
  ProjectDevSecOpsHarness,
  type ExceptionsStub,
  type FindingsStub,
} from "../_harness/ProjectDevSecOpsHarness";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
const REASON = "Only reachable from the admin console behind SSO.";

function acquireSeed(testInfo: TestInfo): SeedSummary | null {
  try {
    // The primary user is a developer; the first extra member a Group Admin.
    return seedE2eUser({
      projectNames: ["devsecops-exceptions"],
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

/** A date `days` after today (UTC), as the date field takes it. */
function inDays(days: number): string {
  const date = new Date();
  date.setUTCDate(date.getUTCDate() + days);
  return date.toISOString().slice(0, 10);
}

function finding(id: string, patch: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id,
    check_type: "sast",
    tool_family: "semgrep",
    rule_id: `python.rule.${id}`,
    severity: "high",
    fingerprint_basis: "resource",
    secret: false,
    location_uri: "src/admin/views.py",
    start_line: 42,
    resource_key: null,
    package_purl: null,
    package_ref: null,
    vulnerability_ref: null,
    status: "analyzing",
    effective_status: "analyzing",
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
    exception_expires_on: null,
    sla_paused: false,
    revocation_confirmed_at: null,
    secondary_source: false,
    source_switched_at: null,
    ...patch,
  };
}

function detailOf(item: Record<string, unknown>): Record<string, unknown> {
  return {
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
    units: [],
    occurrences: [],
    occurrence_total: 0,
  };
}

function findingsStub(): FindingsStub {
  const plain = finding("f1");
  const excepted = finding("f2", {
    effective_status: "suppressed",
    active_exception_id: "exc-1",
    exception_expires_on: inDays(30),
    sla_paused: true,
  });
  return {
    page: {
      items: [plain, excepted],
      next_cursor: null,
      baseline_key_missing_check_types: [],
      baseline_sources: [],
    },
    details: { f1: detailOf(plain), f2: detailOf(excepted) },
  };
}

function exception(id: string, patch: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id,
    scope_kind: "project_rule",
    project_id: "project",
    group_id: "group",
    security_finding_id: null,
    check_type: "sast",
    rule_id: "python.rule.f2",
    path_pattern: null,
    justification: REASON,
    decision_kind: "compensating_control",
    requested_by_user_id: null,
    approval_target_user_id: null,
    approver_user_id: null,
    requested_at: "2026-12-01T09:00:00Z",
    approved_at: "2026-12-02T09:00:00Z",
    expires_on: inDays(30),
    status: "approved",
    reject_reason: null,
    revoke_reason: null,
    closed_at: null,
    closed_by_user_id: null,
    pauses_sla: true,
    approval_id: `approval-${id}`,
    covered_finding_count: 3,
    inherited: false,
    ...patch,
  };
}

function exceptionsStub(seed: SeedSummary): ExceptionsStub {
  return {
    items: [
      exception("exc-1", { requested_by_user_id: seed.user_id }),
      exception("exc-2", {
        scope_kind: "group_rule",
        project_id: null,
        group_id: seed.team_id,
        rule_id: "CKV_AWS_18",
        check_type: "iac",
        inherited: true,
        covered_finding_count: 1,
      }),
      exception("exc-3", { status: "requested", approved_at: null, covered_finding_count: 0 }),
      exception("exc-4", { status: "rejected", reject_reason: "Fix it instead.", covered_finding_count: 0 }),
    ],
    groupItems: { [seed.team_id]: [] },
    pageSize: 2,
    created: [],
    revoked: {},
  };
}

async function signIn(page: Page, email: string, password: string): Promise<ProjectDevSecOpsHarness> {
  const auth = new AuthHarness(page);
  await auth.gotoLogin();
  await auth.login(email, password);
  return new ProjectDevSecOpsHarness(page);
}

function groupAdmin(seed: SeedSummary): { email: string; user_id: string } {
  const admin = seed.extra_members?.find((member) => member.role === "group_admin");
  expect(admin, "the seed has no Group Admin member").toBeDefined();
  return admin!;
}

async function axe(page: Page): Promise<void> {
  const results = await new AxeBuilder({ page })
    .withTags(AXE_TAGS)
    .exclude(".tsqd-parent-container")
    .analyze();
  expect(results.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test.describe("@devsecops finding exceptions", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a developer asks for an exception of one finding and revokes their own", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const admin = groupAdmin(seed);
    const tab = await signIn(page, seed.email, seed.password);
    const exceptions = exceptionsStub(seed);
    await tab.stubFindingsApi(projectId, findingsStub());
    await tab.stubExceptionsApi(projectId, {
      ...exceptions,
      createRefusalOnce: [
        422,
        "finding-exception-expiry",
        { reason: "expiry_beyond_cap", latest_allowed: "2027-06-12" },
      ],
      revokeBusyOnce: true,
    });

    await tab.openFindings(projectId);
    await tab.expectFindingRows(2);
    await tab.expectRowExcepted("f1", false);
    await tab.expectRowExcepted("f2", true);
    await tab.filterExcepted("true");
    await tab.expectFindingRows(1);
    await tab.filterExcepted("any");
    await tab.expectFindingRows(2);

    // One finding is the only scope a developer asks for; a Group Admin of
    // the project's group can be named to decide.
    await tab.openFinding("f1");
    await tab.expectFindingExcepted(null);
    await tab.startExceptionRequest("finding");
    await tab.expectExceptionScopes(["finding"]);
    await tab.expectApproverOffered(admin.user_id);
    await tab.fillExceptionRequest({
      decision: "compensating_control",
      justification: REASON,
      expiresOn: inDays(400),
      pausesSla: true,
      approverUserId: admin.user_id,
    });
    // The server's cap is named with the latest day it allows.
    await tab.submitExceptionRequest();
    await tab.expectExceptionRequestError("expiry_beyond_cap", /2027/);
    await tab.fillExceptionRequest({ expiresOn: inDays(60) });
    await tab.submitExceptionRequest();
    await tab.expectExceptionRequested();
    expect(exceptions.created?.at(-1)).toEqual({
      scope_kind: "finding",
      security_finding_id: "f1",
      decision_kind: "compensating_control",
      justification: REASON,
      expires_on: inDays(60),
      pauses_sla: true,
      approval_target_user_id: admin.user_id,
    });

    // The covered finding links to its exception.
    await tab.closeDrawer();
    await tab.openFinding("f2");
    await tab.expectFindingExcepted("exc-1");
    await tab.openFindingException();
    await tab.expectExceptionDrawerFor("exc-1");
    await tab.expectExceptionDetail({ status: "approved", inForce: true, covered: 3, slaPaused: true });

    // The requester revokes their own; an upload being judged answers 503 first.
    await tab.revokeException("The admin console moved behind a VPN.");
    await tab.expectRevokeError("busy", /5/);
    await page.getByTestId("exception-revoke-submit").click();
    await tab.expectExceptionDetail({ status: "revoked", inForce: false });
    expect(exceptions.revoked).toEqual({ "exc-1": "The admin console moved behind a VPN." });

    // The panel lists requested and approved ones first, a page at a time.
    await page.keyboard.press("Escape");
    await tab.openExceptions();
    await tab.expectExceptionRows(2);
    await tab.loadMoreExceptions();
    await tab.expectExceptionRows(3);
    await tab.filterExceptions(["requested", "approved", "rejected", "expired", "revoked"]);
    await tab.expectExceptionRows(2);
    await tab.loadMoreExceptions();
    await tab.loadMoreExceptions();
    await tab.expectExceptionRows(5);
    await tab.expectExceptionStatus("exc-4", "rejected");

    // A group rule that reaches the project is revoked on the group page.
    await tab.openException("exc-2");
    await tab.expectExceptionDetail({ status: "approved", inherited: true, covered: 1 });
    await tab.expectRevokeOffered(false);
    // The drawer survives a reload through the URL.
    await tab.reload();
    await tab.expectExceptionDrawerFor("exc-2");
  });

  test("a Group Admin asks for wider scopes, a path pattern checked as it is typed", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const admin = groupAdmin(seed);
    const tab = await signIn(page, admin.email, seed.password);
    const exceptions = exceptionsStub(seed);
    await tab.stubFindingsApi(projectId, findingsStub());
    await tab.stubExceptionsApi(projectId, exceptions);

    await tab.openFindings(projectId);
    await tab.openFinding("f1");
    await tab.startExceptionRequest("finding");
    await tab.expectExceptionScopes(["finding", "project_rule", "path_pattern"]);
    await tab.fillExceptionRequest({ scope: "path_pattern" });
    // The first path segment is a name; at most 16 wildcards.
    await tab.fillExceptionRequest({ path: "**/tests" });
    await tab.expectPathPatternRefused("path_pattern_too_wide");
    await tab.fillExceptionRequest({ path: `tests/${"*/".repeat(17)}x` });
    await tab.expectPathPatternRefused("path_pattern_too_complex");
    await tab.fillExceptionRequest({ path: "src/admin/**" });
    await tab.expectPathPatternRefused(null);
    await tab.fillExceptionRequest({
      decision: "accept",
      justification: REASON,
      expiresOn: inDays(90),
      pausesSla: false,
    });
    await tab.submitExceptionRequest();
    await tab.expectExceptionRequested();
    expect(exceptions.created?.at(-1)).toEqual({
      scope_kind: "path_pattern",
      path_pattern: "src/admin/**",
      check_type: "sast",
      decision_kind: "accept",
      justification: REASON,
      expires_on: inDays(90),
      pauses_sla: false,
    });

    // A rule of the project, from the panel, without a finding.
    await page.keyboard.press("Escape");
    await tab.openExceptions();
    await tab.startExceptionRequest("panel");
    await tab.expectExceptionScopes(["project_rule", "path_pattern"]);
    await tab.fillExceptionRequest({
      scope: "project_rule",
      check: "iac",
      rule: "CKV_AWS_18",
      decision: "compensating_control",
      justification: REASON,
      expiresOn: inDays(30),
    });
    await tab.submitExceptionRequest();
    await tab.expectExceptionRequested();
    expect(exceptions.created?.at(-1)).toMatchObject({
      scope_kind: "project_rule",
      check_type: "iac",
      rule_id: "CKV_AWS_18",
    });

    // A Group Admin revokes any approved exception of the project. The two
    // new requests fill the first page (two a page), so exc-1 is on the next.
    await tab.expectExceptionRows(2);
    await tab.loadMoreExceptions();
    await tab.expectExceptionRows(4);
    await tab.openException("exc-1");
    await tab.expectRevokeOffered(true);
  });

  test("a Group Admin asks for a group rule on the group page", async ({ page }, testInfo) => {
    const seed = acquireSeed(testInfo);
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const admin = groupAdmin(seed);
    const tab = await signIn(page, admin.email, seed.password);
    const exceptions = exceptionsStub(seed);
    exceptions.groupItems = {
      [seed.team_id]: [
        exception("grp-1", { scope_kind: "group_rule", project_id: null, group_id: seed.team_id, check_type: "iac", rule_id: "CKV_AWS_18", covered_finding_count: 4 }),
      ],
    };
    await tab.stubFindingsApi(projectId, findingsStub());
    await tab.stubExceptionsApi(projectId, exceptions);

    await tab.openGroupExceptions(seed.team_id);
    await tab.expectExceptionRows(1);
    await tab.startExceptionRequest("panel");
    await tab.expectExceptionScopes(["group_rule"]);
    await tab.fillExceptionRequest({
      check: "sast",
      rule: "python.lang.security.audit.eval-detected",
      decision: "accept",
      justification: REASON,
      expiresOn: inDays(45),
    });
    await tab.submitExceptionRequest();
    await tab.expectExceptionRequested();
    expect(exceptions.created?.at(-1)).toEqual({
      check_type: "sast",
      rule_id: "python.lang.security.audit.eval-detected",
      decision_kind: "accept",
      justification: REASON,
      expires_on: inDays(45),
      pauses_sla: false,
    });
    await tab.expectExceptionRows(2);
    await tab.openException("grp-1");
    await tab.expectExceptionDetail({ status: "approved", covered: 4, inherited: false });
    await tab.expectRevokeOffered(true);
  });

  for (const theme of THEMES) {
    test(`the exception form and drawer pass the accessibility scan (${theme})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo);
      if (seed === null) return;
      const projectId = seed.project_ids[0];
      await pinTheme(page, theme);
      const admin = groupAdmin(seed);
      const tab = await signIn(page, admin.email, seed.password);
      await tab.stubFindingsApi(projectId, findingsStub());
      await tab.stubExceptionsApi(projectId, exceptionsStub(seed));

      await tab.openFindings(projectId);
      await expectThemeApplied(page, theme);
      await tab.openFinding("f1");
      await tab.startExceptionRequest("finding");
      await tab.fillExceptionRequest({ scope: "path_pattern", path: "**/x" });
      await tab.expectPathPatternRefused("path_pattern_too_wide");
      await axe(page);

      await tab.closeDrawer();
      await tab.openExceptions();
      await tab.openException("exc-1");
      await tab.expectExceptionDetail({ status: "approved" });
      await axe(page);
    });
  }
});
