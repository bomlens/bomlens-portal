/**
 * Requests of the findings workflow in the approval queue: a security
 * finding's status, a hold's release and a finding exception (stage 2a,
 * unit 2a-14c), against the docker-compose dev stack. SCA findings and
 * other security findings are one kind with a check (unit 2b-15).
 *
 * The rows, their decisions and the exception details answer from stubs in
 * `ApprovalsHarness.stubTransitionQueue`, added to the server's own queue,
 * so the scenario covers every refusal the decision endpoint names without
 * building the uploads, holds and baseline keys each one needs. Sign-in,
 * roles and the page are the real stack.
 *
 * Tagged `@transition-approvals`.
 */
import AxeBuilder from "@axe-core/playwright";
import { expect, test, type Page } from "@playwright/test";

import { ApprovalsHarness, type TransitionQueueStub } from "../_harness/ApprovalsHarness";
import { AuthHarness } from "../_harness/auth";
import { seedE2eUser, type SeedSummary } from "../_harness/seed";
import { expectThemeApplied, pinTheme, THEMES } from "../_harness/theme";
import { waitForSettledScreen } from "../_harness/settle";

const AXE_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];

function acquireSeed(): SeedSummary {
  return seedE2eUser({
    projectNames: ["approvals-findings"],
    extraMembers: 1,
    extraTeamAdmin: true,
  });
}

function row(
  id: string,
  kind: "security_finding" | "hold" | "exception",
  seed: SeedSummary,
  patch: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    id,
    subject_kind: kind,
    finding_id: null,
    security_finding_id: kind === "security_finding" ? `sf-${id}` : null,
    hold_id: kind === "hold" ? `hold-${id}` : null,
    exception_id: kind === "exception" ? `exc-${id}` : null,
    project_id: seed.project_ids[0],
    team_id: seed.team_id,
    target_status:
      kind === "hold" ? "fixed" : kind === "exception" ? "approved" : "not_affected",
    justification: "The handler is behind the admin console and SSO.",
    requested_by_user_id: seed.user_id,
    state: "pending",
    decided_by_user_id: null,
    decision_note: null,
    decided_at: null,
    created_at: "2026-12-14T09:00:00Z",
    ...patch,
  };
}

function exceptionDetail(
  id: string,
  seed: SeedSummary,
  patch: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    id,
    scope_kind: "path_pattern",
    project_id: seed.project_ids[0],
    group_id: seed.team_id,
    security_finding_id: null,
    check_type: "sast",
    rule_id: null,
    path_pattern: "tests/**",
    justification: "Test fixtures hold deliberately unsafe samples.",
    decision_kind: "accept",
    requested_by_user_id: seed.user_id,
    approval_target_user_id: null,
    approver_user_id: null,
    requested_at: "2026-12-14T09:00:00Z",
    approved_at: null,
    expires_on: "2027-03-31",
    status: "requested",
    reject_reason: null,
    revoke_reason: null,
    closed_at: null,
    closed_by_user_id: null,
    pauses_sla: true,
    approval_id: `approval-${id}`,
    covered_finding_count: 0,
    inherited: false,
    ...patch,
  };
}

function queue(seed: SeedSummary, approverId: string): TransitionQueueStub {
  return {
    items: [
      row("a-finding", "security_finding", seed),
      row("a-hold", "hold", seed),
      row("a-exc", "exception", seed),
      row("a-exc-secondary", "exception", seed),
      row("a-key", "hold", seed),
      row("a-own", "exception", seed, { requested_by_user_id: approverId }),
      // A request on a package finding names the identity row (no request
      // names a scan row since 0.31.0) and reads as a finding with its check.
      row("a-sca", "security_finding", seed, {
        check_type: "sca",
        vulnerability_finding_id: "vf-latest",
        subject_ref: "CVE-2021-44906",
        subject_package_purl: "pkg:npm/minimist@1.2.0",
        severity: "critical",
      }),
      row("a-container", "security_finding", seed, {
        check_type: "container",
        vulnerability_finding_id: "vf-a-container",
        subject_ref: "CVE-2023-0464",
        subject_package_purl: "pkg:deb/debian/openssl@1.1.1n-0+deb11u3",
        severity: "high",
      }),
    ],
    refusals: {
      "a-finding": { status: 503, reason: "subject_busy", type: "security-finding-busy", retryAfter: 5, once: true },
      "a-hold": { status: 403, reason: "self_decision", type: "security-finding-hold-target-retirer" },
      "a-exc-secondary": { status: 409, reason: "subject_state", type: "finding-exception-secondary-source" },
      "a-key": { status: 403, reason: "baseline_key_holder" },
    },
    decisions: [],
    exceptions: {
      "exc-a-exc": exceptionDetail("exc-a-exc", seed, { approval_target_user_id: approverId }),
      "exc-a-exc-secondary": exceptionDetail("exc-a-exc-secondary", seed, {
        scope_kind: "finding",
        security_finding_id: "sf-1",
        path_pattern: null,
      }),
      "exc-a-own": exceptionDetail("exc-a-own", seed, { requested_by_user_id: approverId }),
    },
  };
}

async function signIn(page: Page, email: string, password: string): Promise<ApprovalsHarness> {
  const auth = new AuthHarness(page);
  await auth.gotoLogin();
  await auth.login(email, password);
  return new ApprovalsHarness(page);
}

function groupAdmin(seed: SeedSummary): { email: string; user_id: string } {
  const admin = seed.extra_members?.find((member) => member.role === "group_admin");
  expect(admin, "the seed has no Group Admin member").toBeDefined();
  return admin!;
}

test.describe("@transition-approvals requests of the findings workflow", () => {
  test.beforeEach(async ({ page }) => {
    await new AuthHarness(page).clearAuthState();
  });

  test("a Group Admin decides findings, holds and exceptions, and reads each refusal", async ({
    page,
  }) => {
    const seed = acquireSeed();
    const admin = groupAdmin(seed);
    const approvals = await signIn(page, admin.email, seed.password);
    const stub = queue(seed, admin.user_id);
    await approvals.stubTransitionQueue(stub);
    await approvals.gotoApprovals();

    await approvals.expectTransitionKind("a-finding", "finding");
    await approvals.expectTransitionKind("a-hold", "hold");
    await approvals.expectTransitionKind("a-exc", "exception");
    await approvals.expectTransitionSubject("a-exc", /tests\/\*\*/);

    // The requester named this Group Admin; refusing needs a reason.
    await approvals.expectNamedApprover("a-exc", true);
    await approvals.expectNamedApprover("a-exc-secondary", false);
    await approvals.expectRejectNeedsNote("a-exc");
    await approvals.decideTransition("a-exc", false, "Fix the fixtures instead.");
    await approvals.expectTransitionGone("a-exc");
    expect(stub.decisions?.at(-1)).toEqual({
      id: "a-exc",
      approve: false,
      note: "Fix the fixtures instead.",
    });

    // An upload being judged: the wait is named; the second try goes through.
    await approvals.decideTransition("a-finding", true, "Confirmed with the owners.");
    await approvals.expectTransitionRefusal("a-finding", "subject_busy", /5/);
    await approvals.decideTransition("a-finding", true);
    await approvals.expectTransitionGone("a-finding");

    // Refusals that share a token are told apart by their problem type.
    await approvals.decideTransition("a-hold", true);
    await approvals.expectTransitionRefusal("a-hold", "target_retirer");
    await approvals.decideTransition("a-exc-secondary", true);
    await approvals.expectTransitionRefusal("a-exc-secondary", "exception_secondary_source");
    await approvals.decideTransition("a-key", true);
    await approvals.expectTransitionRefusal("a-key", "baseline_key_holder");

    // Their own request has no buttons.
    await approvals.expectOwnRequestNotDecidable("a-own");
  });

  test("SCA and other findings wait in one list, each with its check and its link", async ({
    page,
  }) => {
    const seed = acquireSeed();
    const admin = groupAdmin(seed);
    const approvals = await signIn(page, admin.email, seed.password);
    await approvals.stubTransitionQueue(queue(seed, admin.user_id));
    await approvals.gotoApprovals();

    const project = `/projects/${seed.project_ids[0]}`;
    for (const id of ["a-sca", "a-container", "a-finding"]) {
      await approvals.expectTransitionKind(id, "finding");
    }
    await approvals.expectTransitionCheck("a-sca", "sca", /^Check: SCA$/);
    await approvals.expectTransitionCheck("a-container", "container", /^Check: Container$/);
    // A package finding's identity row opens its scan row in the
    // Vulnerabilities tab; other findings open the findings view.
    await approvals.expectTransitionLink("a-sca", `${project}?tab=vulnerabilities&vuln=vf-latest`);
    await approvals.expectTransitionLink(
      "a-container",
      `${project}?tab=vulnerabilities&vuln=vf-a-container`,
    );
    await approvals.expectTransitionLink(
      "a-finding",
      `${project}?tab=devsecops&view=findings&finding=sf-a-finding`,
    );
  });

  test("a queue longer than a page is counted whole and steps back when a page empties", async ({
    page,
  }) => {
    const seed = acquireSeed();
    const admin = groupAdmin(seed);
    const approvals = await signIn(page, admin.email, seed.password);
    const items = Array.from({ length: 26 }, (_, n) => row(`p${n + 1}`, "security_finding", seed));
    await approvals.stubTransitionQueue({ items, decisions: [] });
    await approvals.gotoApprovals();
    await approvals.expectTransitionPage(26, /^Page 1 of 2$/);
    await approvals.expectTransitionGone("p26");

    await approvals.nextTransitionPage();
    await approvals.expectTransitionApproval("p26");
    await approvals.expectTransitionPage(26, /^Page 2 of 2$/);
    await approvals.decideTransition("p26", true);
    await approvals.expectTransitionApproval("p1");
    await approvals.expectNoTransitionPaging();
  });

  for (const theme of THEMES) {
    test(`the queue of findings requests passes the accessibility scan (${theme})`, async ({
      page,
    }) => {
      const seed = acquireSeed();
      await pinTheme(page, theme);
      const admin = groupAdmin(seed);
      const approvals = await signIn(page, admin.email, seed.password);
      await approvals.stubTransitionQueue(queue(seed, admin.user_id));
      await approvals.gotoApprovals();
      await expectThemeApplied(page, theme);
      await approvals.expectTransitionSubject("a-exc", /tests\/\*\*/);
      await approvals.decideTransition("a-hold", true);
      await approvals.expectTransitionRefusal("a-hold", "target_retirer");
      await waitForSettledScreen(page);
      const results = await new AxeBuilder({ page })
        .withTags(AXE_TAGS)
        .exclude(".tsqd-parent-container")
        .analyze();
      expect(results.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
    });
  }
});
