/**
 * SCA findings in the DevSecOps findings view (stage 2b, unit 2b-16).
 *
 *   S1 - the list names each finding's source and filters by it; an SCA row
 *        expands to the installed and fixed versions, the lifecycle beside
 *        the person's verdict, the deadline a person set, and a link that
 *        opens the finding's row in the Vulnerabilities tab drawer. A status
 *        change on a cut-over check starts from the person's verdict.
 *   S2 - while a check's verdicts have not moved, a notice says its portal
 *        findings are on the Vulnerabilities tab; once they moved it is gone.
 *   N  - at 390 px the view, with a row expanded, does not spill sideways.
 *   A  - the list with an expanded row, and the notice, pass the
 *        accessibility scan in both themes.
 *
 * The e2e stack has no cut-over pair, so the findings API and the project's
 * `verdict_cutover` come from stubs in the harness; the link goes to a real
 * vulnerability finding of the seeded scan, so the drawer it opens is the
 * real one. Selectors live in `tests/_harness/ProjectDevSecOpsHarness.ts`.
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

function acquireSeed(testInfo: TestInfo, name: string): SeedSummary | null {
  try {
    return seedE2eUser({ projectNames: [name], withScan: true, vulnerabilityCount: 4 });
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
    overdue: false,
    revocation_confirmed_at: null,
    secondary_source: false,
    observed_by: ["sarif"],
    verdict_cut_over: false,
    verdict_status: null,
    due_source: null,
    source_switched_at: null,
    ...patch,
  };
}

function sca(id: string, patch: Record<string, unknown> = {}) {
  return finding(id, {
    check_type: "sca",
    tool_family: null,
    rule_id: `CVE-2026-${id}`,
    fingerprint_basis: "package",
    location_uri: null,
    start_line: null,
    package_purl: "pkg:npm/axios",
    vulnerability_ref: `CVE-2026-${id}`,
    ...patch,
  });
}

function detailOf(
  item: Record<string, unknown>,
  observations: Array<Record<string, unknown>> = [],
) {
  return {
    ...item,
    gate_baseline_source: item.check_type === "sca" ? "self_scan" : null,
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
    observations,
    observation_total: observations.length,
  };
}

/** f1 an upload's SAST finding; s1 the portal's, cut over; s2 shared, not cut over; s3 secondary. */
function stub(vulnerabilityFindingId: string): FindingsStub {
  const s1 = sca("1001", {
    status: "fixed",
    effective_status: "fixed",
    resolved_at: "2026-12-10T09:00:00Z",
    reopened_count: 2,
    due_on: "2026-12-15",
    due_source: "manual",
    overdue: true,
    observed_by: ["portal"],
    verdict_cut_over: true,
    verdict_status: "exploitable",
  });
  const s2 = sca("1002", {
    package_purl: "pkg:npm/lodash",
    observed_by: ["portal", "sarif"],
    due_on: "2027-01-10",
    due_source: "sla",
  });
  const s3 = sca("1003", { status: null, effective_status: null, secondary_source: true });
  const items = [finding("f1"), s1, s2, s3];
  return {
    page: {
      items,
      next_cursor: null,
      baseline_key_missing_check_types: [],
      baseline_sources: [
        { check_type: "sca", baseline_source: "self_scan", configured_source: null, secondary_total: 1 },
        { check_type: "container", baseline_source: "sarif_upload", configured_source: null, secondary_total: 0 },
      ],
    },
    details: {
      f1: detailOf(items[0]),
      [s1.id]: detailOf(s1, [
        {
          vulnerability_finding_id: vulnerabilityFindingId,
          scan_id: "scan-1",
          scan_kind: "source",
          scan_status: "succeeded",
          ref: "main",
          scanned_at: "2026-12-09T09:00:00Z",
          completed_at: "2026-12-09T09:10:00Z",
          package: "pkg:npm/axios@0.21.0",
          installed_version: "0.21.0",
          fixed_version: "0.21.1",
        },
      ]),
      [s2.id]: detailOf(s2),
      [s3.id]: detailOf(s3),
    },
    statusChanges: [],
  };
}

async function signIn(page: Page, seed: SeedSummary): Promise<ProjectDevSecOpsHarness> {
  const auth = new AuthHarness(page);
  await auth.clearAuthState();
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

test.describe("@devsecops SCA findings in the findings view", () => {
  test("S1) SCA rows: source, filter, expansion, verdict and the Vulnerabilities tab link", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo, "devsecops-sca-s1");
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed);
    const vulnerabilityId = await tab.apiFirstVulnerabilityFindingId(
      seed.email,
      seed.password,
      projectId,
    );
    const findings = stub(vulnerabilityId);
    await tab.stubFindingsApi(projectId, findings);
    await tab.stubVerdictCutover(projectId, [{ check_type: "sca", state: "cut_over" }]);

    await tab.openFindings(projectId);
    await tab.expectRowIds(["f1", "1001", "1002"]);
    await tab.expectPortalFindingsElsewhere([]);
    await tab.expectRowSources("f1", ["sarif"]);
    await tab.expectRowSources("1001", ["portal"]);
    await tab.expectRowSources("1002", ["sarif", "portal"]);
    await tab.expectExpandable("f1", false);
    await tab.expectExpandable("1001", true);

    await tab.filterSources(["portal"]);
    await tab.expectRowIds(["1001", "1002"]);
    await tab.filterSources([]);
    await tab.expectRowIds(["f1", "1001", "1002"]);

    await tab.expandFinding("1001");
    expect(await tab.packageDetails("1001")).toEqual({
      cutOver: "true",
      installed: "0.21.0",
      fixed: "0.21.1",
      status: "fixed",
      verdict: "exploitable",
      verdictDiffers: "true",
      dueSource: "manual",
      overdue: "true",
      vulnerabilityHref: `/projects/${projectId}?tab=vulnerabilities&vuln=${vulnerabilityId}`,
      secondary: false,
    });
    await tab.expandFinding("1002");
    const before = await tab.packageDetails("1002");
    expect([before.cutOver, before.status, before.verdict, before.dueSource]).toEqual([
      "false",
      "analyzing",
      null,
      "sla",
    ]);
    expect(before.vulnerabilityHref).toBeNull();

    // A change on the cut-over check starts from the person's verdict.
    await tab.openFinding("1001");
    await tab.changeStatus("analyzing");
    await expect
      .poll(() => findings.statusChanges?.at(-1))
      .toMatchObject({ id: "1001", status: "analyzing", expected_status: "exploitable" });
    await tab.closeDrawer();

    await tab.openVulnerabilityFromRow("1001");
    expect(new URL(page.url()).searchParams.get("vuln")).toBe(vulnerabilityId);
  });

  test("S2) a check whose verdicts have not moved points to the Vulnerabilities tab", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo, "devsecops-sca-s2");
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    const tab = await signIn(page, seed);
    await tab.stubFindingsApi(projectId, stub("unused"));
    await tab.stubVerdictCutover(projectId, [{ check_type: "sca", state: "pending" }]);

    await tab.openFindings(projectId);
    await tab.expectPortalFindingsElsewhere(["sca"]);
  });

  test("N) at 390 px an expanded row does not push the page sideways", async ({
    page,
  }, testInfo) => {
    const seed = acquireSeed(testInfo, "devsecops-sca-narrow");
    if (seed === null) return;
    const projectId = seed.project_ids[0];
    await page.setViewportSize({ width: 390, height: 844 });
    const tab = await signIn(page, seed);
    await tab.stubFindingsApi(projectId, stub("unused"));
    await tab.stubVerdictCutover(projectId, [{ check_type: "sca", state: "pending" }]);

    await tab.openFindings(projectId);
    await tab.expectRowIds(["f1", "1001", "1002"]);
    await tab.expandFinding("1001");
    const spill = await page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(spill).toBe(0);
  });

  for (const theme of THEMES) {
    test(`A) an expanded SCA row and the notice pass the accessibility scan (${theme})`, async ({
      page,
    }, testInfo) => {
      const seed = acquireSeed(testInfo, "devsecops-sca-a11y");
      if (seed === null) return;
      const projectId = seed.project_ids[0];
      await pinTheme(page, theme);
      const tab = await signIn(page, seed);
      await tab.stubFindingsApi(projectId, stub("unused"));
      await tab.stubVerdictCutover(projectId, [{ check_type: "sca", state: "pending" }]);

      await tab.openFindings(projectId);
      await expectThemeApplied(page, theme);
      await tab.expectPortalFindingsElsewhere(["sca"]);
      await tab.expandFinding("1001");
      await tab.expandFinding("1002");
      await axe(page);
    });
  }
});
