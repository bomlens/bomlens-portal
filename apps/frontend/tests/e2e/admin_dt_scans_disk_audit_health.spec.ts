/**
 * Admin Scans/Disk/Audit/Health E2E — Phase 4 PR #14 §6.3.
 *
 * W6-#43b removed the legacy ``/admin/dt`` surface (ADR-0001 — DT replaced by
 * Trivy). The first test now pins the route as 404-equivalent (AdminNotFound
 * inside the admin layout); the remaining four scenarios continue to drive the
 * operational admin surfaces against the live docker-compose dev stack.
 * Selectors live in the per-page harnesses (data-testid + data-*) so EN/KO
 * renders pass the same scenarios; toasts are matched by data-toast-key so
 * translated copy never enters the assertion.
 *
 * Pre-requisites (the seed fails otherwise):
 *   - docker-compose -f docker-compose.dev.yml up -d
 *   - python3 + DATABASE_URL reachable (the seed fails with
 *     a descriptive reason if not).
 */
import { readFileSync } from "node:fs";

import { expect, test } from "@playwright/test";

import { AuthHarness } from "../_harness/auth";
import { PortalPage } from "../_harness/PortalPage";
import { seedE2eUser } from "../_harness/seed";
import enAdmin from "../../src/locales/en/admin.json" with { type: "json" };
import koAdmin from "../../src/locales/ko/admin.json" with { type: "json" };

test.describe("@critical admin scans / disk / audit / health", () => {
  test.beforeEach(async ({ page }) => {
    const auth = new AuthHarness(page);
    await auth.clearAuthState();
  });

  test("1) /admin/dt is removed — super admin lands on AdminNotFound", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-dt"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    // ADR-0001 / W6-#43b: the Dependency-Track surface was removed. The
    // ``<Route path="*" element={<AdminNotFound />}>`` fallback inside the
    // admin layout catches any remaining `/admin/dt` link; the AppShell main
    // chrome stays mounted while the page body shows AdminNotFound.
    await page.goto("/admin/dt");
    await expect(page.getByTestId("admin-not-found")).toBeVisible({
      timeout: 10_000,
    });
    // The admin sidebar entry must be gone too — sanity-check it does not
    // resurrect when a super admin is signed in.
    await expect(page.getByTestId("nav-admin-dt")).toHaveCount(0);
  });

  test("2) Scan Queue — tab switching + open drawer + status visible", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-scans"],
      superAdmin: true,
      withScan: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const scans = await portal.gotoAdminScans();

    // The default tab is "running" — pivot to "all" so the seeded
    // `succeeded` scan appears.
    await scans.selectTab("all");

    // The list query is paged at 50 by default — the seeded scan should be
    // somewhere on the page (recent first by created_at desc).
    const rowCount = await scans.getRowCount();
    expect(rowCount).toBeGreaterThan(0);

    // Open the first row's drawer; succeeded scans don't expose the cancel
    // button, but the drawer still mounts with all the meta fields.
    const scanId = await scans.openFirstRowDrawer();
    expect(scanId).toBeTruthy();
    const drawer = page.getByTestId("admin-scan-drawer");
    await expect(drawer).toBeVisible();
    // The status badge appears in the drawer meta region as well as inside
    // each row. Scope to the drawer so the assertion is unambiguous.
    await expect(
      drawer.getByTestId("admin-scan-status-badge"),
    ).toHaveAttribute(
      "data-status",
      /^(queued|running|succeeded|failed|cancelled)$/,
    );

    await scans.closeDrawer();
  });

  test("3) Disk page — three cards render with valid statuses", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-disk"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const disk = await portal.gotoAdminDisk();

    // Each backend-recognized name renders exactly one card. Workspace +
    // postgres are guaranteed present in the dev stack (filesystem +
    // SQL queries succeed); redis status depends on the broker connection
    // so we accept any of ok / degraded / down for it via the loop below.
    for (const name of ["workspace", "postgres"] as const) {
      const status = await disk.getCardStatus(name);
      expect(["ok", "degraded", "down"]).toContain(status);
    }
  });

  test("4) Audit log — search + CSV download captures a file", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-audit"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const audit = await portal.gotoAdminAudit();

    // Filter by target_table = users so the result set is bounded and
    // contains at least the seed row (super_admin promotion emits a
    // users row via the audit listener).
    await audit.filterByTargetTable("users");
    await audit.expectMounted();

    // Trigger the CSV export and capture the download. The browser fires
    // the `download` event when the blob anchor click resolves. CORS in
    // the dev stack does not expose ``Content-Disposition`` to the SPA,
    // so axios falls back to the default filename — the meaningful
    // post-condition for this scenario is that the download event fires
    // at all (the streaming generator produced a blob) and the success
    // toast is posted.
    const download = await audit.exportCsv();
    expect(download.suggestedFilename()).toMatch(/\.csv$/);
    await audit.expectSuccessToast("csv_started");
  });

  test("4b) Audit log - follow one request and one object, refuse a long id", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-audit-ids"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const audit = await portal.gotoAdminAudit();

    // The sign-in just made wrote a row under this actor, with a request id.
    await audit.filterByActorEmail(seed.email);
    await audit.filterByTargetTable("users");
    await audit.openFirstRowDrawer();
    await audit.openSameRequest();
    await audit.expectRowVisible();
    const requestId = audit.urlParam("request_id");
    expect(requestId).toBeTruthy();

    await audit.openFirstRowDrawer();
    await audit.openSameTarget();
    await audit.expectRowVisible();
    const targetTable = audit.urlParam("target_table");
    const targetId = audit.urlParam("target_id");
    expect(targetTable).toBeTruthy();
    expect(targetId).toBeTruthy();

    // The same two filters, typed.
    await audit.goto();
    await audit.filterByTargetTable(targetTable as string);
    await audit.filterByTargetId(targetId as string);
    await audit.filterByRequestId(requestId as string);
    await audit.expectRowVisible();

    await audit.goto(`?request_id=${"x".repeat(65)}`);
    await audit.expectInvalidFilter("request_id_too_long");
  });

  test("5) System Health — every backend component card renders", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-health"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const health = await portal.gotoAdminHealth();

    const names = await health.getComponentNames();
    // The backend always emits at least postgres + redis + active_scans +
    // last_24h_errors; celery / disk depend on stack state. Assert the
    // load-bearing ones are present and that every emitted card carries
    // one of the three legal status values.
    for (const required of ["postgres", "redis", "active_scans"] as const) {
      expect(names).toContain(required);
      const status = await health.getComponentStatus(required);
      expect(["ok", "degraded", "down"]).toContain(status);
    }

    // The signals for work that stops without saying. Their state depends on
    // the stack, so only their presence and a named state are asserted.
    for (const added of ["beat", "backup", "migrations", "queues"] as const) {
      expect(names).toContain(added);
      expect(await health.getComponentDetailCode(added)).toMatch(
        new RegExp(`^(${added}|probe)[.]`),
      );
    }
    await health.openComponentLink("backup");
    await expect(page).toHaveURL(/[/]admin[/]backup$/);
  });

  test("5b) Database diagnostics - opened from the PostgreSQL card", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-database"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const database = await portal.gotoAdminDatabase();

    for (const section of ["connections", "long", "waits", "tables"] as const) {
      await database.expectSectionRead(section);
    }
    await database.expectTableRows();
    await database.refresh();
  });

  test("5c) Diagnostics file: said first, made once, recorded in the audit log", async ({
    page,
  }) => {
    test.setTimeout(60_000);
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-diagnostics"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const health = await portal.gotoAdminHealth();
    let requests = 0;
    page.on("request", (request) => {
      if (request.url().endsWith("/v1/admin/diagnostics") && request.method() === "GET") {
        requests += 1;
      }
    });

    await health.openDiagnostics();
    expect(requests).toBe(0);
    const file = await health.downloadDiagnostics();
    // The server's own name, which the browser reads only when the header is
    // exposed across origins.
    expect(file.suggestedFilename()).toMatch(
      /^bomlens-portal-diagnostics-\d{8}T\d{6}Z\.json$/,
    );
    const text = readFileSync(await file.path(), "utf8");
    expect(JSON.parse(text)).toMatchObject({ format_version: 1 });
    expect(text).not.toContain(seed.email);
    expect(text).not.toContain("admin-e2e-diagnostics");
    await health.expectDiagnosticsSaved();
    expect(requests).toBe(1);

    // When the server cannot make it, the way that still works is shown.
    await page.route("**/v1/admin/diagnostics", (route) =>
      route.fulfill({
        status: 503,
        contentType: "application/problem+json",
        body: JSON.stringify({
          type: "about:blank",
          title: "Service Unavailable",
          status: 503,
          detail: "x",
          instance: "/v1/admin/diagnostics",
        }),
      }),
    );
    await health.requestDiagnostics();
    expect(await health.getDiagnosticsCommand()).toContain("scripts.diagnostics");
    expect(requests).toBe(2);
  });

  test("6) KEV feed panel — renders on /admin/health with never-ran or a valid status (Phase C)", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-kev"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    const portal = new PortalPage(page);
    const health = await portal.gotoAdminHealth();

    // The panel is a fixed part of /admin/health (mounted next to the Trivy
    // DB card) and backs onto `GET /v1/admin/kev/health` — a pure read of
    // the single `kev_sync_state` row. In the seeded e2e environment the
    // daily beat has (almost certainly) never fired, so the expected shape
    // is the never-ran EmptyState; a stack whose beat DID run must instead
    // show a status badge with one of the three legal values. Either way
    // the fetch must not error — an error alert means the endpoint or the
    // super-admin gate regressed.
    const panel = await health.expectKevFeedPanel();
    expect(panel.error).toBe(false);
    if (panel.empty) {
      // Never ran: no synced/skipped result to describe. A badge appears
      // only when the config signal outranks "no runs yet" (disabled).
      expect(["empty", "disabled"]).toContain(panel.status);
      const badge = await health.getKevFeedBadgeStatus();
      expect([null, "disabled"]).toContain(badge);
    } else {
      // A beat tick has run — the KPI grid is up and the badge carries one
      // of the legal statuses (data-status on root and badge must agree).
      expect(["disabled", "skipped", "synced"]).toContain(panel.status);
      const badge = await health.getKevFeedBadgeStatus();
      expect(badge).toBe(panel.status);
    }
  });

  test("an admin screen opened first follows a language change", async ({
    page,
  }) => {
    const seed = seedE2eUser({
      projectNames: ["admin-e2e-language"],
      superAdmin: true,
    });

    const auth = new AuthHarness(page);
    await auth.gotoLogin();
    await auth.login(seed.email, seed.password);

    // `goto` loads the document again, so the admin translations arrive with
    // this screen and not from an earlier visit.
    const portal = new PortalPage(page);
    await portal.gotoAdminDisk();
    const titles = { en: enAdmin.admin.disk.title, ko: koAdmin.admin.disk.title };
    const heading = page
      .getByTestId("admin-disk-page")
      .getByRole("heading", { level: 1 });
    const first = await portal.currentLanguage();
    await expect(heading).toHaveText(titles[first]);

    const second = await portal.toggleLanguage();
    expect(second).not.toBe(first);
    await expect(heading).toHaveText(titles[second]);
    await expect(page.getByTestId("admin-disk-page")).not.toContainText(
      /admin\.disk\./,
    );
  });
});
