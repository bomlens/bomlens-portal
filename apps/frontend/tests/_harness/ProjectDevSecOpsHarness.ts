/**
 * ProjectDevSecOpsHarness: domain verbs for the DevSecOps tab of a project.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 */
import { gzipSync } from "node:zlib";

import { expect, type Route } from "@playwright/test";

import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;
const BACKEND_URL = process.env.E2E_BACKEND_URL ?? "http://localhost:8000";

export type CheckKey =
  | "secret_detection"
  | "sast"
  | "sca"
  | "container"
  | "iac"
  | "dast";

/**
 * A stand-in for the findings API, for scenarios that need findings while
 * the server runs with `SECURITY_FINDING_STATES_ENABLED` off (its default
 * until stage 2a ends). Shapes follow apps/backend/schemas/security_finding_*.
 */
export interface FindingsStub {
  /** The list page: `items`, `baseline_sources` and so on. */
  page: Record<string, unknown> & { items: Array<Record<string, unknown>> };
  /** Detail answers by finding id. */
  details: Record<string, Record<string, unknown>>;
  /** Targets the gate policy gives to two people (the PATCH answers 202). */
  approvalTargets?: string[];
  /** The first status change answers 503 busy. */
  busyOnce?: boolean;
  /** Finding ids a bulk change refuses with `invalid_transition`. */
  bulkRefuses?: string[];
}

const PROBLEM_BASE = "https://trustedoss.dev/problems/";

export class ProjectDevSecOpsHarness extends PortalPage {
  async open(projectId: string, view?: "ci" | "evidence"): Promise<void> {
    await this.gotoProjectDetail(projectId, {
      tab: "devsecops",
      params: view ? { view } : {},
    });
    const root =
      view === "ci"
        ? "devsecops-ci"
        : view === "evidence"
          ? "devsecops-evidence"
          : "devsecops-posture";
    await expect(this.page.getByTestId(root)).toBeVisible({ timeout: TIMEOUT });
  }

  // ───── findings view (unit 2a-14a) ─────────────────────────────────────
  /** Open the findings sub view by URL; `finding` opens the drawer too. */
  async openFindings(projectId: string, finding?: string): Promise<void> {
    await this.gotoProjectDetail(projectId, {
      tab: "devsecops",
      params: { view: "findings", ...(finding ? { finding } : {}) },
    });
  }

  /** Wait until the list answered (rows, an empty state or the notice). */
  async expectFindingsLoaded(): Promise<void> {
    await expect(
      this.page
        .getByTestId("findings-table")
        .or(this.page.getByTestId("findings-table-empty"))
        .or(this.page.getByTestId("findings-unavailable")),
    ).toBeVisible({ timeout: TIMEOUT });
  }

  /**
   * Whether the tab offers the sub view, judged after `/v1/about` answered:
   * the sub view is hidden while the answer is on its way too.
   */
  async expectFindingsViewOffered(offered: boolean): Promise<void> {
    const tab = this.page.getByTestId("devsecops-tab");
    await expect(tab).toHaveAttribute("data-findings", /^(on|off|unknown)$/, {
      timeout: TIMEOUT,
    });
    await expect(this.page.getByTestId("devsecops-view-findings")).toHaveCount(
      offered ? 1 : 0,
    );
  }

  async expectFindingsUnavailable(): Promise<void> {
    await expect(this.page.getByTestId("findings-unavailable")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  /**
   * Answer the findings endpoints of `projectId` from `stub`, and have
   * `/v1/about` say findings are on (the rest of its answer is the server's).
   */
  async stubFindingsApi(projectId: string, stub: FindingsStub): Promise<void> {
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/about"),
      async (route) => {
        const response = await route.fetch();
        const body = (await response.json()) as { features?: Record<string, boolean> };
        await route.fulfill({
          response,
          json: { ...body, features: { ...body.features, security_finding_states: true } },
        });
      },
    );
    let busy = stub.busyOnce === true;
    const root = `/v1/projects/${projectId}/findings`;
    const json = (route: Route, status: number, body: unknown) =>
      route.fulfill({
        status,
        contentType: status >= 400 ? "application/problem+json" : "application/json",
        body: JSON.stringify(body),
      });
    const problem = (status: number, slug: string, reason: string) => ({
      type: `${PROBLEM_BASE}${slug}`,
      title: "Refused",
      status,
      detail: reason,
      reason,
    });
    await this.page.route(
      (url) => url.pathname.endsWith(root) || url.pathname.includes(`${root}/`) || url.pathname.endsWith(`${root}:bulk-transition`),
      async (route) => {
        const request = route.request();
        const path = new URL(request.url()).pathname;
        const tail = path.slice(path.indexOf(root) + root.length);
        if (request.method() === "GET" && tail === "") {
          const prOnly = new URL(request.url()).searchParams.get("pr_only") === "true";
          return json(route, 200, {
            ...stub.page,
            items: stub.page.items.filter((item) => item.pr_only === prOnly),
          });
        }
        if (request.method() === "GET") {
          const found = stub.details[tail.slice(1)];
          return found
            ? json(route, 200, found)
            : json(route, 404, problem(404, "security-finding-not-found", "not_found"));
        }
        if (request.method() === "PATCH" && tail.endsWith("/status")) {
          const id = tail.split("/")[1];
          const body = request.postDataJSON() as { status: string };
          if (busy) {
            busy = false;
            return route.fulfill({
              status: 503,
              contentType: "application/problem+json",
              // The SPA (:5173) and the API (:8000) are different origins
              // here, and Retry-After is not CORS-safelisted: without the
              // expose header the browser hides it, as the backend's
              // CORSMiddleware would without `retry-after` in its list.
              headers: {
                "Retry-After": "5",
                "Access-Control-Expose-Headers": "Retry-After",
              },
              body: JSON.stringify(problem(503, "security-finding-busy", "subject_busy")),
            });
          }
          if (stub.approvalTargets?.includes(body.status)) {
            return json(route, 202, {
              id: "approval-1",
              subject_kind: "security_finding",
              security_finding_id: id,
              target_status: body.status,
              state: "pending",
            });
          }
          stub.details[id] = { ...stub.details[id], status: body.status };
          for (const item of stub.page.items) if (item.id === id) item.status = body.status;
          return json(route, 200, stub.details[id]);
        }
        if (request.method() === "POST" && tail === ":bulk-transition") {
          const body = request.postDataJSON() as { finding_ids: string[]; target_status: string };
          const results = body.finding_ids.map((id) => {
            const refused = stub.bulkRefuses?.includes(id) ?? false;
            if (!refused) {
              for (const item of stub.page.items) if (item.id === id) item.status = body.target_status;
            }
            return refused
              ? { finding_id: id, success: false, status_code: 422, error: "invalid_transition", detail: null, allowed_to: [] }
              : { finding_id: id, success: true, status_code: 200, error: null, detail: null, allowed_to: null };
          });
          const succeeded = results.filter((r) => r.success).length;
          return json(route, 200, {
            target_status: body.target_status,
            total: results.length,
            succeeded,
            failed: results.length - succeeded,
            results,
          });
        }
        return route.continue();
      },
    );
  }

  async expectFindingRows(count: number): Promise<void> {
    await expect(this.page.getByTestId("finding-row")).toHaveCount(count, {
      timeout: TIMEOUT,
    });
  }

  private row(findingId: string) {
    return this.page.locator(
      `[data-testid="finding-row"][data-finding-id="${findingId}"]`,
    );
  }

  async expectFindingStatus(findingId: string, status: string): Promise<void> {
    await expect(this.row(findingId)).toHaveAttribute("data-status", status, {
      timeout: TIMEOUT,
    });
  }

  async expectSecondaryBanner(total: number): Promise<void> {
    await expect(this.page.getByTestId("findings-secondary-banner")).toHaveAttribute(
      "data-total",
      String(total),
    );
  }

  async openPrOnlySection(): Promise<void> {
    await this.page.getByTestId("findings-pr-only-toggle").click();
    await expect(this.page.getByTestId("findings-pr-only-table")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async openFinding(findingId: string): Promise<void> {
    await this.row(findingId).getByTestId("finding-row-open").click();
    await this.expectDrawerFor(findingId);
  }

  async expectDrawerFor(findingId: string): Promise<void> {
    const drawer = this.page.getByTestId("finding-drawer");
    await expect(drawer.locator(`[data-finding-id="${findingId}"]`)).toBeVisible({
      timeout: TIMEOUT,
    });
    await expect(drawer.getByTestId("finding-summary")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page).toHaveURL(new RegExp(`finding=${findingId}`));
  }

  async closeDrawer(): Promise<void> {
    await this.page.keyboard.press("Escape");
    await expect(this.page.getByTestId("finding-drawer")).toHaveCount(0);
    await expect(this.page).not.toHaveURL(/finding=/);
  }

  /** Pick a target in the drawer, give what it needs and submit. */
  async changeStatus(
    target: string,
    options: { justification?: string; revoked?: boolean } = {},
  ): Promise<void> {
    await this.page.getByTestId(`finding-transition-${target}`).click();
    if (options.justification) {
      await this.page
        .getByTestId("finding-transition-justification")
        .fill(options.justification);
    }
    if (options.revoked) {
      await this.page.getByTestId("finding-transition-revoked").check();
    }
    await this.page.getByTestId("finding-transition-submit").click();
  }

  async expectTransitionTargetAbsent(target: string): Promise<void> {
    await expect(this.page.getByTestId("finding-status-form")).toBeVisible();
    await expect(this.page.getByTestId(`finding-transition-${target}`)).toHaveCount(0);
  }

  async expectTransitionError(token: string, text?: RegExp): Promise<void> {
    const notice = this.page.getByTestId("finding-transition-error");
    await expect(notice).toHaveAttribute("data-error", token, { timeout: TIMEOUT });
    if (text) await expect(notice).toHaveText(text);
  }

  async expectApprovalRequested(): Promise<void> {
    await expect(this.page.getByTestId("finding-approval-requested")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async selectFindings(findingIds: string[]): Promise<void> {
    for (const id of findingIds) {
      await this.row(id).getByTestId("finding-row-select").check();
    }
    await expect(this.page.getByTestId("findings-bulk-bar")).toHaveAttribute(
      "data-selected",
      String(findingIds.length),
    );
  }

  async bulkChange(target: string, justification?: string): Promise<void> {
    await this.page.getByTestId("findings-bulk-target").selectOption(target);
    if (justification) {
      await this.page.getByTestId("findings-bulk-justification").fill(justification);
    }
    await this.page.getByTestId("findings-bulk-submit").click();
  }

  async expectBulkResult(succeeded: number, failed: number): Promise<void> {
    const result = this.page.getByTestId("findings-bulk-result");
    await expect(result).toHaveAttribute("data-succeeded", String(succeeded), {
      timeout: TIMEOUT,
    });
    await expect(result).toHaveAttribute("data-failed", String(failed));
    await expect(result.getByTestId("findings-bulk-refused")).toHaveCount(failed);
  }

  async openEvidenceView(): Promise<void> {
    await this.page.getByTestId("devsecops-view-evidence").click();
    await expect(this.page.getByTestId("devsecops-evidence")).toBeVisible({
      timeout: TIMEOUT,
    });
    await expect(this.page).toHaveURL(/view=evidence/);
  }

  async openCiView(): Promise<void> {
    await this.page.getByTestId("devsecops-view-ci").click();
    await expect(this.page.getByTestId("devsecops-ci")).toBeVisible();
    await expect(this.page).toHaveURL(/view=ci/);
  }

  // ───── status view ─────────────────────────────────────────────────────
  async expectGateState(check: CheckKey, state: string): Promise<void> {
    await expect(this.page.getByTestId(`devsecops-gate-${check}`)).toHaveAttribute(
      "data-state",
      state,
      { timeout: TIMEOUT },
    );
  }

  async expandGate(check: CheckKey): Promise<void> {
    await this.page.getByTestId(`devsecops-expand-${check}`).click();
    await expect(this.page.getByTestId(`devsecops-detail-${check}`)).toBeVisible();
  }

  async expectDeclareBlocked(check: CheckKey): Promise<void> {
    const button = this.page.getByTestId(`devsecops-declare-${check}`);
    await expect(button).toHaveAttribute("aria-disabled", "true");
    await expect(button).toHaveAttribute("aria-describedby", /.+/);
    await button.click({ force: true });
    await expect(this.page.getByTestId("devsecops-reason-dialog")).toHaveCount(0);
  }

  /** Declare or withdraw, whichever the expanded row offers. */
  async changeApplicability(check: CheckKey, reason: string): Promise<void> {
    await this.page.getByTestId(`devsecops-declare-${check}`).click();
    await this.page.getByTestId("devsecops-reason-input").fill(reason);
    await this.page.getByTestId("devsecops-reason-confirm").click();
    await expect(this.page.getByTestId("devsecops-reason-dialog")).toHaveCount(0, {
      timeout: TIMEOUT,
    });
  }

  async expectDeclaration(check: CheckKey, reason: string): Promise<void> {
    await expect(
      this.page.getByTestId(`devsecops-declared-${check}`),
    ).toContainText(reason);
  }

  async expectMaturityVisible(): Promise<void> {
    await expect(this.page.getByTestId("devsecops-maturity-level")).toBeVisible();
  }

  // ───── CI view ─────────────────────────────────────────────────────────
  async expectProjectIdValue(projectId: string): Promise<void> {
    await expect(
      this.page.getByTestId("devsecops-value-TRUSTEDOSS_PROJECT_ID"),
    ).toHaveText(projectId);
  }

  async expectUploadListed(runId: string): Promise<void> {
    await expect(
      this.page.locator(
        `[data-testid="devsecops-upload"][data-run-id="${runId}"]`,
      ),
    ).toBeVisible({ timeout: TIMEOUT });
  }

  // ───── layout ──────────────────────────────────────────────────────────
  /** Every project tab sits on one line. */
  async expectTabStripOnOneLine(): Promise<void> {
    const tops = await this.page
      .getByTestId("project-detail-tabs")
      .getByRole("tab")
      .evaluateAll((tabs) =>
        tabs.map((tab) => Math.round(tab.getBoundingClientRect().top)),
      );
    expect(tops.length).toBe(9);
    expect(new Set(tops).size).toBe(1);
  }

  // ───── REST (seed shaping) ─────────────────────────────────────────────
  /**
   * Whether this server turned findings on, from `/v1/about`, held against
   * the findings API's own answer so the two cannot disagree.
   */
  async apiFindingsEnabled(
    email: string,
    password: string,
    projectId: string,
  ): Promise<boolean> {
    const login = await this.page.request.post(`${BACKEND_URL}/auth/login`, {
      data: { email, password },
    });
    expect(login.ok(), await login.text()).toBe(true);
    const { access_token: token } = (await login.json()) as {
      access_token: string;
    };
    const headers = { Authorization: `Bearer ${token}` };
    const about = await this.page.request.get(`${BACKEND_URL}/v1/about`, { headers });
    expect(about.ok()).toBe(true);
    const enabled =
      ((await about.json()) as { features?: Record<string, boolean> }).features
        ?.security_finding_states === true;
    const response = await this.page.request.get(
      `${BACKEND_URL}/v1/projects/${projectId}/findings?limit=1`,
      { headers },
    );
    if (enabled) {
      expect(response.status()).toBe(200);
    } else {
      expect(response.status()).toBe(404);
      const body = (await response.json()) as { type?: string };
      expect(body.type ?? "").toMatch(/security-findings-disabled$/);
    }
    return enabled;
  }

  /** One SAST upload as a signed-in user; returns the run id. */
  async apiUploadSast(
    email: string,
    password: string,
    projectId: string,
  ): Promise<string> {
    const login = await this.page.request.post(`${BACKEND_URL}/auth/login`, {
      data: { email, password },
    });
    expect(login.ok(), await login.text()).toBe(true);
    const { access_token: token } = (await login.json()) as {
      access_token: string;
    };
    const sarif = {
      version: "2.1.0",
      runs: [
        {
          tool: { driver: { name: "Semgrep", rules: [{ id: "e2e.rule" }] } },
          results: [
            {
              ruleId: "e2e.rule",
              level: "error",
              message: { text: "e2e finding" },
              locations: [
                {
                  physicalLocation: {
                    artifactLocation: { uri: "src/app.py" },
                    region: { startLine: 1 },
                  },
                },
              ],
            },
          ],
        },
      ],
    };
    const response = await this.page.request.post(
      `${BACKEND_URL}/v1/projects/${projectId}/security-checks/sarif`,
      {
        headers: { Authorization: `Bearer ${token}` },
        multipart: {
          check_type: "sast",
          trigger: "push",
          ref: "main",
          run_key: `e2e-${Date.now()}`,
          sarif: {
            name: "results.sarif.gz",
            mimeType: "application/gzip",
            buffer: gzipSync(Buffer.from(JSON.stringify(sarif))),
          },
        },
      },
    );
    expect(response.status(), await response.text()).toBe(202);
    return ((await response.json()) as { run_id: string }).run_id;
  }
}
