/**
 * ProjectDevSecOpsHarness: domain verbs for the DevSecOps tab of a project.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 */
import { gzipSync } from "node:zlib";

import { expect, type Locator, type Route } from "@playwright/test";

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
 * A stand-in for the findings API, for scenarios that need findings the
 * stack has no uploads for, whatever its `SECURITY_FINDING_STATES_ENABLED`
 * (on by default since stage 2a ended). Shapes follow
 * apps/backend/schemas/security_finding_*.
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
  /** `/v1/about` says priorities are computed (PRIORITY_STORAGE_ENABLED). */
  priority?: boolean;
  /** Queries of the list calls, oldest first. */
  listQueries?: string[];
  /** Finding ids a bulk change refuses with `invalid_transition`. */
  bulkRefuses?: string[];
  /** Bodies of the status changes sent, oldest first (unit 2b-16). */
  statusChanges?: Array<Record<string, unknown>>;
}

/**
 * Answer a stubbed route with the server's own answer, changed by `edit`.
 * A refetch the screen starts as the test ends (a write that refreshes a
 * list) finds the page closed; that is not a failure of the scenario, so it
 * is dropped here instead of failing the test from inside the handler.
 */
async function patchJson<T>(route: Route, edit: (body: T) => unknown): Promise<void> {
  try {
    const response = await route.fetch();
    const body = (await response.json()) as T;
    await route.fulfill({ response, json: edit(body) });
  } catch (error) {
    if (/has been closed|Target closed/.test(String(error))) return;
    throw error;
  }
}

const PROBLEM_BASE = "https://trustedoss.dev/problems/";

/**
 * A stand-in for the hold and scan target retirement API (unit 2a-14b), used
 * with `stubFindingsApi`. Shapes follow apps/backend/schemas/security_finding_hold.py.
 */
export interface HoldsStub {
  /** Holds by check type, newest first. A decision changes their status. */
  holds: Record<string, Array<Record<string, unknown>>>;
  /** Holds per page (keyset paging); 50 when absent. */
  pageSize?: number;
  /** A release refuses these holds: hold id -> [status code, error token]. */
  releaseRefusals?: Record<string, [number, string]>;
  /** The first retirement answers 503 busy with Retry-After. */
  retireBusyOnce?: boolean;
  /** Findings a retirement says it held. */
  retireHeld?: number;
  /** Bodies of the release requests sent to `/v1/transition-approvals`. */
  requests?: Array<Record<string, unknown>>;
}

/**
 * A stand-in for the finding exceptions API (unit 2a-11), used with
 * `stubFindingsApi`. Shapes follow apps/backend/schemas/finding_exception.py.
 * A new request lands in `items` (or `groupItems`) as `requested`; a
 * revocation turns an approved one `revoked`.
 */
export interface ExceptionsStub {
  /** The project's list, newest first, inherited group rules included. */
  items: Array<Record<string, unknown>>;
  /** Group rules by group id, for the group page. */
  groupItems?: Record<string, Array<Record<string, unknown>>>;
  /** Exceptions per page (keyset paging); 50 when absent. */
  pageSize?: number;
  /** Bodies of the requests, project and group alike. */
  created?: Array<Record<string, unknown>>;
  /** The first request answers this refusal: [status, problem slug, extensions]. */
  createRefusalOnce?: [number, string, Record<string, unknown>];
  /** The first revocation answers 503 busy with Retry-After. */
  revokeBusyOnce?: boolean;
  /** Revocation reasons by exception id. */
  revoked?: Record<string, string>;
}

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
      (route) =>
        patchJson<{ features?: Record<string, boolean> }>(route, (body) => ({
          ...body,
          features: {
            ...body.features,
            security_finding_states: true,
            finding_priority: stub.priority === true,
          },
        })),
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
          const search = new URL(request.url()).searchParams;
          const prOnly = search.get("pr_only") === "true";
          // `excepted`: whether an approved exception covers the finding today.
          const excepted = search.get("excepted");
          // `source`: reported by any of these sources (`observed_by`).
          const sources = search.getAll("source");
          // `include_secondary`: the secondary source's findings are folded.
          const secondary = search.get("include_secondary") === "true";
          stub.listQueries?.push(search.toString());
          const statuses = search.getAll("status");
          const tiers = search.getAll("priority_tier");
          const items = stub.page.items.filter(
              (item) =>
                item.pr_only === prOnly &&
                (secondary || item.secondary_source !== true) &&
                (excepted === null ||
                  (item.active_exception_id != null) === (excepted === "true")) &&
                (statuses.length === 0 || statuses.includes(String(item.status))) &&
                (tiers.length === 0 || tiers.includes(String(item.priority_tier))) &&
                (sources.length === 0 ||
                  ((item.observed_by as string[] | undefined) ?? []).some((s) =>
                    sources.includes(s),
                  )),
          );
          if (search.get("sort") === "priority") {
            const rank = (item: Record<string, unknown>) =>
              ["urgent", "high", "medium", "low"].indexOf(String(item.priority_tier));
            items.sort((a, b) => rank(a) - rank(b));
          }
          return json(route, 200, { ...stub.page, items });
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
          stub.statusChanges?.push({ id, ...body });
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

  /**
   * Answer the hold list, release, dismissal and retirement of `projectId`
   * from `stub`, and the hold release requests on `/v1/transition-approvals`.
   */
  async stubHoldsApi(projectId: string, stub: HoldsStub): Promise<void> {
    const size = stub.pageSize ?? 50;
    let busy = stub.retireBusyOnce === true;
    const json = (route: Route, status: number, body: unknown, headers?: Record<string, string>) =>
      route.fulfill({
        status,
        contentType: status >= 400 ? "application/problem+json" : "application/json",
        // Retry-After is not CORS-safelisted; see `stubFindingsApi`.
        headers,
        body: JSON.stringify(body),
      });
    const pattern = new RegExp(
      `/v1/projects/${projectId}/security-checks/([a-z_]+)/(holds|holds:release|holds:dismiss|targets/retire)$`,
    );
    await this.page.route(
      (url) => pattern.test(url.pathname),
      async (route) => {
        const request = route.request();
        const url = new URL(request.url());
        const [, check, action] = pattern.exec(url.pathname)!;
        const holds = stub.holds[check] ?? [];
        if (request.method() === "GET" && action === "holds") {
          const statuses = url.searchParams.getAll("status");
          const kept = holds.filter((hold) => statuses.length === 0 || statuses.includes(String(hold.status)));
          const start = Number(url.searchParams.get("cursor") ?? "0");
          const items = kept.slice(start, start + size);
          const next = start + size < kept.length ? String(start + size) : null;
          return json(route, 200, { items, next_cursor: next });
        }
        if (request.method() === "POST" && action !== "targets/retire") {
          const decision = action === "holds:release" ? "release" : "dismiss";
          const body = request.postDataJSON() as { hold_ids: string[] };
          const results = body.hold_ids.map((id) => {
            const hold = holds.find((candidate) => candidate.id === id);
            const refusal = decision === "release" ? stub.releaseRefusals?.[id] : undefined;
            if (!hold) {
              return { hold_id: id, success: false, status_code: 404, error: "not_found", detail: null, hold_status: null, released_count: 0, resolved_count: 0, returned_count: 0, skipped_finding_ids: [] };
            }
            if (refusal) {
              return { hold_id: id, success: false, status_code: refusal[0], error: refusal[1], detail: null, hold_status: hold.status, released_count: 0, resolved_count: 0, returned_count: 0, skipped_finding_ids: [] };
            }
            const held = Number(hold.held_count);
            hold.status = decision === "release" ? "released" : "dismissed";
            hold.held_count = 0;
            return {
              hold_id: id,
              success: true,
              status_code: 200,
              error: null,
              detail: null,
              hold_status: hold.status,
              released_count: decision === "release" ? held : 0,
              resolved_count: decision === "release" ? held : 0,
              returned_count: decision === "dismiss" ? held : 0,
              skipped_finding_ids: [],
            };
          });
          const succeeded = results.filter((row) => row.success).length;
          return json(route, 200, { action: decision, total: results.length, succeeded, failed: results.length - succeeded, results });
        }
        if (request.method() === "POST" && action === "targets/retire") {
          if (busy) {
            busy = false;
            return json(
              route,
              503,
              { type: `${PROBLEM_BASE}security-finding-busy`, title: "Busy", status: 503, detail: "busy", reason: "subject_busy" },
              { "Retry-After": "5", "Access-Control-Expose-Headers": "Retry-After" },
            );
          }
          const body = request.postDataJSON() as { unit_ids: string[] };
          return json(route, 200, {
            units: body.unit_ids.map((unit_id) => ({ unit_id, tool_family: "semgrep", scan_target: "legacy/", retired_at: "2026-12-14T09:00:00Z" })),
            findings_held: stub.retireHeld ?? 0,
          });
        }
        return route.continue();
      },
    );
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/transition-approvals"),
      async (route) => {
        const request = route.request();
        const body = request.method() === "POST" ? (request.postDataJSON() as Record<string, unknown>) : null;
        if (!body || typeof body.hold_id !== "string") return route.continue();
        stub.requests?.push(body);
        return json(route, 201, {
          id: `approval-${body.hold_id}`,
          subject_kind: "hold",
          finding_id: null,
          security_finding_id: null,
          hold_id: body.hold_id,
          exception_id: null,
          project_id: projectId,
          team_id: "team",
          target_status: "fixed",
          justification: body.justification,
          requested_by_user_id: null,
          state: "pending",
          decided_by_user_id: null,
          decision_note: null,
          decided_at: null,
          created_at: "2026-12-14T09:00:00Z",
        });
      },
    );
  }

  // ───── holds, retirement and the baseline key banner (unit 2a-14b) ─────
  /** Open the held resolutions panel on `check`. */
  async openHolds(check: CheckKey): Promise<void> {
    const toggle = this.page.getByTestId("findings-holds-toggle");
    if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
    await this.page.getByTestId("holds-check").selectOption(check);
    await expect(this.page).toHaveURL(new RegExp(`holds=${check}`));
    await expect(
      this.page.getByTestId("holds-list").or(this.page.getByTestId("holds-empty")),
    ).toBeVisible({ timeout: TIMEOUT });
  }

  private holdRow(holdId: string) {
    return this.page.locator(`[data-testid="hold-row"][data-hold-id="${holdId}"]`);
  }

  async expectHoldRows(count: number): Promise<void> {
    await expect(this.page.getByTestId("hold-row")).toHaveCount(count, { timeout: TIMEOUT });
  }

  async expectHoldStatus(holdId: string, status: string): Promise<void> {
    await expect(this.holdRow(holdId)).toHaveAttribute("data-status", status, { timeout: TIMEOUT });
  }

  /** Keep the holds in these statuses (the filter starts at open only). */
  async filterHolds(statuses: string[]): Promise<void> {
    await this.page.getByTestId("holds-filter-status").click();
    for (const status of ["open", "released", "dismissed"]) {
      const option = this.page.locator(
        `[data-testid="holds-filter-status-option"][data-value="${status}"]`,
      );
      const checked = (await option.getAttribute("aria-checked")) === "true";
      if (checked !== statuses.includes(status)) await option.click();
    }
    await this.page.keyboard.press("Escape");
  }

  async loadMoreHolds(): Promise<void> {
    await this.page.getByTestId("holds-load-more").click();
  }

  async selectHolds(holdIds: string[]): Promise<void> {
    for (const id of holdIds) {
      await this.holdRow(id).getByTestId("hold-row-select").check();
    }
    await expect(this.page.getByTestId("holds-bar")).toHaveAttribute(
      "data-selected",
      String(holdIds.length),
    );
  }

  async decideHolds(action: "release" | "dismiss", justification: string): Promise<void> {
    await this.page.getByTestId("holds-justification").fill(justification);
    await this.page.getByTestId(`holds-${action}`).click();
  }

  /** The answer of the last decision: counts, then the refusal of each hold. */
  async expectHoldOutcome(
    succeeded: number,
    refused: Record<string, string> = {},
  ): Promise<void> {
    const result = this.page.getByTestId("holds-result");
    await expect(result).toHaveAttribute("data-succeeded", String(succeeded), { timeout: TIMEOUT });
    await expect(result).toHaveAttribute("data-failed", String(Object.keys(refused).length));
    for (const [holdId, error] of Object.entries(refused)) {
      await expect(
        result.locator(`[data-testid="hold-outcome"][data-hold-id="${holdId}"]`),
      ).toHaveAttribute("data-error", error);
    }
  }

  /** Send the release requests the last answer asked for (`approval_required`). */
  async requestHoldReleases(sent: number): Promise<void> {
    await this.page.getByTestId("holds-request-releases").click();
    await expect(this.page.getByTestId("holds-requests-result")).toHaveAttribute(
      "data-sent",
      String(sent),
      { timeout: TIMEOUT },
    );
  }

  /** A viewer or developer reads the holds and cannot decide them. */
  async expectHoldsReadOnly(): Promise<void> {
    await expect(this.page.getByTestId("holds-read-only")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page.getByTestId("hold-row-select")).toHaveCount(0);
    await expect(this.page.getByTestId("holds-bar")).toHaveCount(0);
  }

  /** Retire a scan target from the open drawer's list of targets. */
  async retireTargetFromDrawer(unitId: string, reason: string): Promise<void> {
    const unit = this.page.locator(`[data-testid="finding-unit"][data-unit-id="${unitId}"]`);
    await unit.getByTestId("unit-retire").click();
    await this.page.getByTestId("retire-reason").fill(reason);
    await this.page.getByTestId("retire-submit").click();
  }

  async expectRetireError(token: string, text?: RegExp): Promise<void> {
    const notice = this.page.getByTestId("retire-error");
    await expect(notice).toHaveAttribute("data-error", token, { timeout: TIMEOUT });
    if (text) await expect(notice).toHaveText(text);
  }

  async expectRetired(findingsHeld: number): Promise<void> {
    await expect(this.page.getByTestId("retire-result")).toHaveAttribute(
      "data-held",
      String(findingsHeld),
      { timeout: TIMEOUT },
    );
  }

  async expectRetireOffered(offered: boolean): Promise<void> {
    await expect(this.page.getByTestId("finding-units")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page.getByTestId("unit-retire")).toHaveCount(offered ? 1 : 0);
  }

  /** The banner for checks whose findings no baseline key can resolve. */
  async expectBaselineKeyBanner(checks: CheckKey[]): Promise<void> {
    const banner = this.page.getByTestId("findings-baseline-key-banner");
    if (checks.length === 0) {
      await expect(banner).toHaveCount(0);
      return;
    }
    await expect(banner).toHaveAttribute("data-checks", checks.join(","), { timeout: TIMEOUT });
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

  // ───── SCA findings in the list (unit 2b-16) ───────────────────────────
  /** The sources a row names, as its `data-source` (`sarif,portal`). */
  async expectRowSources(findingId: string, sources: string[]): Promise<void> {
    await expect(this.row(findingId)).toHaveAttribute("data-source", sources.join(","), {
      timeout: TIMEOUT,
    });
  }

  /** Keep the findings these sources reported; an empty list clears it. */
  /** Bring a filter out of the "Add filter" menu, unless it is already shown. */
  private async addFilter(
    filter: "source" | "assignee" | "excepted" | "reason",
  ): Promise<void> {
    const control = this.page.getByTestId(`findings-filter-${filter}`);
    if ((await control.count()) > 0) return;
    await this.page.getByTestId("findings-more-filters").click();
    await this.page.getByTestId(`findings-more-filters-option-${filter}`).click();
    await expect(control).toBeVisible({ timeout: TIMEOUT });
  }

  // ───── priority (stage 3, unit 3-11) ───────────────────────────────────
  async sortFindings(
    value: "severity" | "last_seen" | "first_seen" | "priority",
  ): Promise<void> {
    await this.page.getByTestId("findings-sort").selectOption(value);
  }

  /** The rows' finding ids, top to bottom. */
  async expectRowOrder(ids: string[]): Promise<void> {
    const rows = this.page.getByTestId("finding-row");
    await expect(rows).toHaveCount(ids.length, { timeout: TIMEOUT });
    await expect
      .poll(
        () => rows.evaluateAll((els) => els.map((el) => el.getAttribute("data-finding-id"))),
        { timeout: TIMEOUT },
      )
      .toEqual(ids);
  }

  private findingRow(findingId: string): Locator {
    return this.page.locator(`[data-testid="finding-row"][data-finding-id="${findingId}"]`);
  }

  async expectPriorityTier(findingId: string, tier: string): Promise<void> {
    await expect(this.findingRow(findingId).getByTestId("priority-cell")).toHaveAttribute(
      "data-tier",
      tier,
      { timeout: TIMEOUT },
    );
  }

  async expectPriorityOffered(offered: boolean): Promise<void> {
    await this.expectFindingsLoaded();
    await expect(this.page.getByTestId("priority-cell").first()).toHaveCount(offered ? 1 : 0);
    await expect(this.page.getByTestId("findings-filter-tier")).toHaveCount(offered ? 1 : 0);
  }

  /** Open a row's explanation and check the reason codes it lists, in order. */
  async expectPriorityReasons(findingId: string, codes: string[]): Promise<void> {
    const cell = this.findingRow(findingId).getByTestId("priority-cell");
    if ((await cell.getAttribute("aria-expanded")) !== "true") await cell.click();
    const id = await cell.getAttribute("aria-controls");
    const reasons = this.page.locator(`[id="${id}"]`).getByTestId("priority-reason");
    await expect(reasons).toHaveCount(codes.length, { timeout: TIMEOUT });
    expect(await reasons.evaluateAll((els) => els.map((el) => el.getAttribute("data-reason")))).toEqual(
      codes,
    );
  }

  async filterTiers(tiers: string[]): Promise<void> {
    await this.page.getByTestId("findings-filter-tier").click();
    for (const tier of ["urgent", "high", "medium", "low"]) {
      const option = this.page.locator(
        `[data-testid="findings-filter-tier-option"][data-value="${tier}"]`,
      );
      const checked = (await option.getAttribute("aria-checked")) === "true";
      if (checked !== tiers.includes(tier)) await option.click();
    }
    await this.page.keyboard.press("Escape");
  }

  /** The page does not scroll sideways (the table scrolls inside its own box). */
  async expectNoPageOverflow(): Promise<void> {
    const overflow = await this.page.evaluate(
      () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
    );
    expect(overflow).toBeLessThanOrEqual(0);
  }

  async filterSources(sources: string[]): Promise<void> {
    await this.addFilter("source");
    await this.page.getByTestId("findings-filter-source").click();
    for (const source of ["sarif", "portal"]) {
      const option = this.page.locator(
        `[data-testid="findings-filter-source-option"][data-value="${source}"]`,
      );
      const checked = (await option.getAttribute("aria-checked")) === "true";
      if (checked !== sources.includes(source)) await option.click();
    }
    await this.page.keyboard.press("Escape");
  }

  async expectRowIds(ids: string[]): Promise<void> {
    const rows = this.page.getByTestId("finding-row");
    await expect(rows).toHaveCount(ids.length, { timeout: TIMEOUT });
    const seen = await rows.evaluateAll((els) =>
      els.map((el) => el.getAttribute("data-finding-id")),
    );
    expect([...seen].sort()).toEqual([...ids].sort());
  }

  /** Whether a row offers to expand: package findings of SCA and container only. */
  async expectExpandable(findingId: string, expandable: boolean): Promise<void> {
    await expect(this.row(findingId).getByTestId("finding-row-expand")).toHaveCount(
      expandable ? 1 : 0,
      { timeout: TIMEOUT },
    );
  }

  /**
   * The region a row's toggle names in `aria-controls`. Matched as an
   * attribute, not as a CSS `#id`: React's useId ids carry colons.
   */
  private async detailsOf(toggle: Locator) {
    const id = await toggle.getAttribute("aria-controls");
    expect(id, "the toggle names its region").not.toBeNull();
    return this.page.locator(`[id="${id}"]`);
  }

  /** Expand a package row and wait for its versions to load. */
  async expandFinding(findingId: string): Promise<void> {
    const toggle = this.row(findingId).getByTestId("finding-row-expand");
    await toggle.click();
    await expect(toggle).toHaveAttribute("aria-expanded", "true");
    const details = await this.detailsOf(toggle);
    await expect(details).toBeVisible({ timeout: TIMEOUT });
    await expect(details.getByTestId("finding-package-link")).not.toHaveText("", {
      timeout: TIMEOUT,
    });
  }

  /** What the expanded row of `findingId` shows, as raw values. */
  async packageDetails(findingId: string): Promise<{
    cutOver: string | null;
    installed: string;
    fixed: string;
    status: string | null;
    verdict: string | null;
    verdictDiffers: string | null;
    dueSource: string | null;
    overdue: string | null;
    vulnerabilityHref: string | null;
    secondary: boolean;
  }> {
    const toggle = this.row(findingId).getByTestId("finding-row-expand");
    const details = await this.detailsOf(toggle);
    await expect(details).toBeVisible({ timeout: TIMEOUT });
    const optional = async (testId: string, attribute: string) => {
      const el = details.getByTestId(testId);
      return (await el.count()) === 0 ? null : el.getAttribute(attribute);
    };
    const statusBadge = details
      .getByTestId("finding-package-status")
      .locator("[data-testid^='vulnerability-status-badge-']");
    const deadline = details.getByTestId("finding-package-deadline").locator("[data-due-source]");
    return {
      cutOver: await details.getAttribute("data-verdict-cut-over"),
      installed: (await details.getByTestId("finding-package-installed").innerText()).trim(),
      fixed: (await details.getByTestId("finding-package-fixed").innerText()).trim(),
      status: (await statusBadge.count()) === 0 ? null : await statusBadge.getAttribute("data-status"),
      verdict: await optional("finding-package-verdict", "data-verdict"),
      verdictDiffers: await optional("finding-package-verdict", "data-differs"),
      dueSource: (await deadline.count()) === 0 ? null : await deadline.getAttribute("data-due-source"),
      overdue: (await deadline.count()) === 0 ? null : await deadline.getAttribute("data-overdue"),
      vulnerabilityHref: await optional("finding-package-open-vulnerability", "href"),
      secondary: (await details.getByTestId("finding-package-secondary").count()) === 1,
    };
  }

  /** Follow the expanded row's link to the Vulnerabilities tab drawer. */
  async openVulnerabilityFromRow(findingId: string): Promise<void> {
    const toggle = this.row(findingId).getByTestId("finding-row-expand");
    const details = await this.detailsOf(toggle);
    await details.getByTestId("finding-package-open-vulnerability").click();
    await expect(this.page).toHaveURL(/tab=vulnerabilities/);
    await expect(this.page.getByTestId("vulnerability-drawer")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  /**
   * Open the findings view of the project the page shows and check what the
   * user guide promises of it: a source filter with both sources, and a
   * source on every row (docs-uat, unit 2b-16).
   */
  async expectSourceShownOnOpenProject(): Promise<void> {
    const url = new URL(this.page.url());
    const match = /\/projects\/([^/?]+)/.exec(url.pathname);
    expect(match, url.pathname).not.toBeNull();
    await this.openFindings(match![1]);
    await this.expectFindingsLoaded();
    await this.addFilter("source");
    await this.page.getByTestId("findings-filter-source").click();
    await expect(this.page.getByTestId("findings-filter-source-option")).toHaveCount(2);
    await this.page.keyboard.press("Escape");
    const rows = this.page.getByTestId("finding-row");
    for (const source of await rows.evaluateAll((els) =>
      els.map((el) => el.getAttribute("data-source")),
    )) {
      expect(source ?? "").toMatch(/^(sarif|portal|sarif,portal)$/);
    }
  }

  /**
   * The tier filter is offered exactly when `/v1/about` says this deployment
   * stores priorities, so the check holds with the switch on or off.
   */
  async expectPriorityFollowsDeploymentOnOpenProject(): Promise<void> {
    const url = new URL(this.page.url());
    const match = /\/projects\/([^/?]+)/.exec(url.pathname);
    expect(match, url.pathname).not.toBeNull();
    const about = this.page.waitForResponse((res) => res.url().endsWith("/v1/about") && res.ok());
    await this.openFindings(match![1]);
    const body = (await (await about).json()) as { features?: Record<string, boolean> };
    const offered = body.features?.finding_priority === true;
    await this.expectFindingsLoaded();
    await expect(this.page.getByTestId("findings-filter-tier")).toHaveCount(offered ? 1 : 0);
  }

  /** The notice for package checks whose portal findings are not listed yet. */
  async expectPortalFindingsElsewhere(checks: CheckKey[]): Promise<void> {
    const notice = this.page.getByTestId("findings-portal-elsewhere");
    if (checks.length === 0) {
      await expect(this.page.getByTestId("findings-table")).toBeVisible({ timeout: TIMEOUT });
      await expect(notice).toHaveCount(0);
      return;
    }
    await expect(notice).toHaveAttribute("data-checks", checks.join(","), { timeout: TIMEOUT });
  }

  /** The project API says where each package check's verdicts live. */
  async stubVerdictCutover(
    projectId: string,
    entries: Array<{ check_type: "sca" | "container"; state: string }>,
  ): Promise<void> {
    await this.page.route(new RegExp(`/v1/projects/${projectId}$`), (route) => {
      if (route.request().method() !== "GET") return route.continue();
      return patchJson<Record<string, unknown>>(route, (body) => ({
        ...body,
        verdict_cutover: entries.map((entry) => ({ ...entry, needs_default_branch: false })),
      }));
    });
  }

  /** The id of a real vulnerability finding of the project's latest scan. */
  async apiFirstVulnerabilityFindingId(
    email: string,
    password: string,
    projectId: string,
  ): Promise<string> {
    const login = await this.page.request.post(`${BACKEND_URL}/auth/login`, {
      data: { email, password },
    });
    expect(login.ok(), await login.text()).toBe(true);
    const { access_token: token } = (await login.json()) as { access_token: string };
    const response = await this.page.request.get(
      `${BACKEND_URL}/v1/projects/${projectId}/vulnerabilities`,
      { headers: { Authorization: `Bearer ${token}` } },
    );
    expect(response.ok(), await response.text()).toBe(true);
    const { items } = (await response.json()) as { items: Array<{ id: string }> };
    expect(items.length).toBeGreaterThan(0);
    return items[0].id;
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

  // ───── exceptions (unit 2a-14c) ────────────────────────────────────────
  /**
   * Answer the exception endpoints of `projectId` (and of the groups in
   * `stub.groupItems`) from `stub`.
   */
  async stubExceptionsApi(projectId: string, stub: ExceptionsStub): Promise<void> {
    const size = stub.pageSize ?? 50;
    let refusal = stub.createRefusalOnce ?? null;
    let busy = stub.revokeBusyOnce === true;
    let next = 0;
    const json = (route: Route, status: number, body: unknown, headers?: Record<string, string>) =>
      route.fulfill({
        status,
        contentType: status >= 400 ? "application/problem+json" : "application/json",
        // Retry-After is not CORS-safelisted; see `stubFindingsApi`.
        headers,
        body: JSON.stringify(body),
      });
    const pattern = /\/v1\/(projects|groups)\/([^/]+)\/finding-exceptions(?:\/([^/]+))?(\/revoke)?$/;
    await this.page.route(
      (url) => pattern.test(url.pathname),
      async (route) => {
        const request = route.request();
        const url = new URL(request.url());
        const [, kind, owner, id, revoke] = pattern.exec(url.pathname)!;
        const list =
          kind === "projects"
            ? owner === projectId
              ? stub.items
              : null
            : (stub.groupItems?.[owner] ?? null);
        if (list === null) return route.continue();
        if (request.method() === "GET" && !id) {
          const statuses = url.searchParams.getAll("status");
          const kept = list.filter((row) => statuses.length === 0 || statuses.includes(String(row.status)));
          const start = Number(url.searchParams.get("cursor") ?? "0");
          const items = kept.slice(start, start + size);
          return json(route, 200, {
            items,
            next_cursor: start + size < kept.length ? String(start + size) : null,
          });
        }
        if (request.method() === "GET") {
          const found = list.find((row) => row.id === id);
          return found
            ? json(route, 200, found)
            : json(route, 404, { type: "about:blank", title: "Exception Not Found", status: 404, detail: "finding exception not found" });
        }
        if (request.method() === "POST" && !id) {
          const body = request.postDataJSON() as Record<string, unknown>;
          stub.created?.push(body);
          if (refusal) {
            const [status, slug, extensions] = refusal;
            refusal = null;
            return json(route, status, { type: `${PROBLEM_BASE}${slug}`, title: "Refused", status, detail: "refused", ...extensions });
          }
          next += 1;
          const row = {
            id: `exc-new-${next}`,
            scope_kind: kind === "groups" ? "group_rule" : body.scope_kind,
            project_id: kind === "groups" ? null : projectId,
            group_id: kind === "groups" ? owner : "group",
            security_finding_id: body.security_finding_id ?? null,
            check_type: body.check_type ?? null,
            rule_id: body.rule_id ?? null,
            path_pattern: body.path_pattern ?? null,
            justification: body.justification,
            decision_kind: body.decision_kind,
            requested_by_user_id: "me",
            approval_target_user_id: body.approval_target_user_id ?? null,
            approver_user_id: null,
            requested_at: "2026-12-14T09:00:00Z",
            approved_at: null,
            expires_on: body.expires_on,
            status: "requested",
            reject_reason: null,
            revoke_reason: null,
            closed_at: null,
            closed_by_user_id: null,
            pauses_sla: body.pauses_sla ?? true,
            approval_id: `approval-exc-new-${next}`,
            covered_finding_count: 0,
            inherited: false,
          };
          list.unshift(row);
          return json(route, 201, row);
        }
        if (request.method() === "POST" && revoke) {
          if (busy) {
            busy = false;
            return json(
              route,
              503,
              { type: `${PROBLEM_BASE}security-finding-busy`, title: "Busy", status: 503, detail: "busy", reason: "subject_busy" },
              { "Retry-After": "5", "Access-Control-Expose-Headers": "Retry-After" },
            );
          }
          const row = list.find((candidate) => candidate.id === id);
          if (!row) return json(route, 404, { type: "about:blank", title: "Not Found", status: 404, detail: "not found" });
          const body = request.postDataJSON() as { reason: string };
          if (stub.revoked) stub.revoked[id] = body.reason;
          Object.assign(row, {
            status: "revoked",
            revoke_reason: body.reason,
            closed_at: "2026-12-14T10:00:00Z",
            covered_finding_count: 0,
          });
          return json(route, 200, row);
        }
        return route.continue();
      },
    );
  }

  /** Open the exceptions panel of the findings view. */
  async openExceptions(): Promise<void> {
    const toggle = this.page.getByTestId("findings-exceptions-toggle");
    if ((await toggle.getAttribute("aria-expanded")) !== "true") await toggle.click();
    await expect(this.page).toHaveURL(/exceptions=1/);
    await expect(
      this.page.getByTestId("exceptions-list").or(this.page.getByTestId("exceptions-empty")),
    ).toBeVisible({ timeout: TIMEOUT });
  }

  private exceptionRow(exceptionId: string) {
    return this.page.locator(`[data-testid="exception-row"][data-exception-id="${exceptionId}"]`);
  }

  async expectExceptionRows(count: number): Promise<void> {
    await expect(this.page.getByTestId("exception-row")).toHaveCount(count, { timeout: TIMEOUT });
  }

  async expectExceptionStatus(exceptionId: string, status: string): Promise<void> {
    await expect(this.exceptionRow(exceptionId)).toHaveAttribute("data-status", status, { timeout: TIMEOUT });
  }

  /** Keep the exceptions in these statuses (the filter starts at requested and approved). */
  async filterExceptions(statuses: string[]): Promise<void> {
    await this.page.getByTestId("exceptions-filter-status").click();
    for (const status of ["requested", "approved", "rejected", "expired", "revoked"]) {
      const option = this.page.locator(
        `[data-testid="exceptions-filter-status-option"][data-value="${status}"]`,
      );
      const checked = (await option.getAttribute("aria-checked")) === "true";
      if (checked !== statuses.includes(status)) await option.click();
    }
    await this.page.keyboard.press("Escape");
  }

  async loadMoreExceptions(): Promise<void> {
    await this.page.getByTestId("exceptions-load-more").click();
  }

  /** Open an exception's drawer from its row; the URL keeps it. */
  async openException(exceptionId: string): Promise<void> {
    await this.exceptionRow(exceptionId).getByTestId("exception-row-open").click();
    await this.expectExceptionDrawerFor(exceptionId);
  }

  async expectExceptionDrawerFor(exceptionId: string): Promise<void> {
    const drawer = this.page.getByTestId("exception-drawer");
    await expect(drawer.locator(`[data-exception-id="${exceptionId}"]`)).toBeVisible({
      timeout: TIMEOUT,
    });
    await expect(this.page).toHaveURL(new RegExp(`exception=${exceptionId}`));
  }

  /** What the drawer says of the exception: its status, whether it applies today, and how many findings it covers. */
  async expectExceptionDetail(expected: {
    status: string;
    inForce?: boolean;
    covered?: number;
    slaPaused?: boolean;
    inherited?: boolean;
  }): Promise<void> {
    const status = this.page.getByTestId("exception-drawer-status");
    await expect(status).toHaveAttribute("data-status", expected.status, { timeout: TIMEOUT });
    if (expected.inForce !== undefined) {
      await expect(status).toHaveAttribute("data-in-force", String(expected.inForce));
    }
    if (expected.covered !== undefined) {
      await expect(this.page.getByTestId("exception-covered")).toHaveAttribute(
        "data-count",
        String(expected.covered),
      );
    }
    if (expected.slaPaused !== undefined) {
      await expect(this.page.getByTestId("exception-sla-paused")).toHaveCount(expected.slaPaused ? 1 : 0);
    }
    if (expected.inherited !== undefined) {
      await expect(this.page.getByTestId("exception-inherited")).toHaveCount(expected.inherited ? 1 : 0);
    }
  }

  async expectRevokeOffered(offered: boolean): Promise<void> {
    await expect(this.page.getByTestId("exception-drawer-status")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page.getByTestId("exception-revoke")).toHaveCount(offered ? 1 : 0);
  }

  /** Revoke the exception open in the drawer; the reason is required. */
  async revokeException(reason: string): Promise<void> {
    await this.page.getByTestId("exception-revoke").click();
    const submit = this.page.getByTestId("exception-revoke-submit");
    await expect(submit).toBeDisabled();
    await this.page.getByTestId("exception-revoke-reason").fill(reason);
    await submit.click();
  }

  async expectRevokeError(token: string, text?: RegExp): Promise<void> {
    const notice = this.page.getByTestId("exception-revoke-error");
    await expect(notice).toHaveAttribute("data-error", token, { timeout: TIMEOUT });
    if (text) await expect(notice).toHaveText(text);
  }

  /** From the finding drawer: the exception that covers it, and its expiry. */
  async expectFindingExcepted(exceptionId: string | null): Promise<void> {
    const section = this.page.getByTestId("finding-exception");
    await expect(section).toBeVisible({ timeout: TIMEOUT });
    await expect(section).toHaveAttribute("data-exception-id", exceptionId ?? "");
  }

  async openFindingException(): Promise<void> {
    await this.page.getByTestId("finding-exception-open").click();
    await expect(this.page.getByTestId("exception-drawer")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page).not.toHaveURL(/finding=/);
  }

  /** A finding row reads as excepted (`effective_status` suppressed). */
  async expectRowExcepted(findingId: string, excepted: boolean): Promise<void> {
    await expect(this.row(findingId)).toHaveAttribute("data-excepted", String(excepted), {
      timeout: TIMEOUT,
    });
  }

  async filterExcepted(value: "any" | "true" | "false"): Promise<void> {
    await this.addFilter("excepted");
    await this.page.getByTestId("findings-filter-excepted").selectOption(value === "any" ? "" : value);
  }

  /** Start a request: from the open finding drawer, or a new rule from the panel. */
  async startExceptionRequest(from: "finding" | "panel"): Promise<void> {
    await this.page
      .getByTestId(from === "finding" ? "finding-exception-request" : "exceptions-new")
      .click();
    await expect(this.page.getByTestId("exception-form")).toBeVisible({ timeout: TIMEOUT });
  }

  async expectExceptionScopes(scopes: string[]): Promise<void> {
    const options = this.page.getByTestId("exception-scope").locator("option");
    await expect(options).toHaveCount(scopes.length);
    for (const [index, scope] of scopes.entries()) {
      await expect(options.nth(index)).toHaveAttribute("value", scope);
    }
  }

  /** Fill the request form; fields left out keep their defaults. */
  async fillExceptionRequest(fields: {
    scope?: string;
    check?: string;
    rule?: string;
    path?: string;
    decision?: "accept" | "compensating_control";
    justification?: string;
    expiresOn?: string;
    pausesSla?: boolean;
    approverUserId?: string;
  }): Promise<void> {
    if (fields.scope) await this.page.getByTestId("exception-scope").selectOption(fields.scope);
    if (fields.check) await this.page.getByTestId("exception-check").selectOption(fields.check);
    if (fields.rule !== undefined) await this.page.getByTestId("exception-rule").fill(fields.rule);
    if (fields.path !== undefined) await this.page.getByTestId("exception-path").fill(fields.path);
    if (fields.decision) await this.page.getByTestId("exception-decision").selectOption(fields.decision);
    if (fields.justification !== undefined) {
      await this.page.getByTestId("exception-justification").fill(fields.justification);
    }
    if (fields.expiresOn) await this.page.getByTestId("exception-expires").fill(fields.expiresOn);
    if (fields.pausesSla !== undefined) {
      await this.page.getByTestId("exception-pauses-sla").setChecked(fields.pausesSla);
    }
    if (fields.approverUserId) {
      await this.page.getByTestId("exception-approver").selectOption(fields.approverUserId);
    }
  }

  /**
   * The exception section of the open Vulnerabilities drawer or CVE page
   * (4-22b): `paired` shows the request, `unpaired` the reason there is none.
   */
  async expectVulnerabilityExceptionState(state: "paired" | "unpaired"): Promise<void> {
    await expect(this.page.getByTestId("vulnerability-exception")).toHaveAttribute(
      "data-state",
      state,
    );
  }

  /** Ask for an exception from the open Vulnerabilities drawer or CVE page. */
  async openExceptionRequestFromVulnerability(): Promise<void> {
    await this.page
      .getByTestId("vulnerability-exception")
      .getByTestId("finding-exception-request")
      .click();
    await expect(this.page.getByTestId("exception-form")).toBeVisible();
  }

  /** The finding of the open Vulnerabilities drawer has a request that waits. */
  async expectVulnerabilityExceptionPending(): Promise<void> {
    await expect(this.page.getByTestId("finding-exception-pending")).toBeVisible();
    await expect(this.page.getByTestId("finding-exception-request")).toHaveCount(0);
  }

  /** The path pattern is refused before it is sent, for this reason. */
  async expectPathPatternRefused(reason: string | null): Promise<void> {
    const error = this.page.getByTestId("exception-path-error");
    if (reason === null) {
      // The submit button also waits for the reason and the date, which the
      // scenario may not have filled yet: the pattern itself is what is checked.
      await expect(error).toHaveCount(0);
      await expect(this.page.getByTestId("exception-path")).not.toHaveAttribute(
        "aria-invalid",
        "true",
      );
      return;
    }
    await expect(error).toHaveAttribute("data-error", reason);
    await expect(this.page.getByTestId("exception-submit")).toBeDisabled();
  }

  /** A Group Admin of the project's group can be named to approve. */
  async expectApproverOffered(userId: string): Promise<void> {
    await expect(
      this.page.getByTestId("exception-approver").locator(`option[value="${userId}"]`),
    ).toHaveCount(1, { timeout: TIMEOUT });
  }

  async submitExceptionRequest(): Promise<void> {
    await this.page.getByTestId("exception-submit").click();
  }

  async expectExceptionRequested(): Promise<void> {
    await expect(this.page.getByTestId("exception-requested")).toBeVisible({ timeout: TIMEOUT });
  }

  async expectExceptionRequestError(token: string, text?: RegExp): Promise<void> {
    const notice = this.page.getByTestId("exception-error");
    await expect(notice).toHaveAttribute("data-error", token, { timeout: TIMEOUT });
    if (text) await expect(notice).toHaveText(text);
  }

  /** The group page's exceptions tab (group rules). */
  async openGroupExceptions(groupId: string): Promise<void> {
    await this.page.goto(`${this.baseUrl}/groups/${groupId}?dtab=exceptions`);
    await expect(this.page.getByTestId("group-exceptions")).toBeVisible({ timeout: TIMEOUT });
    await expect(
      this.page.getByTestId("exceptions-list").or(this.page.getByTestId("exceptions-empty")),
    ).toBeVisible({ timeout: TIMEOUT });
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

  /**
   * Put these scan targets on `check`'s row of the status summary (the
   * rest of the answer is the server's), with `/v1/about` saying findings
   * are on.
   */
  async stubBaselineUnits(
    projectId: string,
    check: CheckKey,
    units: Array<Record<string, unknown>>,
  ): Promise<void> {
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/about"),
      (route) =>
        patchJson<{ features?: Record<string, boolean> }>(route, (body) => ({
          ...body,
          features: { ...body.features, security_finding_states: true },
        })),
    );
    await this.page.route(
      (url) => url.pathname.endsWith(`/v1/projects/${projectId}/security-checks`),
      async (route) => {
        if (route.request().method() !== "GET") return route.continue();
        return patchJson<{ gates: Array<Record<string, unknown>> }>(route, (body) => {
          for (const gate of body.gates) {
            if (gate.check_type === check) {
              gate.baseline_units = units;
              gate.baseline_unit_count = units.length;
            }
          }
          return body;
        });
      },
    );
  }

  async expectBaselineUnits(check: CheckKey, count: number): Promise<void> {
    await expect(
      this.page.getByTestId(`devsecops-detail-${check}`).getByTestId("devsecops-baseline-unit"),
    ).toHaveCount(count, { timeout: TIMEOUT });
  }

  /** Whether a Group Admin is offered retirement of this target in the status view. */
  async expectStatusRetireOffered(check: CheckKey, unitId: string, offered: boolean): Promise<void> {
    const unit = this.page
      .getByTestId(`devsecops-detail-${check}`)
      .locator(`[data-testid="devsecops-baseline-unit"][data-unit-id="${unitId}"]`);
    await expect(unit).toBeVisible({ timeout: TIMEOUT });
    await expect(unit.getByTestId("devsecops-unit-retire")).toHaveCount(offered ? 1 : 0);
  }

  /** Retire a scan target from the expanded row of the status view. */
  async retireTargetFromStatus(check: CheckKey, unitId: string, reason: string): Promise<void> {
    const unit = this.page
      .getByTestId(`devsecops-detail-${check}`)
      .locator(`[data-testid="devsecops-baseline-unit"][data-unit-id="${unitId}"]`);
    await unit.getByTestId("devsecops-unit-retire").click();
    await this.page.getByTestId("retire-reason").fill(reason);
    await this.page.getByTestId("retire-submit").click();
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
