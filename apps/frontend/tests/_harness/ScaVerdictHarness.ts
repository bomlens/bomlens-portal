// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * ScaVerdictHarness: the screens of the SCA verdict layer (stage 2b, unit
 * 2b-14).
 *
 * The e2e seed links its scan findings to identity rows but no baseline scan
 * judges them, so they have no lifecycle and no deadline (the deadline is the
 * identity row's `due_on`, derived for a tracked row only). The verbs that
 * need either patch the real responses on the way in (`route.fetch()` then
 * the stage 2b fields), so the rest of each payload, the routing, the auth
 * and the page are the real stack. The admin panel reads the real endpoint.
 *
 * Every assertion anchors on `data-testid` and raw `data-*` values, never on
 * translated copy, so the suite passes in EN and KO.
 */
import { expect, type Page, type Route } from "@playwright/test";

const TIMEOUT_MS = 10_000;

/** What the patch writes onto the first row of the list and its drawer. */
export const LIFECYCLE_PATCH = {
  status: "fixed",
  verdict_status: "exploitable",
  pinned_status: "exploitable",
  verdict_cut_over: true,
  resolved_at: "2026-12-01T00:00:00Z",
  reopened_count: 2,
  // A deadline a person committed to, earlier than the policy's: the list
  // renders the SLA badge only for a row with a deadline (`sla_status`).
  sla_status: "ok",
  sla_due_date: "2099-01-01T00:00:00Z",
  effective_due_date: "2099-01-01T00:00:00Z",
  due_source: "manual",
} as const;

async function patchJson(
  route: Route,
  patch: (body: Record<string, unknown>) => Record<string, unknown>,
): Promise<void> {
  const response = await route.fetch();
  const body = (await response.json()) as Record<string, unknown>;
  await route.fulfill({ response, json: patch(body) });
}

export class ScaVerdictHarness {
  readonly page: Page;

  constructor(page: Page) {
    this.page = page;
  }

  /**
   * Give the first row of the project's vulnerability list, and that
   * finding's drawer, a cut-over lifecycle: resolved automatically while a
   * person had called it exploitable, back twice, a person's deadline.
   * Returns the patched finding's id once the list has been served.
   */
  async stubLifecycle(projectId: string): Promise<() => string | null> {
    let patchedId: string | null = null;
    await this.page.route(
      new RegExp(`/v1/projects/${projectId}/vulnerabilities(\\?|$)`),
      (route) =>
        patchJson(route, (body) => {
          const items = (body.items as Array<Record<string, unknown>>) ?? [];
          if (items.length > 0) {
            patchedId = String(items[0].id);
            items[0] = { ...items[0], ...LIFECYCLE_PATCH };
          }
          return { ...body, items };
        }),
    );
    await this.page.route(/\/v1\/vulnerability_findings\/[^/?]+$/, (route) =>
      patchJson(route, (body) =>
        patchedId !== null && body.id === patchedId ? { ...body, ...LIFECYCLE_PATCH } : body,
      ),
    );
    return () => patchedId;
  }

  /** The project API says no default branch scan exists for the SCA gate. */
  async stubNeedsDefaultBranch(projectId: string): Promise<void> {
    await this.page.route(new RegExp(`/v1/projects/${projectId}$`), (route) => {
      if (route.request().method() !== "GET") return route.continue();
      return patchJson(route, (body) => ({
        ...body,
        verdict_cutover: [
          { check_type: "sca", state: "no_baseline_scan", needs_default_branch: true },
        ],
      }));
    });
  }

  // ───── Vulnerabilities tab ──────────────────────────────────────────────

  /** The first list row: the one {@link stubLifecycle} patched. */
  firstRow() {
    return this.page.getByTestId("vulnerability-row").first();
  }

  async expectRowLifecycle(): Promise<{ verdict: string | null; reopened: string | null }> {
    const row = this.firstRow();
    await expect(row).toBeVisible({ timeout: TIMEOUT_MS });
    const verdict = row.getByTestId("vulnerability-row-person-verdict");
    const reopened = row.getByTestId("vulnerability-row-reopened");
    await expect(verdict).toBeVisible();
    await expect(reopened).toBeVisible();
    return {
      verdict: await verdict.getAttribute("data-verdict"),
      reopened: await reopened.getAttribute("data-reopened-count"),
    };
  }

  async expectRowPersonDeadline(): Promise<void> {
    await expect(this.firstRow().getByTestId("sla-badge-manual")).toHaveCount(1);
  }

  async openFirstRowDrawer(): Promise<void> {
    await this.firstRow().getByTestId("vulnerability-row-open").click();
    await this.page
      .getByTestId("vulnerability-drawer")
      .waitFor({ state: "visible", timeout: TIMEOUT_MS });
  }

  async expectDrawerLifecycle(): Promise<{ verdict: string | null; reopened: string | null }> {
    const lifecycle = this.page.getByTestId("vulnerability-drawer-lifecycle");
    await expect(lifecycle).toBeVisible({ timeout: TIMEOUT_MS });
    await expect(lifecycle.getByTestId("vulnerability-drawer-resolved-at")).toBeVisible();
    return {
      verdict: await lifecycle
        .getByTestId("vulnerability-drawer-person-verdict")
        .getAttribute("data-verdict"),
      reopened: await lifecycle
        .getByTestId("vulnerability-drawer-reopened")
        .getAttribute("data-reopened-count"),
    };
  }

  /** The drawer's status badge, as `data-status`. */
  async drawerStatus(): Promise<string | null> {
    return this.page
      .getByTestId("vulnerability-drawer-meta")
      .locator("[data-testid^='vulnerability-status-badge-']")
      .getAttribute("data-status");
  }

  // ───── Default branch hint ──────────────────────────────────────────────

  async expectOverviewHint(): Promise<string | null> {
    const hint = this.page.getByTestId("default-branch-hint");
    await expect(hint).toBeVisible({ timeout: TIMEOUT_MS });
    return hint.getAttribute("data-gates");
  }

  async openSettingsFromHint(): Promise<void> {
    await this.page.getByTestId("default-branch-hint-settings").click();
    await expect(this.page.getByTestId("settings-default-branch-input")).toBeVisible({
      timeout: TIMEOUT_MS,
    });
  }

  async expectSettingsHint(): Promise<string | null> {
    const hint = this.page.getByTestId("default-branch-hint");
    await expect(hint).toBeVisible({ timeout: TIMEOUT_MS });
    return hint.getAttribute("data-gates");
  }

  // ───── Admin health ─────────────────────────────────────────────────────

  async expectCutoverPanel(): Promise<{ statesEnabled: string | null }> {
    const panel = this.page.getByTestId("sca-verdict-cutover-panel");
    await expect(panel).toHaveAttribute("data-status", "ready", { timeout: TIMEOUT_MS });
    return { statesEnabled: await panel.getAttribute("data-states-enabled") };
  }

  async pairCount(state: string): Promise<number> {
    const value = await this.page
      .getByTestId(`sca-verdict-pair-${state}`)
      .getAttribute("data-count");
    return Number(value);
  }

  async expectConsistencyBox(): Promise<void> {
    await expect(this.page.getByTestId("sca-verdict-consistency")).toBeVisible({
      timeout: TIMEOUT_MS,
    });
  }
}
