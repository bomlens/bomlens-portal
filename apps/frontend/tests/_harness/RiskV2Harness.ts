/**
 * RiskV2Harness: verbs for `risk_v2` on a project's Overview tab and the
 * per-service view of the dashboard (stage 3, unit 3-12).
 *
 * The stack runs with `RISK_V2_ENABLED` off, so `stubRiskV2` turns the two
 * switches on in `/v1/about` and adds `risk_v2` to the server's own
 * governance answer; everything else is the real stack. Call it after
 * `ServicesHarness.stubServices`, which routes `/v1/about` too.
 *
 * Selectors are `data-testid` and `data-*` attributes only.
 */
import { expect, type Route } from "@playwright/test";

import type { RiskV2 } from "@/features/risk/riskVocabulary";

import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;

export class RiskV2Harness extends PortalPage {
  async stubRiskV2(risk: RiskV2): Promise<void> {
    const edit = async (route: Route, change: (body: Record<string, unknown>) => unknown) => {
      try {
        const response = await route.fetch();
        const body = (await response.json()) as Record<string, unknown>;
        await route.fulfill({ response, json: change(body) });
      } catch (error) {
        // A refetch still in flight as the test ends finds the page closed.
        if (!this.page.isClosed()) throw error;
      }
    };
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/about"),
      (route) =>
        edit(route, (body) => ({
          ...body,
          features: {
            ...(body.features as Record<string, boolean>),
            services: true,
            risk_v2: true,
          },
        })),
    );
    await this.page.route(
      (url) => /\/v1\/projects\/[^/]+\/governance$/.test(url.pathname),
      (route) => edit(route, (body) => ({ ...body, risk_v2: risk })),
    );
  }

  async openOverview(projectId: string): Promise<void> {
    await this.goto(`/projects/${projectId}`);
    await expect(this.page.getByTestId("risk-by-check")).toBeVisible({ timeout: TIMEOUT });
  }

  async expectVersions(v2: string): Promise<void> {
    await expect(this.page.getByTestId("risk-v1-value")).toBeVisible();
    await expect(this.page.getByTestId("risk-v2-value")).toHaveText(v2);
    // v1 is not drawn a second time as a row of its own.
    await expect(this.page.getByTestId("governance-risk")).toHaveCount(0);
  }

  async expectUnknownChecks(count: number): Promise<void> {
    await expect(this.page.getByTestId("project-header-unknown-axes")).toContainText(
      String(count),
    );
  }

  async expectAxis(axis: string, expected: { score: string } | { reason: string }): Promise<void> {
    const row = this.page.locator(`[data-testid="risk-axis"][data-axis="${axis}"]`);
    if ("score" in expected) {
      await expect(row.getByTestId("risk-axis-score")).toHaveText(expected.score);
    } else {
      await expect(row).toHaveAttribute("data-reason", expected.reason);
      await expect(row.getByTestId("risk-axis-score")).toHaveCount(0);
    }
  }

  async openDashboard(): Promise<void> {
    await this.goto("/");
    await expect(this.page.getByTestId("dashboard-page")).toBeVisible({ timeout: TIMEOUT });
  }

  async expectDashboardService(serviceId: string, score: string): Promise<void> {
    const row = this.page.locator(
      `[data-testid="dashboard-service-row"][data-service-id="${serviceId}"]`,
    );
    await expect(row.getByTestId("dashboard-service-risk")).toHaveText(score, {
      timeout: TIMEOUT,
    });
  }

  async openDashboardService(serviceId: string): Promise<void> {
    await this.page
      .locator(`[data-testid="dashboard-service-row"][data-service-id="${serviceId}"]`)
      .getByTestId("dashboard-service-link")
      .click();
    await expect(this.page).toHaveURL(new RegExp(`/services/${serviceId}$`));
  }

  async expectNoDashboardServices(): Promise<void> {
    await expect(this.page.getByTestId("dashboard-page")).toBeVisible();
    await expect(this.page.getByTestId("dashboard-services")).toHaveCount(0);
  }
}
