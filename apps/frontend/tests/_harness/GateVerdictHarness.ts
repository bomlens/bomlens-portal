// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * GateVerdictHarness: domain verbs for the verdict history and the verdict
 * page (unit 4-17). Selectors are `data-testid` and `data-*` attributes only,
 * so the same scenario passes in EN and KO.
 *
 * The verdict routes answer only while `GATE_VERDICTS_ENABLED` is on, which
 * needs the repost task (unit 4-13), and no CI job runs here; the verdicts and
 * `/v1/about`'s flag come from a stub. Everything else is the real stack.
 */
import { expect, type Route } from "@playwright/test";

import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;

export interface VerdictsStub {
  /** Newest first. */
  items: Array<Record<string, unknown>>;
  /** Detail answers by verdict id; a missing id answers 404. */
  details: Record<string, Record<string, unknown>>;
  /** `redirect_after` of the OIDC authorize requests. */
  redirects?: string[];
}

export class GateVerdictHarness extends PortalPage {
  async stubVerdictApi(projectId: string, stub: VerdictsStub): Promise<void> {
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/about"),
      async (route: Route) => {
        const response = await route.fetch();
        const body = (await response.json()) as { features?: Record<string, boolean> };
        await route.fulfill({
          response,
          json: {
            ...body,
            features: {
              ...body.features,
              gate_verdicts: true,
              security_finding_states: true,
            },
          },
        });
      },
    );
    const root = `/v1/projects/${projectId}/gate-verdicts`;
    await this.page.route(
      (url) => url.pathname === root || url.pathname.startsWith(`${root}/`),
      async (route) => {
        const path = new URL(route.request().url()).pathname;
        if (path === root) {
          await route.fulfill({
            json: { items: stub.items, total: stub.items.length, page: 1, page_size: 25 },
          });
          return;
        }
        const detail = stub.details[path.slice(root.length + 1)];
        if (detail) {
          await route.fulfill({ json: detail });
          return;
        }
        await route.fulfill({
          status: 404,
          contentType: "application/problem+json",
          body: JSON.stringify({ type: "about:blank", title: "Verdict Not Found", status: 404 }),
        });
      },
    );
  }

  /** Offer OIDC on the login page and record where each sign-in would return. */
  async stubOidc(stub: VerdictsStub): Promise<void> {
    stub.redirects = [];
    await this.page.route(
      (url) => url.pathname.endsWith("/auth/oauth/providers"),
      (route) => route.fulfill({ json: { providers: [{ provider: "oidc", configured: true }] } }),
    );
    await this.page.route(
      (url) => url.pathname.endsWith("/auth/oauth/oidc/authorize"),
      (route) => {
        const target = new URL(route.request().url()).searchParams.get("redirect_after");
        stub.redirects?.push(target ?? "");
        return route.fulfill({ status: 200, contentType: "text/html", body: "<p>provider</p>" });
      },
    );
  }

  /** No entrance animation or transition is still running. */
  async expectSettled(): Promise<void> {
    await expect
      .poll(() =>
        this.page.evaluate(
          () =>
            document
              .getAnimations()
              .filter(
                (a) =>
                  a.playState === "running" &&
                  a.effect?.getComputedTiming().iterations !== Infinity,
              ).length,
        ),
      )
      .toBe(0);
  }

  async visit(path: string): Promise<void> {
    await this.page.goto(`${this.baseUrl}${path}`);
  }

  async openVerdict(projectId: string, verdictId: string): Promise<void> {
    await this.visit(`/projects/${projectId}/gate-verdicts/${verdictId}`);
  }

  async openHistory(projectId: string): Promise<void> {
    await this.gotoProjectDetail(projectId, {
      tab: "devsecops",
      params: { view: "verdicts" },
    });
    await expect(this.page.getByTestId("verdicts-table")).toBeVisible({ timeout: TIMEOUT });
  }

  async openFirstVerdictOfHistory(): Promise<void> {
    await this.page.getByTestId("verdicts-table").getByTestId("verdict-link").first().click();
  }

  async expectVerdict(overall: "pass" | "fail" | "pending"): Promise<void> {
    await expect(this.page.getByTestId("verdict-page")).toHaveAttribute("data-overall", overall, {
      timeout: TIMEOUT,
    });
  }

  async expectExcepted(check: string, count: number): Promise<void> {
    await expect(
      this.page
        .locator(`[data-testid="verdict-gate"][data-check="${check}"]`)
        .getByTestId("verdict-excepted"),
    ).toHaveAttribute("data-count", String(count));
  }

  /** Follow the link and return the query of the list request it causes. */
  async followFindingsOf(check: string, projectId: string): Promise<URLSearchParams> {
    const [request] = await Promise.all([
      this.page.waitForRequest(
        (r) =>
          r.method() === "GET" &&
          new URL(r.url()).pathname.endsWith(`/v1/projects/${projectId}/findings`),
      ),
      this.page
        .locator(`[data-testid="verdict-gate"][data-check="${check}"]`)
        .getByTestId("verdict-link-findings")
        .click(),
    ]);
    return new URL(request.url()).searchParams;
  }

  async expectFindingsFiltered(
    listed: URLSearchParams,
    check: string,
    severities: string[],
  ): Promise<void> {
    expect(listed.getAll("check_type")).toEqual([check]);
    expect(listed.getAll("severity")).toEqual(severities);
    expect(listed.get("excepted")).toBe("false");
    await expect(this.page.getByTestId("findings-filter-severity")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async expectNotFound(): Promise<void> {
    await expect(this.page.getByTestId("not-found-page")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page.getByTestId("verdict-page")).toHaveCount(0);
  }

  async chooseOidc(): Promise<void> {
    await this.page.getByTestId("login-oauth-oidc").click();
  }

  async expectOidcReturnsTo(stub: VerdictsStub, path: string): Promise<void> {
    await expect.poll(() => stub.redirects ?? []).toEqual([path]);
  }
}
