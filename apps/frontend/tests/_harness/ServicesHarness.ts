/**
 * ServicesHarness: domain verbs for `/services` and `/services/:id`.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 *
 * `stubServices` answers `/v1/services*` in the page (a stateful copy of the
 * static demo's implementation) and turns `features.services` on in
 * `/v1/about`, so the scenario does not depend on how the server's
 * `SERVICES_ENABLED` is set. Sign-in, groups, the project search and the
 * per-project reads stay on the real stack.
 */
import { expect, type Route } from "@playwright/test";

import {
  answerDemoServices,
  DEMO_SERVICES_STORAGE_KEY,
  type DemoServicesContext,
} from "@/lib/demoStatic/services";

import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;

export interface ServicesStub {
  actor: DemoServicesContext["actor"];
  projects: Awaited<ReturnType<DemoServicesContext["projects"]>>;
}

export class ServicesHarness extends PortalPage {
  private readonly store = new Map<string, string>();

  /** Starts with no services. Must be called before the first navigation. */
  async stubServices(stub: ServicesStub): Promise<void> {
    this.store.set(DEMO_SERVICES_STORAGE_KEY, "[]");
    await this.useStub(stub);
  }

  /** Points the same services at another signed-in person. */
  async useStub(stub: ServicesStub): Promise<void> {
    const context: DemoServicesContext = {
      actor: stub.actor,
      projects: async () => stub.projects,
      storage: {
        getItem: (key: string) => this.store.get(key) ?? null,
        setItem: (key: string, value: string) => void this.store.set(key, value),
      } as Storage,
      now: () => Date.now(),
    };
    await this.page.unrouteAll({ behavior: "wait" });
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/about"),
      async (route: Route) => {
        const response = await route.fetch();
        const body = (await response.json()) as { features?: Record<string, boolean> };
        await route.fulfill({
          response,
          json: { ...body, features: { ...body.features, services: true } },
        });
      },
    );
    await this.page.route(
      (url) => /\/v1\/services(\/|$)/.test(url.pathname),
      async (route: Route) => {
        const request = route.request();
        // The API may be on another origin: answer the preflight too.
        const headers = {
          "access-control-allow-origin": (await request.headerValue("origin")) ?? "*",
          "access-control-allow-credentials": "true",
          "access-control-allow-headers": "authorization,content-type",
          "access-control-allow-methods": "GET,POST,PATCH,DELETE",
        };
        if (request.method() === "OPTIONS") return route.fulfill({ status: 204, headers });
        const url = new URL(request.url());
        const at = url.pathname.indexOf("/v1/services");
        const reply = await answerDemoServices(
          request.method(),
          url.pathname.slice(at) + url.search,
          (request.postDataJSON() ?? {}) as Record<string, unknown>,
          context,
        );
        if (reply.status === 204) return route.fulfill({ status: 204, headers });
        return route.fulfill({
          status: reply.status,
          headers,
          contentType:
            reply.status < 400 ? "application/json" : "application/problem+json",
          body: JSON.stringify(reply.body),
        });
      },
    );
  }

  // ───── list ────────────────────────────────────────────────────────────
  async openFromSidebar(): Promise<void> {
    await this.sidebar().getByTestId("nav-services").click();
    await expect(this.page).toHaveURL(/\/services$/);
    await expect(this.page.getByTestId("services-page")).toBeVisible({ timeout: TIMEOUT });
    await expect(this.page.getByTestId("services-loading")).toHaveCount(0);
  }

  async open(serviceId?: string): Promise<void> {
    await this.goto(serviceId ? `/services/${serviceId}` : "/services");
    await expect(
      this.page.getByTestId(serviceId ? "service-detail" : "services-page"),
    ).toBeVisible({ timeout: TIMEOUT });
  }

  async expectEmpty(): Promise<void> {
    await expect(this.page.getByTestId("services-empty")).toBeVisible();
  }

  async expectNoCreate(): Promise<void> {
    await expect(this.page.getByTestId("services-create")).toHaveCount(0);
  }

  /** Creates a service and returns its id from the detail address. */
  async createService(input: {
    name: string;
    exposure: "internet" | "internal" | "unknown";
    environment: "production" | "non_production" | "unknown";
  }): Promise<string> {
    await this.page.getByTestId("services-create").click();
    await this.page.getByTestId("service-form-name").fill(input.name);
    await this.page.getByTestId("service-form-exposure").selectOption(input.exposure);
    await this.page.getByTestId("service-form-environment").selectOption(input.environment);
    await this.page.getByTestId("service-form-submit").click();
    await expect(this.page).toHaveURL(/\/services\/[0-9a-f-]+$/);
    await expect(this.page.getByTestId("service-detail")).toBeVisible();
    return this.page.url().split("/").pop() as string;
  }

  async expectRow(serviceId: string): Promise<void> {
    await expect(
      this.page.locator(`[data-testid="services-row"][data-service-id="${serviceId}"]`),
    ).toBeVisible();
  }

  // ───── detail ──────────────────────────────────────────────────────────
  async linkProject(projectId: string): Promise<void> {
    await this.page.getByTestId("service-link").click();
    await this.page
      .locator(`[data-testid="service-link-option"][data-project-id="${projectId}"]`)
      .getByTestId("service-link-action")
      .click();
    await expect(this.page.getByTestId("service-link-dialog")).toHaveCount(0);
    await this.expectLinked(projectId);
  }

  async expectLinked(projectId: string): Promise<void> {
    await expect(
      this.page.locator(`[data-testid="service-project-row"][data-project-id="${projectId}"]`),
    ).toBeVisible();
    await expect(this.page.getByTestId(`service-checks-row-${projectId}`)).toBeVisible();
  }

  async editExposure(exposure: "internet" | "internal" | "unknown"): Promise<void> {
    await this.page.getByTestId("service-edit").click();
    await this.page.getByTestId("service-form-exposure").selectOption(exposure);
    await this.page.getByTestId("service-form-submit").click();
    await expect(this.page.getByTestId("service-form-dialog")).toHaveCount(0);
  }

  /** Lower the exposure where the organization asks for approval: the save
   *  opens a change request and nothing changes. */
  async editExposureHeld(exposure: "internal"): Promise<void> {
    await this.page.getByTestId("service-edit").click();
    await this.page.getByTestId("service-form-exposure").selectOption(exposure);
    await this.page.getByTestId("service-form-submit").click();
    await expect(this.page.getByTestId("service-form-requested")).toBeVisible();
    await this.page.getByTestId("dialog-close").click();
    await expect(this.page.getByTestId("service-form-dialog")).toHaveCount(0);
    await expect(
      this.page.locator('[data-testid="service-history-row"][data-lowered="true"]'),
    ).toHaveCount(0);
  }

  async expectLoweredHistory(): Promise<void> {
    await expect(
      this.page.locator('[data-testid="service-history-row"][data-lowered="true"]'),
    ).toHaveCount(1);
  }

  async expectReadOnly(): Promise<void> {
    await expect(this.page.getByTestId("service-read-only")).toBeVisible();
    for (const control of ["service-edit", "service-link", "service-unlink"]) {
      await expect(this.page.getByTestId(control)).toHaveCount(0);
    }
  }

  async expectNotFound(path: string): Promise<void> {
    await this.goto(path);
    await expect(this.page.getByTestId("not-found-page")).toBeVisible();
  }

  /** The detail drew no number card (design rule): counts sit in text. */
  async expectDetailSections(): Promise<void> {
    for (const id of ["service-projects", "service-history-section"]) {
      await expect(this.page.getByTestId(id)).toBeVisible();
    }
  }
}
