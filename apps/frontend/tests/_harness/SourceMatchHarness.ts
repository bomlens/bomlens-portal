/**
 * SourceMatchHarness: domain verbs for `/admin/source-match`, the source
 * matching section of a project's settings, and what a match says afterwards.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 *
 * `stubSourceMatch` answers the source matching routes in the page. A real
 * stack has them only with the BomLens engine, and a match needs a service to
 * ask, so the routes are a stateful stub, shaped like
 * `api/v1/admin/source_match.py` and `api/v1/source_match_settings.py` (whose
 * own behaviour is asserted by `tests/integration/test_source_match_settings_api.py`
 * and `test_source_match_gate_api.py`). Sign-in, the project and the license
 * exception stay on the real stack.
 */
import { expect, type Route } from "@playwright/test";

import type {
  RegistrationInput,
  SourceMatchAdmin,
} from "../../src/features/admin/source-match/api";
import type { GateSourceMatch } from "../../src/features/projects/api/projectDetailApi";
import type { ProjectSourceMatchSettings } from "../../src/features/projects/api/sourceMatchSettings";
import type { ProjectSourceMatch } from "../../src/features/projects/api/useSourceMatch";
import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;
const AT = "2026-12-20T00:00:00Z";
const EVIDENCE_SCAN = "33333333-3333-4333-8333-333333333333";

/** The library an earlier match found: its license is one the policy forbids. */
export const LIBRARY = {
  purl: "pkg:github/acme/matched@1.2",
  name: "matched",
  version: "1.2",
  license: "AGPL-3.0-only",
};

export class SourceMatchHarness extends PortalPage {
  private generation = 0;
  private revision = 0;
  private registration: SourceMatchAdmin["registration"] = null;
  private choice: ProjectSourceMatchSettings["choice"] = null;
  private branch: string | null = "main";
  /** What the scans of the project say: none yet, confirmed, or not confirmed. */
  private scanned: "none" | "verified" | "unverified" = "none";
  private evidence = false;
  private excepted = false;

  /** What the stub received, by method and path, with the version it was for. */
  readonly writes: { method: string; path: string; body: unknown; ifMatch: string | null }[] = [];

  /** Every response body the page received, from any endpoint. */
  readonly responses: string[] = [];

  async stubSourceMatch(): Promise<void> {
    this.page.on("response", (response) => {
      response
        .text()
        .then((text) => this.responses.push(text))
        .catch(() => {});
    });
    await this.change(/\/v1\/about$/, (body) => ({
      ...body,
      features: { ...(body.features as object), source_match: true },
    }));
    await this.change(/\/v1\/projects\/[0-9a-f-]{36}$/, (body) => ({
      ...body,
      has_source_match: this.scanned !== "none",
    }));
    await this.change(/\/v1\/projects\/[0-9a-f-]{36}\/gate-result$/, (body) => {
      const match = this.gateMatch();
      return match === null
        ? body
        : { ...body, gate: match.blocking_count > 0 ? "fail" : body.gate, source_match: match };
    });
    // The exception goes to the real policy; the stubbed gate then leaves the
    // library out, as the portal does.
    this.page.on("response", (response) => {
      const request = response.request();
      if (
        request.method() === "POST" &&
        /\/license-policies\/.*exceptions$/.test(new URL(request.url()).pathname) &&
        response.ok()
      ) {
        const body = request.postDataJSON() as { component_purl?: string };
        this.excepted = body.component_purl === LIBRARY.purl;
      }
    });
    await this.page.route(
      (url) => /\/v1\/(admin|projects\/[^/]+)\/source-match(\/\w+)?$/.test(url.pathname),
      (route) => this.answer(route),
    );
  }

  /** Answers a real GET with part of its body changed. */
  private async change(
    path: RegExp,
    next: (body: Record<string, unknown>) => Record<string, unknown>,
  ): Promise<void> {
    await this.page.route(
      (url) => path.test(url.pathname),
      async (route) => {
        if (route.request().method() !== "GET") return route.fallback();
        const response = await route.fetch();
        if (!response.ok()) return route.fulfill({ response });
        await route.fulfill({
          response,
          json: next((await response.json()) as Record<string, unknown>),
        });
      },
    );
  }

  /** The next scan of the project ends this way. */
  scanEnds(how: "verified" | "unverified"): void {
    this.scanned = how;
    this.evidence = true;
  }

  private get etag(): string {
    return this.generation === 0 ? "none" : `${this.generation}.${this.revision}`;
  }

  private get active(): boolean {
    return (
      this.registration?.enabled === true &&
      this.branch !== null &&
      (this.choice === "enabled" ||
        (this.choice === null && this.registration.apply_to === "all"))
    );
  }

  private gateMatch(): GateSourceMatch | null {
    if (!this.evidence || (this.active && this.scanned === "verified")) return null;
    const blocks = !this.excepted;
    return {
      state: this.active ? "unconfirmed" : "release_pending",
      reason: this.active ? "service_unavailable" : "project_disabled",
      evidence_ref: "main",
      evidence_scan_id: EVIDENCE_SCAN,
      evidence_scan_created_at: AT,
      blocking_count: blocks ? 1 : 0,
      blocking: blocks
        ? [
            {
              purl: LIBRARY.purl,
              name: LIBRARY.name,
              version: LIBRARY.version,
              licenses: [LIBRARY.license],
              forbidden_licenses: [LIBRARY.license],
              exception_licenses: [LIBRARY.license],
              critical_cves: [],
              malicious: false,
              scan_id: EVIDENCE_SCAN,
              scan_created_at: AT,
              hidden_by: null,
            },
          ]
        : [],
      how_to_resolve: null,
    };
  }

  private admin(): SourceMatchAdmin {
    return {
      etag: this.etag,
      registration: this.registration,
      engine_supported: true,
      uses_kubernetes_secret: false,
      paused: false,
      projects_without_branch: { count: 0, projects: [] },
      projects_matched_without_branch: { count: 0, projects: [] },
      last_match: null,
    };
  }

  private settings(): ProjectSourceMatchSettings {
    const evidence = this.evidence
      ? [
          {
            ref: "main",
            origin: "branch" as const,
            state: this.active ? ("active" as const) : ("release_pending" as const),
            scan_id: EVIDENCE_SCAN,
            scan_created_at: AT,
            component_count: 1,
          },
        ]
      : [];
    return {
      etag: this.etag,
      choice: this.choice,
      active: this.active,
      engine_supported: true,
      may_change: true,
      registration_enabled: this.registration?.enabled === true,
      host: this.registration?.host ?? null,
      default_branch: this.branch,
      fetched_branch: null,
      confirmed_branch: this.choice === "enabled" ? this.branch : null,
      default_branch_changed: false,
      default_branch_differs_from_host: false,
      evidence,
      scans_with_a_copy: 0,
      release_request_id: null,
    };
  }

  private result(): ProjectSourceMatch {
    const confirmed = this.scanned === "verified";
    return {
      scan_id: EVIDENCE_SCAN,
      result: {
        status: confirmed ? "verified" : "unverified",
        reason: confirmed ? null : "service_unavailable",
        included_count: confirmed ? 1 : null,
        review_count: confirmed ? 0 : null,
        evidence_state: confirmed ? null : "active",
        evidence_ref: confirmed ? null : "main",
        evidence_scan_id: confirmed ? null : EVIDENCE_SCAN,
        evidence_scan_created_at: confirmed ? null : AT,
        library_count: confirmed ? 0 : 1,
        libraries: confirmed
          ? []
          : [
              {
                purl: LIBRARY.purl,
                name: LIBRARY.name,
                version: LIBRARY.version,
                licenses: [LIBRARY.license],
                hidden_by: null,
                scan_id: EVIDENCE_SCAN,
                scan_created_at: AT,
              },
            ],
        left_out_count: 0,
        left_out: [],
        differs_count: 0,
        differs: [],
      },
      release_pending: false,
      evidence_count: 0,
      evidence: [],
    };
  }

  private async answer(route: Route): Promise<void> {
    const request = route.request();
    // The API may be on another origin: answer the preflight too.
    const headers = {
      "access-control-allow-origin": (await request.headerValue("origin")) ?? "*",
      "access-control-allow-credentials": "true",
      "access-control-allow-headers": "authorization,content-type,if-match",
      "access-control-allow-methods": "GET,POST,PUT,DELETE",
    };
    const method = request.method();
    if (method === "OPTIONS") return route.fulfill({ status: 204, headers });
    const path = new URL(request.url()).pathname;
    const reply = (status: number, body: unknown) =>
      route.fulfill({
        status,
        headers,
        contentType: status < 400 ? "application/json" : "application/problem+json",
        body: JSON.stringify(body),
      });
    const ifMatch = await request.headerValue("if-match");
    const body: unknown = request.postData() ? request.postDataJSON() : null;
    if (method !== "GET") this.writes.push({ method, path, body, ifMatch });
    if ((method === "PUT" || method === "DELETE") && ifMatch !== `"${this.etag}"`) {
      return reply(412, { title: "Precondition Failed", status: 412, current: this.etag });
    }

    if (path.endsWith("/admin/source-match")) {
      if (method === "PUT") this.save(body as RegistrationInput);
      if (method === "DELETE") {
        this.registration = null;
        this.revision += 1;
        this.choice = null;
        return reply(200, { projects_with_evidence: this.evidence ? 1 : 0 });
      }
      return reply(200, this.admin());
    }
    if (path.endsWith("/admin/source-match/test")) {
      return reply(200, { outcome: "ok", http_status: 200 });
    }
    if (path.endsWith("/settings")) {
      if (method === "PUT") {
        const input = body as { enabled: boolean; default_branch?: string };
        this.choice = input.enabled ? "enabled" : "excluded";
        this.branch = input.default_branch ?? this.branch;
      }
      return reply(200, this.settings());
    }
    if (path.endsWith("/release")) {
      this.evidence = false;
      return reply(200, { released: 1, change_request_id: null });
    }
    // Nothing to decide about; `SourceMatchReviewHarness` answers in its place.
    if (path.endsWith("/items")) {
      return reply(404, { title: "Not Found", status: 404 });
    }
    return reply(200, this.result());
  }

  private save(input: RegistrationInput): void {
    const host = new URL(input.url).host;
    if (host !== this.registration?.host) {
      this.generation += 1;
      this.revision = 0;
      this.choice = null;
    }
    this.revision += 1;
    this.registration = {
      generation: this.generation,
      url: input.url,
      host,
      has_api_key: input.api_key != null || this.registration?.has_api_key === true,
      secret_name: null,
      secret_has_key: false,
      enabled: input.enabled,
      apply_to: input.apply_to,
      agreed_by_user_id: null,
      agreed_at: AT,
      updated_at: AT,
    };
  }

  // ───── verbs ───────────────────────────────────────────────────────────

  async openFromSidebar(): Promise<void> {
    await this.page.getByTestId("nav-admin-source-match").click();
    await expect(this.page.getByTestId("admin-source-match-page")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async expectNoNavEntry(): Promise<void> {
    await expect(this.page.getByTestId("nav-admin-users")).toBeVisible();
    await expect(this.page.getByTestId("nav-admin-source-match")).toHaveCount(0);
  }

  async expectNoRegistration(): Promise<void> {
    await expect(this.page.getByTestId("source-match-empty")).toBeVisible();
  }

  async startRegistration(url: string, key: string): Promise<void> {
    await this.page.getByTestId("source-match-register").click();
    await this.page.getByTestId("source-match-url").fill(url);
    await this.page.getByTestId("source-match-key").fill(key);
    await expect(this.page.getByTestId("source-match-sent")).toContainText(new URL(url).host);
    // Nothing is saved before somebody agreed to what is sent.
    await expect(this.page.getByTestId("source-match-submit")).toBeDisabled();
  }

  async agreeAndRegister(): Promise<void> {
    await this.page.getByTestId("source-match-agree").check();
    await this.page.getByTestId("source-match-submit").click();
    await expect(this.page.getByTestId("source-match-dialog")).toHaveCount(0);
    await expect(this.page.getByTestId("source-match-registration")).toBeVisible();
  }

  async testConnection(): Promise<void> {
    await this.page.getByTestId("source-match-test").click();
    await expect(this.page.getByTestId("source-match-test-result")).toBeVisible();
  }

  async deleteRegistration(): Promise<void> {
    await this.page.getByTestId("source-match-delete").click();
    await this.page.getByTestId("source-match-delete-confirm").click();
    await this.expectNoRegistration();
  }

  private get state() {
    return this.page.getByTestId("source-match-state");
  }

  async startTurningOn(): Promise<void> {
    await expect(this.state).toHaveAttribute("data-active", "false");
    await this.page.getByTestId("source-match-turn-on").click();
    await expect(this.page.getByTestId("source-match-project-submit")).toBeDisabled();
  }

  async agreeAndTurnOn(): Promise<void> {
    await this.page.getByTestId("source-match-agree").check();
    await this.page.getByTestId("source-match-project-submit").click();
    await expect(this.state).toHaveAttribute("data-active", "true");
  }

  async turnOff(): Promise<void> {
    await this.page.getByTestId("source-match-turn-off").click();
    await this.page.getByTestId("source-match-project-submit").click();
    await expect(this.state).toHaveAttribute("data-active", "false");
  }

  async release(reason: string): Promise<void> {
    await this.page.getByTestId("source-match-release").click();
    await this.page.getByTestId("source-match-release-reason").fill(reason);
    await this.page.getByTestId("source-match-project-submit").click();
    await expect(this.page.getByTestId("source-match-release")).toHaveCount(0);
    await expect(this.page.getByTestId("source-match-left")).toHaveCount(0);
  }

  async expectNoIdentificationTab(): Promise<void> {
    await expect(this.page.getByTestId("project-detail-tab-settings")).toBeVisible();
    await expect(this.page.getByTestId("project-detail-tab-identification")).toHaveCount(0);
  }

  async expectIdentification(libraries: string[]): Promise<void> {
    await expect(this.page.getByTestId("identification-status")).toBeVisible();
    await expect(this.page.getByTestId("identification-row")).toHaveCount(libraries.length);
    for (const name of libraries) {
      await expect(
        this.page.getByTestId("identification-row").filter({ hasText: name }),
      ).toHaveCount(1);
    }
  }

  async expectGate(gate: "pass" | "fail"): Promise<void> {
    await expect(this.page.getByTestId("gate-card")).toHaveAttribute("data-gate", gate);
  }

  async expectGateNames(library: string): Promise<void> {
    await expect(this.page.getByTestId("gate-source-match")).toContainText(library);
    await expect(this.page.getByTestId("gate-source-match-resolve")).toBeVisible();
  }

  /** An exception for the blocking library, from the gate card. */
  async addExceptionOnGateCard(reason: string, expires: string): Promise<void> {
    await this.page
      .getByTestId("gate-source-match-waivers")
      .getByTestId("license-waive-open")
      .click();
    await this.page
      .locator(
        `[data-testid="compliance-waive-component"][data-component-purl="${LIBRARY.purl}"]`,
      )
      .getByTestId("license-waive-target")
      .check();
    await this.page.getByTestId("license-waive-reason").fill(reason);
    await expect(this.page.getByTestId("license-waive-submit")).toBeDisabled();
    await this.page.getByTestId("license-waive-expires").fill(expires);
    await this.page.getByTestId("license-waive-submit").click();
    await expect(this.page.getByTestId("license-waive-dialog")).toHaveCount(0);
  }

  /** The key is in no response, nowhere in the page and in no storage. */
  async expectSecretAbsent(secret: string): Promise<void> {
    await this.page.waitForLoadState("networkidle");
    expect(this.responses.length).toBeGreaterThan(0);
    expect(this.responses.filter((text) => text.includes(secret))).toEqual([]);
    const kept = await this.page.evaluate(() =>
      [
        document.documentElement.outerHTML,
        ...Array.from(document.querySelectorAll("input"), (input) => input.value),
        JSON.stringify({ ...localStorage }),
        JSON.stringify({ ...sessionStorage }),
      ].join("\n"),
    );
    expect(kept).not.toContain(secret);
  }
}
