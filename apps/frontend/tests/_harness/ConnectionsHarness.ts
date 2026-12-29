/**
 * ConnectionsHarness: domain verbs for `/admin/connections`.
 *
 * Selectors are `data-testid` and `data-*` attributes only, so the same
 * scenario passes in EN and KO.
 *
 * `stubConnections` answers the connection routes in the page and turns
 * `features.vcs_connections` on in `/v1/about`. A real backend cannot take a
 * connection without a code host to ask who the token belongs to, so the
 * routes are a stateful stub, shaped like `api/v1/admin/vcs_connections.py`
 * (whose own behaviour, including that no response carries the token, is
 * asserted by `tests/integration/test_vcs_connections.py`). Sign-in and the
 * group search stay on the real stack.
 */
import { randomUUID } from "node:crypto";

import { expect, type Route } from "@playwright/test";

import { PortalPage } from "./PortalPage";

const TIMEOUT = 10_000;

interface Binding {
  group_id: string;
  allowed_namespaces: string[];
}

interface Stored {
  id: string;
  host_kind: string;
  name: string;
  base_url: string;
  token_rotated_at: string;
  bindings: Binding[];
}

export class ConnectionsHarness extends PortalPage {
  private readonly rows: Stored[] = [];

  /** Request bodies the stub received, by method and path. */
  readonly writes: { method: string; path: string; body: unknown }[] = [];

  /** Every response body the page received, from any endpoint. */
  readonly responses: string[] = [];

  async stubConnections(): Promise<void> {
    this.page.on("response", (response) => {
      response
        .text()
        .then((text) => this.responses.push(text))
        .catch(() => {});
    });
    await this.answerSwitch(true);
    await this.page.route(
      (url) =>
        /\/v1\/admin\/(vcs-connections|github-app-credentials\/commit-statuses)/.test(
          url.pathname,
        ),
      async (route: Route) => this.answer(route),
    );
  }

  /** Answers `/v1/about` with `features.vcs_connections` as given. */
  async answerSwitch(on: boolean): Promise<void> {
    await this.page.route(
      (url) => url.pathname.endsWith("/v1/about"),
      async (route: Route) => {
        const response = await route.fetch();
        const body = (await response.json()) as {
          features?: Record<string, boolean>;
        };
        await route.fulfill({
          response,
          json: { ...body, features: { ...body.features, vcs_connections: on } },
        });
      },
    );
  }

  private async answer(route: Route): Promise<void> {
    const request = route.request();
    // The API may be on another origin: answer the preflight too.
    const headers = {
      "access-control-allow-origin": (await request.headerValue("origin")) ?? "*",
      "access-control-allow-credentials": "true",
      "access-control-allow-headers": "authorization,content-type",
      "access-control-allow-methods": "GET,POST,PUT,PATCH,DELETE",
    };
    if (request.method() === "OPTIONS") {
      return route.fulfill({ status: 204, headers });
    }
    const path = new URL(request.url()).pathname;
    const method = request.method();
    const reply = (status: number, body?: unknown) =>
      route.fulfill({
        status,
        headers,
        ...(body === undefined
          ? {}
          : { contentType: "application/json", body: JSON.stringify(body) }),
      });
    if (path.endsWith("/commit-statuses")) return reply(200, { items: [] });

    const body = method === "GET" || method === "DELETE" ? null : request.postDataJSON();
    if (method !== "GET") this.writes.push({ method, path, body });
    const id = /vcs-connections\/([^/]+)/.exec(path)?.[1];
    const found = this.rows.find((row) => row.id === id);
    if (method === "GET") return reply(200, { items: this.rows.map((r) => this.out(r)) });
    if (method === "POST") {
      const input = body as Omit<Stored, "id" | "token_rotated_at">;
      const row: Stored = {
        id: randomUUID(),
        host_kind: input.host_kind,
        name: input.name,
        base_url: input.base_url,
        token_rotated_at: new Date().toISOString(),
        bindings: input.bindings,
      };
      this.rows.push(row);
      return reply(201, this.out(row));
    }
    if (!found) return reply(404, { title: "Not Found", status: 404 });
    if (method === "PUT") {
      found.token_rotated_at = new Date().toISOString();
      return reply(200, this.out(found));
    }
    if (method === "PATCH") {
      const input = body as { name: string; bindings: Binding[] };
      found.name = input.name;
      found.bindings = input.bindings;
      return reply(200, this.out(found));
    }
    this.rows.splice(this.rows.indexOf(found), 1);
    return reply(204);
  }

  private out(row: Stored) {
    return {
      ...row,
      api_base_url: `${row.base_url}/api/v4`,
      token_user_id: "4021",
      token_username: "portal-bot",
      group_ids: row.bindings.map((b) => b.group_id),
      created_at: "2026-12-20T00:00:00Z",
      updated_at: "2026-12-20T00:00:00Z",
    };
  }

  // ───── verbs ───────────────────────────────────────────────────────────

  async openFromSidebar(): Promise<void> {
    await this.page.getByTestId("nav-admin-connections").click();
    await expect(this.page.getByTestId("admin-connections-page")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async expectNotFound(): Promise<void> {
    await expect(this.page.getByTestId("admin-not-found")).toBeVisible({
      timeout: TIMEOUT,
    });
  }

  async expectNoNavEntry(): Promise<void> {
    await expect(this.page.getByTestId("nav-admin-users")).toBeVisible();
    await expect(this.page.getByTestId("nav-admin-connections")).toHaveCount(0);
  }

  async expectEmpty(): Promise<void> {
    await expect(this.page.getByTestId("connections-empty")).toBeVisible();
  }

  private async pickGroup(name: string): Promise<void> {
    await this.page.getByTestId("project-team-combobox-trigger").click();
    await this.page.getByTestId("project-team-combobox-search").fill(name);
    await this.page
      .getByTestId("project-team-combobox-option")
      .filter({ hasText: name })
      .first()
      .click();
  }

  /** Creates a connection bound to one group, with a namespace limit. */
  async create(input: {
    name: string;
    baseUrl: string;
    token: string;
    group: string;
    namespaces: string;
  }): Promise<void> {
    await this.page.getByTestId("connections-new").click();
    await this.page.getByTestId("connection-name").fill(input.name);
    await this.page.getByTestId("connection-base-url").fill(input.baseUrl);
    await this.page.getByTestId("connection-token").fill(input.token);
    await this.pickGroup(input.group);
    await this.page.getByTestId("connection-binding-namespaces").fill(input.namespaces);
    await this.page.getByTestId("connection-submit").click();
    await expect(this.page.getByTestId("connection-create-dialog")).toHaveCount(0);
  }

  private row(name: string) {
    return this.page.locator(`[data-testid="connection-row"][data-connection-name="${name}"]`);
  }

  async expectRow(name: string, expected: { group: string; account: string }): Promise<void> {
    const row = this.row(name);
    await expect(row).toBeVisible();
    await expect(row.getByTestId("connection-account")).toHaveText(expected.account);
    await expect(row.getByTestId("connection-group")).toContainText(expected.group);
  }

  async rotate(name: string, token: string): Promise<void> {
    await this.row(name).getByTestId("connection-rotate").click();
    await this.page.getByTestId("connection-token").fill(token);
    await this.page.getByTestId("connection-submit").click();
    await expect(this.page.getByTestId("connection-rotate-dialog")).toHaveCount(0);
  }

  async rename(name: string, next: string): Promise<void> {
    await this.row(name).getByTestId("connection-edit").click();
    await this.page.getByTestId("connection-name").fill(next);
    await this.page.getByTestId("connection-submit").click();
    await expect(this.page.getByTestId("connection-edit-dialog")).toHaveCount(0);
  }

  async remove(name: string): Promise<void> {
    await this.row(name).getByTestId("connection-delete").click();
    await this.page.getByTestId("connection-submit").click();
    await expect(this.row(name)).toHaveCount(0);
  }

  /** Nothing the page holds or received carries the secret. */
  async expectSecretAbsent(secret: string): Promise<void> {
    const held = await this.page.evaluate(() => {
      const fields = [...document.querySelectorAll("input, textarea")]
        .map((el) => (el as HTMLInputElement).value)
        .join("\n");
      return [
        document.documentElement.outerHTML,
        fields,
        JSON.stringify({ ...localStorage }),
        JSON.stringify({ ...sessionStorage }),
      ].join("\n");
    });
    expect(held).not.toContain(secret);
    expect(this.responses.join("\n")).not.toContain(secret);
  }
}
