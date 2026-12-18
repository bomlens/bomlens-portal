/** Services imitated in the static demo (lib/demoStatic/services.ts). */
import { beforeEach, describe, expect, it } from "vitest";

import {
  answerDemoServices,
  type DemoServicesContext,
} from "@/lib/demoStatic/services";

const PROJECTS = [
  { id: "p1", name: "alpha", slug: "alpha", team_id: "g1", team_name: "Platform" },
  { id: "p2", name: "beta", slug: "beta", team_id: "g1", team_name: "Platform" },
  { id: "p3", name: "gamma", slug: "gamma", team_id: "g1", team_name: "Platform" },
  { id: "p4", name: "delta", slug: "delta", team_id: "g2", team_name: "Other" },
];

function memory(): Storage {
  const map = new Map<string, string>();
  return {
    getItem: (k: string) => map.get(k) ?? null,
    setItem: (k: string, v: string) => void map.set(k, v),
  } as Storage;
}

let context: DemoServicesContext;
beforeEach(() => {
  context = {
    actor: { id: "u1", isSuperuser: true, teams: [{ id: "g1", name: "Platform" }] },
    projects: async () => PROJECTS,
    storage: memory(),
    now: () => Date.parse("2026-12-19T00:00:00Z"),
  };
});

const call = (method: string, path: string, body: Record<string, unknown> = {}) =>
  answerDemoServices(method, path, body, context);
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type Body = { [key: string]: any };

describe("static demo services", () => {
  it("starts with one example and keeps what the visitor does", async () => {
    const first = (await call("GET", "/v1/services")).body as Body;
    expect(first.total).toBe(1);

    const created = await call("POST", "/v1/services", {
      owner_group_id: "g1",
      name: "Billing",
      exposure: "internet",
      environment: "production",
    });
    expect(created.status).toBe(201);
    const id = (created.body as Body).id;

    expect((await call("POST", `/v1/services/${id}/projects`, { project_id: "p3" })).status).toBe(201);
    const detail = (await call("GET", `/v1/services/${id}`)).body as Body;
    expect(detail.projects.map((p: Body) => p.name)).toEqual(["gamma"]);
    expect(detail.linked_project_count).toBe(1);

    await call("PATCH", `/v1/services/${id}`, { exposure: "internal" });
    const history = (await call("GET", `/v1/services/${id}/history`)).body as Body;
    expect(history.items.map((e: Body) => [e.action, e.lowered, e.actor_user_id])).toEqual([
      ["update", true, "u1"],
      ["create", false, "u1"],
    ]);
  });

  it("refuses what the server refuses", async () => {
    const example = ((await call("GET", "/v1/services")).body as Body).items[0];
    const link = (project_id: string) =>
      call("POST", `/v1/services/${example.id}/projects`, { project_id });
    expect((await link("p4")).status).toBe(404);
    expect((await link("p1")).status).toBe(409);
    expect(
      (await call("POST", "/v1/services", { owner_group_id: "g1", name: example.name })).status,
    ).toBe(409);
    expect((await call("GET", "/v1/services/nope")).status).toBe(404);
  });

  it("changes only the fields the screen edits", async () => {
    const example = ((await call("GET", "/v1/services")).body as Body).items[0];
    await call("PATCH", `/v1/services/${example.id}`, {
      owner_team: "Payments",
      id: "other",
      owner_group_id: "g2",
      projects: [],
    });
    const detail = (await call("GET", `/v1/services/${example.id}`)).body as Body;
    expect([detail.id, detail.owner_group_id, detail.owner_team]).toEqual([
      example.id,
      "g1",
      "Payments",
    ]);
    expect(detail.projects).toHaveLength(2);
  });

  it("only reads for the developer role", async () => {
    context.actor = { id: "u2", isSuperuser: false, teams: [] };
    const example = ((await call("GET", "/v1/services")).body as Body).items[0];
    expect((await call("POST", "/v1/services", { owner_group_id: "g1", name: "x" })).status).toBe(403);
    expect((await call("PATCH", `/v1/services/${example.id}`, { name: "x" })).status).toBe(403);
    expect((await call("DELETE", `/v1/services/${example.id}/projects/p1`)).status).toBe(403);
    const history = (await call("GET", `/v1/services/${example.id}/history`)).body as Body;
    expect(history.items[0].actor_user_id).toBeNull();
  });
});
