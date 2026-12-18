// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Services in the static demo (stage 3, unit 3-10). The capture has no
 * services, so this keeps them in the visitor's session: one example service
 * made from the captured projects, plus whatever the visitor creates, edits,
 * links and unlinks. The explore role writes; the developer role only reads,
 * as a developer does on a server.
 */
import type { Exposure, Environment, DataClassification } from "@/features/services/vocabulary";

export const DEMO_SERVICES_STORAGE_KEY = "bomlens-demo-services";

export interface DemoProject {
  id: string;
  name: string;
  slug: string;
  team_id: string;
  team_name?: string | null;
}

export interface DemoActor {
  id: string;
  isSuperuser: boolean;
  teams: { id: string; name: string }[];
}

interface Link {
  id: string;
  name: string;
  slug: string;
  group_id: string;
  linked_at: string;
}

interface StoredService {
  id: string;
  owner_group_id: string;
  owner_group_name: string;
  name: string;
  owner_team: string | null;
  exposure: Exposure;
  environment: Environment;
  data_classification: DataClassification;
  created_at: string;
  updated_at: string;
  projects: Link[];
  history: {
    at: string;
    action: "create" | "update";
    exposure: Exposure | null;
    previous_exposure: Exposure | null;
    environment: Environment | null;
    previous_environment: Environment | null;
  }[];
}

export interface DemoReply {
  status: number;
  body?: unknown;
}

export interface DemoServicesContext {
  actor: DemoActor;
  projects: () => Promise<DemoProject[]>;
  storage: Storage | null;
  /** Each demo role keeps its own services; see `demoServicesStorageKey`. */
  storageKey?: string;
  now: () => number;
}

/**
 * A role keeps its own copy, as each is seeded from the projects that role
 * can see: a shared copy would show one role another role's projects.
 */
export function demoServicesStorageKey(role: string): string {
  return `${DEMO_SERVICES_STORAGE_KEY}-${role}`;
}

/** The owner groups of the services kept under `storageKey`. */
export function demoOwnerGroupIds(
  storage: Storage | null,
  storageKey: string,
): Set<string> {
  try {
    const services = JSON.parse(storage?.getItem(storageKey) ?? "[]") as StoredService[];
    return new Set(services.map((s) => s.owner_group_id));
  } catch {
    return new Set();
  }
}

/** The id of the example service; the demo walk opens it. */
export const DEMO_SERVICE_ID = "00000000-0000-4000-8000-000000000310";

function iso(ms: number): string {
  return new Date(ms).toISOString();
}

function newId(): string {
  return crypto.randomUUID();
}

function problem(status: number, title: string, slug?: string): DemoReply {
  return {
    status,
    body: {
      type: slug ? `https://docs.trustedoss.io/errors/${slug}` : "about:blank",
      title,
      status,
      detail: title,
    },
  };
}

function lowered(
  from: string | null,
  to: string | null,
  low: string,
): boolean {
  return from !== null && to === low && from !== low;
}

async function seed(context: DemoServicesContext): Promise<StoredService[]> {
  const projects = await context.projects();
  const byTeam = new Map<string, DemoProject[]>();
  for (const project of projects) {
    byTeam.set(project.team_id, [...(byTeam.get(project.team_id) ?? []), project]);
  }
  const [team] = [...byTeam.values()].sort((a, b) => b.length - a.length);
  if (!team) return [];
  const at = iso(context.now() - 30 * 24 * 3600 * 1000);
  return [
    {
      id: DEMO_SERVICE_ID,
      owner_group_id: team[0].team_id,
      owner_group_name: team[0].team_name ?? "",
      name: "Customer portal",
      owner_team: "Web platform",
      exposure: "internet",
      environment: "production",
      data_classification: "confidential",
      created_at: at,
      updated_at: at,
      projects: team.slice(0, 2).map((p) => ({
        id: p.id,
        name: p.name,
        slug: p.slug,
        group_id: p.team_id,
        linked_at: at,
      })),
      history: [
        {
          at,
          action: "create",
          exposure: "internet",
          previous_exposure: null,
          environment: "production",
          previous_environment: null,
        },
      ],
    },
  ];
}

async function load(context: DemoServicesContext): Promise<StoredService[]> {
  const raw = context.storage?.getItem(context.storageKey ?? DEMO_SERVICES_STORAGE_KEY);
  if (raw) {
    try {
      return JSON.parse(raw) as StoredService[];
    } catch {
      // A damaged value is replaced by the example.
    }
  }
  const services = await seed(context);
  save(context, services);
  return services;
}

function save(context: DemoServicesContext, services: StoredService[]): void {
  try {
    context.storage?.setItem(
      context.storageKey ?? DEMO_SERVICES_STORAGE_KEY,
      JSON.stringify(services),
    );
  } catch {
    // Without storage the changes last until the page reloads.
  }
}

function out(service: StoredService) {
  const { projects, history: _history, ...fields } = service;
  return {
    ...fields,
    organization_id: DEMO_SERVICE_ID,
    linked_project_count: projects.length,
  };
}

function page<T>(items: T[], query: URLSearchParams): DemoReply {
  const size = Number(query.get("page_size") ?? 50);
  const number = Number(query.get("page") ?? 1);
  return {
    status: 200,
    body: {
      items: items.slice((number - 1) * size, number * size),
      total: items.length,
      page: number,
      page_size: size,
    },
  };
}

/** The answer to one `/v1/services*` request. */
export async function answerDemoServices(
  method: string,
  pathAndQuery: string,
  body: Record<string, unknown>,
  context: DemoServicesContext,
): Promise<DemoReply> {
  const [path, search = ""] = pathAndQuery.split("?");
  const query = new URLSearchParams(search);
  const [, , , id, sub, projectId] = path.split("/");
  const services = await load(context);
  const stamp = iso(context.now());
  const canWrite = context.actor.isSuperuser;

  if (!id) {
    if (method === "GET") {
      return page(
        [...services].sort((a, b) => a.name.localeCompare(b.name)).map(out),
        query,
      );
    }
    if (method !== "POST") return problem(405, "Method Not Allowed");
    if (!canWrite) return problem(403, "Forbidden");
    const ownerId = String(body.owner_group_id ?? "");
    const name = String(body.name ?? "").trim();
    if (services.some((s) => s.owner_group_id === ownerId && s.name === name)) {
      return problem(409, "Conflict", "service-name-taken");
    }
    const ownerName =
      context.actor.teams.find((t) => t.id === ownerId)?.name ??
      (await context.projects()).find((p) => p.team_id === ownerId)?.team_name ??
      "";
    const created: StoredService = {
      id: newId(),
      owner_group_id: ownerId,
      owner_group_name: ownerName,
      name,
      owner_team: (body.owner_team as string | null) ?? null,
      exposure: (body.exposure as Exposure) ?? "unknown",
      environment: (body.environment as Environment) ?? "unknown",
      data_classification: (body.data_classification as DataClassification) ?? "unknown",
      created_at: stamp,
      updated_at: stamp,
      projects: [],
      history: [],
    };
    created.history.push({
      at: stamp,
      action: "create",
      exposure: created.exposure,
      previous_exposure: null,
      environment: created.environment,
      previous_environment: null,
    });
    services.push(created);
    save(context, services);
    return { status: 201, body: out(created) };
  }

  const service = services.find((s) => s.id === id);
  if (!service) return problem(404, "Service Not Found");

  if (sub === "history" && method === "GET") {
    const entries = [...service.history].reverse().map((entry) => {
      const exposureLowered = lowered(
        entry.previous_exposure,
        entry.exposure,
        "internal",
      );
      const environmentLowered = lowered(
        entry.previous_environment,
        entry.environment,
        "non_production",
      );
      return {
        ...entry,
        actor_user_id: canWrite ? context.actor.id : null,
        exposure_lowered: exposureLowered,
        environment_lowered: environmentLowered,
        lowered: exposureLowered || environmentLowered,
      };
    });
    return page(entries, query);
  }

  if (!sub && method === "GET") {
    return {
      status: 200,
      body: {
        ...out(service),
        projects: [...service.projects].sort((a, b) => a.name.localeCompare(b.name)),
      },
    };
  }
  if (!canWrite) return problem(403, "Forbidden");

  if (!sub && method === "PATCH") {
    const name = body.name === undefined ? service.name : String(body.name).trim();
    if (
      services.some(
        (s) =>
          s.id !== service.id &&
          s.owner_group_id === service.owner_group_id &&
          s.name === name,
      )
    ) {
      return problem(409, "Conflict", "service-name-taken");
    }
    const before = { exposure: service.exposure, environment: service.environment };
    // Only what the screen edits; anything else in the body is ignored.
    const editable = ["owner_team", "exposure", "environment", "data_classification"] as const;
    for (const field of editable) {
      if (body[field] !== undefined) Object.assign(service, { [field]: body[field] });
    }
    Object.assign(service, { name, updated_at: stamp });
    const exposureChanged = before.exposure !== service.exposure;
    const environmentChanged = before.environment !== service.environment;
    if (exposureChanged || environmentChanged) {
      service.history.push({
        at: stamp,
        action: "update",
        exposure: exposureChanged ? service.exposure : null,
        previous_exposure: exposureChanged ? before.exposure : null,
        environment: environmentChanged ? service.environment : null,
        previous_environment: environmentChanged ? before.environment : null,
      });
    }
    save(context, services);
    return { status: 200, body: out(service) };
  }

  if (sub === "projects" && method === "POST") {
    const wanted = String(body.project_id ?? "");
    const project = (await context.projects()).find((p) => p.id === wanted);
    // The demo has one group level, so "the owner group's tree" is the group.
    if (!project || project.team_id !== service.owner_group_id) {
      return problem(404, "Project Not Found");
    }
    if (service.projects.some((p) => p.id === wanted)) {
      return problem(409, "Conflict", "service-project-already-linked");
    }
    const link: Link = {
      id: project.id,
      name: project.name,
      slug: project.slug,
      group_id: project.team_id,
      linked_at: stamp,
    };
    service.projects.push(link);
    save(context, services);
    return { status: 201, body: link };
  }

  if (sub === "projects" && method === "DELETE") {
    const index = service.projects.findIndex((p) => p.id === projectId);
    if (index === -1) return problem(404, "Project Not Found");
    service.projects.splice(index, 1);
    save(context, services);
    return { status: 204 };
  }
  return problem(405, "Method Not Allowed");
}
