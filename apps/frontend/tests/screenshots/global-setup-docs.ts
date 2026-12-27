// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * globalSetup for the documentation screenshots only.
 *
 * Adds, on top of the shared seed, the rows that keep a few pages from showing
 * an empty state or a single line: an API key, approval requests in two states
 * and some more projects. It is separate from `global-setup.ts` because the
 * visual and accessibility configs share that one, and their baselines must not
 * change with the documentation's sample data.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { request, type APIResponse, type FullConfig } from "@playwright/test";

import { DEFAULT_API_URL } from "../_harness/urls";
import globalSetup, { SEED_PATH } from "./global-setup";

// They have never been scanned, so their cells are empty. The names sort after
// the seeded `screenshots-*` projects, which fill the top of the project list.
const EXTRA_PROJECTS = [
  "web-billing-example",
  "web-mobile-example",
  "web-store-example",
];

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_DIR = path.resolve(HERE, "../../../backend");

/**
 * Link the seeded scans the way a scan save does. The shared seed links only
 * scans that hold findings, so a seeded project without any keeps no cutover
 * time and System health counts it as "Not moved".
 */
function linkSeededScans(scanIds: string[]): void {
  const env = {
    ...process.env,
    APP_ENV: process.env.APP_ENV ?? "dev",
    DATABASE_URL:
      process.env.DATABASE_URL ??
      "postgresql+asyncpg://trustedoss:trustedoss@localhost:5432/trustedoss",
    PYTHONPATH: BACKEND_DIR,
  };
  const script = path.join(HERE, "link_seeded_scans.py");
  for (const python of [process.env.PYTHON, "python3.11", "python3"]) {
    if (!python) continue;
    const result = spawnSync(python, [script, ...scanIds], {
      cwd: BACKEND_DIR,
      encoding: "utf8",
      env,
    });
    if (result.error) continue;
    if (result.status !== 0) {
      throw new Error(`screenshot data: link scans failed: ${result.stderr}`);
    }
    return;
  }
  throw new Error("screenshot data: no python interpreter to link scans");
}

async function body<T>(response: APIResponse, step: string): Promise<T> {
  if (!response.ok()) {
    throw new Error(
      `screenshot data: ${step} answered ${response.status()} ${await response.text()}`,
    );
  }
  return (await response.json()) as T;
}

export default async function docsSetup(config: FullConfig): Promise<void> {
  await globalSetup(config);
  const seed = JSON.parse(fs.readFileSync(SEED_PATH, "utf8")) as {
    accessToken: string;
    team_id: string;
    project_ids: string[];
    scan_ids: string[];
  };
  linkSeededScans(seed.scan_ids);
  const api = await request.newContext({
    baseURL: DEFAULT_API_URL,
    extraHTTPHeaders: { Authorization: `Bearer ${seed.accessToken}` },
  });

  for (const name of EXTRA_PROJECTS) {
    await body(
      await api.post("/v1/projects", {
        data: { team_id: seed.team_id, name, slug: name },
      }),
      `create project ${name}`,
    );
  }

  // The response carries the key itself. It is not read, logged or stored.
  const key = await api.post("/v1/api-keys", {
    data: {
      name: "example-ci-runner",
      scope: "team",
      team_id: seed.team_id,
      expires_in_days: 90,
    },
  });
  if (!key.ok()) {
    throw new Error(`screenshot data: create API key answered ${key.status()}`);
  }

  // Approving or rejecting would notify the requester, who is the signed-in
  // user, and change the notification pictures. Both states used here are open
  // ones. The last request made is the first row of the inbox, so it stays
  // pending for the drawer picture.
  const projectId = seed.project_ids[0];
  const components = await body<{ items: { component_id: string }[] }>(
    await api.get(`/v1/projects/${projectId}/components?limit=3`),
    "list components",
  );
  for (const [index, item] of components.items.entries()) {
    const approval = await body<{ id: string; version: number }>(
      await api.post("/v1/approvals", {
        data: { component_id: item.component_id, project_id: projectId },
      }),
      "create approval",
    );
    if (index === 0) {
      await body(
        await api.patch(`/v1/approvals/${approval.id}/transition`, {
          data: { action: "under_review" },
          headers: { "If-Match": String(approval.version) },
        }),
        "start review",
      );
    }
  }

  await api.dispose();
}
