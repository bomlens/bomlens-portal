#!/usr/bin/env node
/**
 * dump_postman_collection: convert the committed OpenAPI spec into a
 * Postman collection for the docs site (C6).
 *
 * Mirrors scripts/dump_openapi.py's contract: a *committed* static artifact
 * (docs-site/static/postman/) regenerated from the OpenAPI snapshot, with a
 * --check mode CI runs to fail a PR whose committed copy has drifted.
 *
 * openapi-to-postmanv2 already turns C7's securitySchemes + per-operation
 * security into correct per-request bearer auth and public-endpoint
 * no-auth, so nothing below re-derives that. What it does NOT produce is
 * anything a person could actually run start-to-finish: generated example
 * values are schema-shaped nonsense ("string", a random email), and nothing
 * carries a project id from one request into the next. postProcess() below
 * fixes exactly those two things, and only for the four-step scenario named
 * in the C6 backlog entry (login -> create project -> trigger scan ->
 * download SBOM); every other endpoint keeps openapi-to-postmanv2's
 * defaults, which are perfectly fine for "show me the shape of this call".
 *
 * Login's example credential (admin@demo.trustedoss.dev / DemoTest2026!) is
 * the project's own published demo login (quickstart.md, live-demo.md,
 * auth-and-profile.md), not a new disclosure, and it only authenticates
 * against a demo/dev instance seeded with scripts/seed_demo.py in the first
 * place (env-guarded there).
 *
 * Usage:
 *   node tools/postman/dump_postman_collection.mjs           # write the collection
 *   node tools/postman/dump_postman_collection.mjs --check   # exit 1 if stale
 *
 * `--spec <file>` and `--output <file>` replace the two committed paths
 * (selftest.mjs uses them).
 */
import crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { assignIds } from "./ids.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const SPEC_PATH = path.join(REPO_ROOT, "docs-site", "static", "openapi.json");
const OUTPUT_PATH = path.join(
  REPO_ROOT,
  "docs-site",
  "static",
  "postman",
  "bomlens-portal.postman_collection.json",
);

// The converter fills ids and sample values with random data. Everything it
// draws comes from Math.random, crypto and the clock, so these are fixed
// before it is loaded: the same spec then gives the same file, which --check
// compares. Sample values come from Math.random, which answers one constant so
// that an operation's samples do not depend on the operations before it. Ids
// are replaced afterwards (ids.mjs).
function fixRandomAndClock(seed, now) {
  let state = seed;
  const next = () => {
    state = (state + 0x6d2b79f5) | 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const fill = (buffer) => {
    for (let i = 0; i < buffer.length; i += 1) buffer[i] = Math.floor(next() * 256);
    return buffer;
  };
  Math.random = () => 0.5;
  crypto.randomFillSync = fill;
  crypto.randomBytes = (size) => fill(Buffer.alloc(size));
  crypto.randomUUID = () => {
    const bytes = fill(Buffer.alloc(16));
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    return bytes.toString("hex").replace(/^(.{8})(.{4})(.{4})(.{4})(.{12})$/, "$1-$2-$3-$4-$5");
  };
  globalThis.Date = class extends Date {
    constructor(...args) {
      super(...(args.length > 0 ? args : [now]));
    }
    static now() {
      return now;
    }
  };
}

fixRandomAndClock(1, Date.UTC(2026, 0, 1));
const { convert } = await import("openapi-to-postmanv2");

const DEFAULT_BASE_URL = "https://trustedoss.example.com";

// (method, path template as Postman renders it with `:name` path params,
// name substring) -> patch function. The name substring guards against a
// path collision (there is only one today) picking the wrong operation.
const SCENARIO_PATCHES = [
  {
    method: "POST",
    urlSuffix: "/auth/login",
    patch(item) {
      item.request.body = {
        mode: "raw",
        options: { raw: { language: "json" } },
        raw: JSON.stringify(
          { email: "admin@demo.trustedoss.dev", password: "DemoTest2026!" },
          null,
          2,
        ),
      };
      item.event = item.event ?? [];
      item.event.push({
        listen: "test",
        script: {
          type: "text/javascript",
          exec: [
            "// Carries the access token into every later request in this",
            "// collection that authenticates with {{bearerToken}}.",
            "const body = pm.response.json();",
            "if (body.access_token) {",
            '    pm.collectionVariables.set("bearerToken", body.access_token);',
            "}",
          ],
        },
      });
    },
  },
  {
    method: "POST",
    urlSuffix: "/v1/projects",
    patch(item) {
      item.request.body = {
        mode: "raw",
        options: { raw: { language: "json" } },
        raw: JSON.stringify(
          {
            team_id: "8f0c1e2a-...your team UUID...",
            name: "checkout-service",
            slug: "checkout-service",
            description: "Storefront checkout service",
            git_url: "https://github.com/acme/checkout-service.git",
          },
          null,
          2,
        ),
      };
      item.event = item.event ?? [];
      item.event.push({
        listen: "test",
        script: {
          type: "text/javascript",
          exec: [
            "// Carries the new project's id into the scan-trigger and",
            "// SBOM-download requests below.",
            "const body = pm.response.json();",
            "if (body.id) {",
            '    pm.collectionVariables.set("projectId", body.id);',
            "}",
          ],
        },
      });
    },
  },
  {
    method: "POST",
    urlSuffix: "/v1/projects/:project_id/scans",
    patch(item) {
      setPathVariable(item, "project_id", "{{projectId}}");
      item.request.body = {
        mode: "raw",
        options: { raw: { language: "json" } },
        raw: JSON.stringify({ kind: "source" }, null, 2),
      };
      item.event = item.event ?? [];
      item.event.push({
        listen: "test",
        script: {
          type: "text/javascript",
          exec: [
            "// Carries the scan id into whatever polls it next (not wired",
            "// to a request here: a scan runs for minutes, not something",
            "// this one-shot chain should block on).",
            "const body = pm.response.json();",
            "if (body.id) {",
            '    pm.collectionVariables.set("scanId", body.id);',
            "}",
          ],
        },
      });
    },
  },
  {
    method: "GET",
    urlSuffix: "/v1/projects/:project_id/sbom",
    patch(item) {
      setPathVariable(item, "project_id", "{{projectId}}");
      const url = item.request.url;
      url.query = url.query ?? [];
      const existing = url.query.find((q) => q.key === "format");
      if (existing) {
        existing.value = "cyclonedx-json";
      } else {
        url.query.push({ key: "format", value: "cyclonedx-json" });
      }
      url.raw = buildRawUrl(url);
    },
  },
];

function urlSuffixOf(item) {
  const url = item.request?.url;
  if (!url) return null;
  const pathParts = (url.path ?? []).join("/");
  return "/" + pathParts;
}

function setPathVariable(item, key, value) {
  const variables = item.request.url.variable ?? [];
  const existing = variables.find((v) => v.key === key);
  if (existing) existing.value = value;
  item.request.url.variable = variables;
}

function buildRawUrl(url) {
  const host = (url.host ?? []).join(".");
  const p = (url.path ?? []).join("/");
  const query = (url.query ?? [])
    .map((q) => `${q.key}=${q.value}`)
    .join("&");
  return `{{baseUrl}}/${p}${query ? "?" + query : ""}`;
}

function walk(items, fn) {
  for (const item of items) {
    if (item.item) {
      walk(item.item, fn);
    } else {
      fn(item);
    }
  }
}

function postProcess(collection) {
  collection.info.description =
    "BomLens Portal REST API. Run 'Login', then 'Create a project', then 'Trigger a " +
    "scan', then 'Export SBOM' in order: each carries its result into the " +
    "next via collection variables (bearerToken / projectId / scanId). " +
    "Every other request in this collection needs the same bearerToken " +
    "(set it directly, or run Login first) and its own path/query values.";

  collection.variable = [
    {
      key: "baseUrl",
      value: DEFAULT_BASE_URL,
      type: "string",
      description: "Your BomLens Portal deployment's base URL, no trailing slash.",
    },
    {
      key: "bearerToken",
      value: "",
      type: "string",
      description:
        "A JWT access token (run 'Login' to fill this in). A tos_... API key works only on the requests that accept one.",
    },
    { key: "projectId", value: "", type: "string" },
    { key: "scanId", value: "", type: "string" },
  ];

  const remaining = new Set(SCENARIO_PATCHES.map((_, i) => i));
  walk(collection.item, (item) => {
    const suffix = urlSuffixOf(item);
    if (!suffix) return;
    for (const i of remaining) {
      const target = SCENARIO_PATCHES[i];
      if (item.request.method === target.method && suffix === target.urlSuffix) {
        target.patch(item);
        remaining.delete(i);
        return;
      }
    }
  });
  if (remaining.size > 0) {
    const missed = [...remaining].map(
      (i) => `${SCENARIO_PATCHES[i].method} ${SCENARIO_PATCHES[i].urlSuffix}`,
    );
    throw new Error(
      "dump_postman_collection: scenario request(s) not found in the " +
        `generated collection (renamed or removed?): ${missed.join(", ")}`,
    );
  }

  return collection;
}

function argumentAfter(flag, fallback) {
  const at = process.argv.indexOf(flag);
  return at === -1 ? fallback : process.argv[at + 1];
}

// An operation that names a tag twice (the admin routes do) would be listed
// twice in that folder, as two entries nothing tells apart.
function readSpec(specPath) {
  const spec = JSON.parse(fs.readFileSync(specPath, "utf8"));
  for (const operations of Object.values(spec.paths)) {
    for (const operation of Object.values(operations)) {
      if (operation.tags) operation.tags = [...new Set(operation.tags)];
    }
  }
  return JSON.stringify(spec);
}

function buildCollection(specPath) {
  const spec = readSpec(specPath);
  return new Promise((resolve, reject) => {
    convert(
      { type: "string", data: spec },
      {
        folderStrategy: "Tags",
        requestParametersResolution: "Example",
        includeAuthInfoInExample: false,
        // By default the converter cuts how deep every sample goes once the
        // document passes a size, so an addition in one place rewrote samples
        // everywhere else.
        optimizeConversion: false,
      },
      (err, result) => {
        if (err) return reject(err);
        if (!result.result) return reject(new Error(result.reason));
        resolve(result.output[0].data);
      },
    );
  });
}

function serialize(collection) {
  return JSON.stringify(collection, null, 2) + "\n";
}

async function main() {
  const check = process.argv.includes("--check");
  const specPath = argumentAfter("--spec", SPEC_PATH);
  const outputPath = argumentAfter("--output", OUTPUT_PATH);
  const collection = assignIds(postProcess(await buildCollection(specPath)));
  const text = serialize(collection);

  if (check) {
    if (!fs.existsSync(outputPath)) {
      console.error(
        `Postman collection missing: ${outputPath}\n` +
          "Generate it with: node tools/postman/dump_postman_collection.mjs",
      );
      process.exit(1);
    }
    const committed = fs.readFileSync(outputPath, "utf8");
    if (committed !== text) {
      console.error(
        "Postman collection drift: the committed " +
          "docs-site/static/postman/bomlens-portal.postman_collection.json does not " +
          "match the current OpenAPI spec. Regenerate and commit:\n" +
          "    node tools/postman/dump_postman_collection.mjs",
      );
      process.exit(1);
    }
    console.log(`Postman collection is up to date: ${outputPath}`);
    return;
  }

  fs.mkdirSync(path.dirname(outputPath), { recursive: true });
  fs.writeFileSync(outputPath, text);
  console.log(`Wrote ${outputPath} (${text.length} bytes)`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
