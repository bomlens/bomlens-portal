#!/usr/bin/env node
// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * A change to one operation must change only that operation's part of the
 * collection. Generates it from variants of the committed OpenAPI document and
 * compares.
 *
 *   node tools/postman/selftest.mjs
 */
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { assignIds, COLLECTION_ID } from "./ids.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const script = path.join(here, "dump_postman_collection.mjs");
const spec = JSON.parse(
  fs.readFileSync(path.join(here, "..", "..", "docs-site", "static", "openapi.json"), "utf8"),
);
const work = fs.mkdtempSync(path.join(os.tmpdir(), "postman-selftest-"));

function generate(name, document) {
  const input = path.join(work, `${name}.openapi.json`);
  const output = path.join(work, `${name}.collection.json`);
  fs.writeFileSync(input, JSON.stringify(document));
  execFileSync(process.execPath, [script, "--spec", input, "--output", output]);
  return fs.readFileSync(output, "utf8");
}

const requestPath = (entry) => "/" + (entry.request.url.path ?? []).join("/");

/** The collection without the requests for `target`, or folders that leaves empty. */
function without(text, target) {
  const prune = (items) =>
    items
      .map((entry) => (entry.item ? { ...entry, item: prune(entry.item) } : entry))
      .filter((entry) => (entry.item ? entry.item.length > 0 : requestPath(entry) !== target));
  const collection = JSON.parse(text);
  collection.item = prune(collection.item);
  return JSON.stringify(collection, null, 2) + "\n";
}

function idsOf(items) {
  return items.flatMap((entry) => [
    entry.id,
    ...(entry.item ? idsOf(entry.item) : (entry.response ?? []).map((r) => r.id)),
  ]);
}

const base = generate("base", spec);
assert.equal(generate("again", spec), base, "two runs over one document differ");

// An operation with sample values, put ahead of every other one in the same
// folder as the first.
const [first] = Object.values(spec.paths);
const [operation] = Object.values(first);
const schema = {
  type: "object",
  properties: {
    id: { type: "string", format: "uuid" },
    email: { type: "string", format: "email" },
    count: { type: "integer" },
    at: { type: "string", format: "date-time" },
  },
};
const content = { "application/json": { schema } };
const probe = {
  post: {
    tags: operation.tags,
    summary: "Selftest probe",
    requestBody: { content },
    responses: { 200: { description: "ok", content } },
  },
};
const added = generate("added", { ...spec, paths: { "/selftest-probe": probe, ...spec.paths } });
assert.ok(added.includes("Selftest probe"), "the probe did not reach the collection");
assert.equal(without(added, "/selftest-probe"), base, "adding a path changed other entries");

const [dropped] = Object.keys(spec.paths).filter((p) => !p.startsWith("/auth/"));
const paths = { ...spec.paths };
delete paths[dropped];
const removed = generate("removed", { ...spec, paths });
const droppedInPostman = dropped.replace(/\{([^}]+)\}/g, ":$1");
assert.notEqual(removed, base, "removing a path changed nothing");
assert.equal(removed, without(base, droppedInPostman), "removing a path changed other entries");

// Enough operations and references to pass the sizes at which the converter,
// left to its defaults, cuts how deep every sample goes (more than 1500
// references is the last step short of a very large file).
const wide = {
  type: "object",
  properties: Object.fromEntries(
    Array.from({ length: 40 }, (_, i) => [`p${i}`, { $ref: "#/components/schemas/SelftestLeaf" }]),
  ),
};
const wideContent = { "application/json": { schema: wide } };
const many = Object.fromEntries(
  Array.from({ length: 40 }, (_, i) => [
    `/selftest-large-${i}`,
    {
      get: {
        tags: ["selftest"],
        summary: `Selftest large ${i}`,
        responses: { 200: { description: "ok", content: wideContent } },
      },
    },
  ]),
);
const grown = generate("grown", {
  ...spec,
  paths: { ...spec.paths, ...many },
  components: {
    ...spec.components,
    schemas: { ...spec.components.schemas, SelftestLeaf: schema },
  },
});
assert.ok(grown.includes("Selftest large 39"), "the large paths did not reach the collection");
const grownWithout = Object.keys(many).reduce((text, p) => without(text, p), grown);
assert.ok(grownWithout === base, "a larger document changed other entries");

const collection = JSON.parse(base);
const ids = idsOf(collection.item);
assert.ok(ids.every(Boolean), "an entry has no id");
assert.equal(new Set(ids).size, ids.length, "two entries share an id");
assert.equal(collection.info._postman_id, COLLECTION_ID);
assert.equal(collection.info.name, "BomLens Portal API");

const twin = { name: "Same", request: { method: "GET", url: { path: ["same"] } } };
assert.throws(
  () => assignIds({ info: {}, item: [twin, structuredClone(twin)] }),
  /two entries have the id/,
);

fs.rmSync(work, { recursive: true, force: true });
console.log(`postman selftest: ${ids.length} ids, all checks passed`);
