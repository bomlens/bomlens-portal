#!/usr/bin/env node
/**
 * docs-uat selftest: asserts the extractor's own logic, in particular the
 * waiver census added for E3 (testing-hardening-plan-2026-08.md, section 2).
 * Pure functions only, so this needs no dev stack and no repository checkout
 * in any particular condition. Run it with `node tools/docs-uat/selftest.mjs`.
 *
 * Same shape as tools/em-dash/selftest.mjs and tools/license-header/selftest.mjs.
 */
import { strict as assert } from "node:assert";

import { effectiveExpect, expectError, judgeSqlOutput } from "./expect.mjs";
import { buildManifest, lint, summarize, waiverCensus } from "./extract.mjs";

let passed = 0;

function check(name, fn) {
  try {
    fn();
    passed += 1;
    console.log(`ok   ${name}`);
  } catch (err) {
    console.error(`FAIL ${name}\n     ${err.message}`);
    process.exitCode = 1;
  }
}

/** Build a minimal fake manifest; waiverCensus only reads `.steps`. */
function fakeManifest(steps) {
  return { docs: [], steps };
}

// --- waiverCensus on synthetic input -----------------------------------------

check("counts zero waivers on an all-executed manifest", () => {
  const m = fakeManifest([
    { id: "a", waiver: undefined },
    { id: "b", waiver: undefined },
  ]);
  assert.deepEqual(waiverCensus(m), { total: 2, waived: 0, byReason: {} });
});

check("counts a single waiver reason", () => {
  const m = fakeManifest([
    { id: "a", waiver: "needs-live-cluster" },
    { id: "b", waiver: undefined },
  ]);
  assert.deepEqual(waiverCensus(m), {
    total: 2,
    waived: 1,
    byReason: { "needs-live-cluster": 1 },
  });
});

check("groups repeated reasons and leaves unseen reasons out entirely", () => {
  const m = fakeManifest([
    { id: "a", waiver: "env-config-snippet-not-a-command" },
    { id: "b", waiver: "env-config-snippet-not-a-command" },
    { id: "c", waiver: "needs-live-cluster" },
    { id: "d", waiver: undefined },
  ]);
  const census = waiverCensus(m);
  assert.equal(census.total, 4);
  assert.equal(census.waived, 3);
  assert.deepEqual(census.byReason, {
    "env-config-snippet-not-a-command": 2,
    "needs-live-cluster": 1,
  });
  // Every waived step lands in exactly one reason bucket, so the sum of the
  // per-reason counts always reconciles with the waived total.
  const reasonSum = Object.values(census.byReason).reduce((a, b) => a + b, 0);
  assert.equal(reasonSum, census.waived);
});

check("treats an empty-string waiver as unwaived (falsy, no reason to tally)", () => {
  const m = fakeManifest([{ id: "a", waiver: "" }]);
  assert.deepEqual(waiverCensus(m), { total: 1, waived: 0, byReason: {} });
});

check("does not invent reasons that never appear in the input", () => {
  const m = fakeManifest([{ id: "a", waiver: "brand-new-reason-nobody-declared" }]);
  assert.deepEqual(waiverCensus(m).byReason, { "brand-new-reason-nobody-declared": 1 });
});

// --- summarize() carries the census alongside the existing tier/kind tally --

check("summarize() embeds waiverCensus without disturbing byTier/byKind", () => {
  const m = fakeManifest([
    { id: "a", tier: "gate", kind: "shell", waiver: undefined },
    { id: "b", tier: "gate", kind: "shell", waiver: "needs-live-cluster" },
  ]);
  const sum = summarize(m);
  assert.deepEqual(sum.byTier, { gate: 2 });
  assert.deepEqual(sum.byKind, { shell: 2 });
  assert.deepEqual(sum.waivers, {
    total: 2,
    waived: 1,
    byReason: { "needs-live-cluster": 1 },
  });
});

// --- integration: the real docs tree reconciles internally -------------------
// Not a fixed-count assertion (the plan doc's "~87 of ~250" is a snapshot the
// count is expected to move as doc-writer clears waivers), but the invariants
// that would break if the census logic double-counted or dropped a step must
// hold no matter how many docs are currently enrolled.

check("real manifest: waived count never exceeds total steps", () => {
  const manifest = buildManifest();
  const census = waiverCensus(manifest);
  assert.ok(census.total >= census.waived, "waived cannot exceed total");
  assert.equal(census.total, manifest.steps.length);
});

check("real manifest: byReason sums back to the waived total", () => {
  const manifest = buildManifest();
  const census = waiverCensus(manifest);
  const reasonSum = Object.values(census.byReason).reduce((a, b) => a + b, 0);
  assert.equal(reasonSum, census.waived);
});

check("real manifest: every waived step actually carries waiver= (no false positives)", () => {
  const manifest = buildManifest();
  const waivedIds = new Set(manifest.steps.filter((s) => s.waiver).map((s) => s.id));
  const census = waiverCensus(manifest);
  assert.equal(waivedIds.size, census.waived);
});

// --- expect grammar: an unrecognised value never passes -----------------------

check("sql: a value the grammar does not know fails instead of passing", () => {
  for (const bad of ["rows:>>1", "row:>0", "rows:", "rows:>0 ", "exit:0", "match:/x/", "okay"]) {
    assert.equal(judgeSqlOutput(bad, "5\n").ok, false, `expect=${bad}`);
    assert.ok(expectError("sql", bad), `lint must reject expect=${bad}`);
  }
});

check("sql: the documented forms keep working", () => {
  assert.equal(judgeSqlOutput("rows:>0", "3").ok, true);
  assert.equal(judgeSqlOutput("rows:>0", "0").ok, false);
  assert.equal(judgeSqlOutput("rows:>=1", "1").ok, true);
  assert.equal(judgeSqlOutput("rows:1", "2").ok, false);
  assert.equal(judgeSqlOutput("rows:0", "0").ok, true);
  assert.equal(judgeSqlOutput("rows:0", "").ok, true);
  assert.equal(judgeSqlOutput("ok", "anything").ok, true);
  assert.equal(judgeSqlOutput(undefined, "2").ok, true);
  assert.equal(judgeSqlOutput(undefined, "0").ok, false);
});

check("sql: a first line that is not a number fails, whatever the operator", () => {
  const uuid = "9db22dff-5bdc-4043-951c-de2ff633e4c4";
  assert.equal(judgeSqlOutput("rows:>0", uuid).ok, false);
  assert.equal(judgeSqlOutput("rows:0", uuid).ok, false);
  assert.match(judgeSqlOutput("rows:0", uuid).detail, /not a number/);
});

check("shell and api: expect values of another kind are rejected", () => {
  assert.ok(expectError("shell", "status:200"));
  assert.ok(expectError("shell", "match:/x/"));
  assert.ok(expectError("api", "exit:0"));
  assert.ok(expectError("api", "rows:>0"));
  assert.equal(expectError("shell", "exit:2"), null);
  assert.equal(expectError("api", "status:404"), null);
  assert.equal(effectiveExpect("shell", undefined), "exit:0");
  assert.equal(effectiveExpect("api", undefined), "status:200");
});

check("ui, manual and lint kinds do not read expect, so lint rejects one", () => {
  for (const kind of ["ui", "manual", "lint"]) assert.ok(expectError(kind, "exit:0"), kind);
  assert.equal(expectError("ui", undefined), null);
});

check("lint reports a step whose expect the runner would not recognise", () => {
  const step = (over) => ({ id: "x-step", doc: "d.md", line: 1, tier: "gate", ctx: "postgres", ...over });
  const run = (s) => lint({ docs: [], steps: [s] }).errors.filter((e) => e.includes("expect"));
  assert.equal(run(step({ kind: "sql", expect: "rows:>0" })).length, 0);
  assert.equal(run(step({ kind: "sql", expect: "rows:>>0" })).length, 1);
  assert.equal(run(step({ kind: "api", url: "/x", expect: "rows:>0" })).length, 1);
  assert.equal(run(step({ kind: "ui", harness: "login", expect: "ok" })).length, 1);
});

console.log(
  process.exitCode ? `\ndocs-uat selftest: FAILED` : `\ndocs-uat selftest: OK (${passed} check(s))`,
);
