// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Run with `npm test`. jiti is what Docusaurus itself loads the plugins with.

import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { after, test } from "node:test";
import { checkBuild } from "../scripts/check-build.mjs";

const require = createRequire(import.meta.url);
const load = require("jiti")(fileURLToPath(import.meta.url), { interopDefault: false });
const { default: nulPlugin, assertNoNulCharacters } = load("./nul-characters.ts");
const { FORWARDS, forwardPage } = load("./redirects.ts");

const dir = fs.mkdtempSync(path.join(os.tmpdir(), "docs-plugins-"));
after(() => fs.rmSync(dir, { recursive: true }));

test("NUL characters go from every HTML file and nothing else changes", async () => {
  const nested = path.join(dir, "docs", "a.html");
  const clean = path.join(dir, "clean.html");
  const other = path.join(dir, "data.bin");
  fs.mkdirSync(path.dirname(nested));
  fs.writeFileSync(nested, '<h3 id="\0증상-5">온콜 런\0북</h3>\0\0');
  fs.writeFileSync(clean, "<p>런북</p>");
  fs.writeFileSync(other, "a\0b");
  assert.throws(() => assertNoNulCharacters(dir), /1 file\(s\).*a\.html/);

  await nulPlugin().postBuild({ outDir: dir });

  assert.equal(fs.readFileSync(nested, "utf8"), '<h3 id="증상-5">온콜 런북</h3>');
  assert.equal(fs.readFileSync(clean, "utf8"), "<p>런북</p>");
  assert.equal(fs.readFileSync(other, "utf8"), "a\0b");
});

test("the files are clean before postBuild gives up control", () => {
  // The search index is built by a postBuild that starts right after this one.
  const file = path.join(dir, "order.html");
  fs.writeFileSync(file, "런\0북");
  void nulPlugin().postBuild({ outDir: dir });
  assert.equal(fs.readFileSync(file, "utf8"), "런북");
});

test("a moved page forwards to a fixed address and keeps only the hash", () => {
  const page = (head) => `<html><head>${head}</head></html>`;
  const link = (href) => `<link data-rh="true" rel="canonical" href="${href}">`;
  const to = ["/base/docs/new", "https://example.com/base/docs/new"];
  const html = forwardPage(page(`<title>x</title>${link("https://example.com/base/docs/old")}`), ...to);
  assert.match(html, /<head><script>location\.replace\("\/base\/docs\/new" \+ location\.hash\);<\/script><title>/);
  assert.ok(html.includes(link(to[1])) && !html.includes("docs/old"));
  assert.throws(() => forwardPage("<html></html>", ...to), /no <head>/);
  assert.throws(() => forwardPage(page("<title>x</title>"), ...to), /no canonical/);
  for (const target of Object.values(FORWARDS)) assert.match(target, /^docs\/[a-z/-]+$/);
});

test("the check of a finished build finds what the build let through", () => {
  const build = path.join(dir, "build");
  fs.mkdirSync(path.join(build, "ko", "reference"), { recursive: true });
  assert.match(checkBuild(build)[0], /no HTML file/);
  const twice = '<h3 id="증상-5">a</h3><span id="증상-5"></span>';
  fs.writeFileSync(path.join(build, "ok.html"), `<p id="a">x</p><script>'${twice}'</script>`);
  fs.writeFileSync(path.join(build, "ko", "reference", "api.html"), twice);
  assert.deepEqual(checkBuild(build), []);
  fs.writeFileSync(path.join(build, "ko", "twice.html"), twice);
  fs.writeFileSync(path.join(build, "nul.html"), "런\0북");
  const problems = checkBuild(build).join("\n");
  assert.match(problems, /twice\.html: id "증상-5" occurs 2 times/);
  assert.match(problems, /nul\.html: NUL character/);
  assert.equal(checkBuild(build).length, 2);
});

test("a ** that shows as text in the body is found, one inside code is not", () => {
  const build = path.join(dir, "stars");
  fs.mkdirSync(build);
  fs.writeFileSync(
    path.join(build, "ok.html"),
    "<article><p>a <strong>b</strong></p><pre>x ** y</pre><code>2 ** 3</code></article><script>'**'</script>",
  );
  assert.deepEqual(checkBuild(build), []);
  fs.writeFileSync(path.join(build, "bad.html"), "<article><p>**지원 종료(EOL)**를 표시</p></article>");
  const problems = checkBuild(build);
  assert.equal(problems.length, 1);
  assert.match(problems[0], /bad\.html: "\*\*" shows as text near ".*\*\*를/);
});
