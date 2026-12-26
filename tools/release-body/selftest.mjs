#!/usr/bin/env node
/**
 * release-body self-test: the conversion on small texts, then on every release
 * note of the repository, whose links must name pages and anchors that exist.
 * Run it with `node tools/release-body/selftest.mjs`.
 */
import { spawnSync } from "node:child_process";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { joinLines, pagePath, render, renderFile, siteAddress } from "./render.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DOCS = path.resolve(HERE, "../../docs-site/docs");
let failures = 0;

function check(name, actual, expected) {
  if (JSON.stringify(actual) === JSON.stringify(expected)) return;
  failures += 1;
  console.error(`FAIL ${name}\n  expected ${JSON.stringify(expected)}\n  actual   ${JSON.stringify(actual)}`);
}

const PAGES = {
  "release-notes/v1.md": "---\nid: v1-0\n---\nold",
  "guide/upgrade.md": "text",
  "guide/index.md": "---\nid: overview\n---\n",
  "start.md": '---\nid: start\nslug: "/begin"\n---\n',
};
const body = (text) => render(text, "release-notes/v2.md", "https://x.test/site", (p) => PAGES[p] ?? null);

check("address", siteAddress('  url: "https://x.test",\n  baseUrl: "/site/",\n'), "https://x.test/site");
check("page by id", pagePath("release-notes/v1.md", PAGES["release-notes/v1.md"]), "/docs/release-notes/v1-0");
check("page by file name", pagePath("guide/upgrade.md", "text"), "/docs/guide/upgrade");
check("index page", pagePath("guide/index.md", PAGES["guide/index.md"]), "/docs/guide");
check("page by slug", pagePath("start.md", PAGES["start.md"]), "/docs/begin");

check("front matter", body("---\nid: v2\n---\n\n# T\n"), "# T\n");
check(
  "links",
  body("[a\nb](../guide/upgrade.md#x) [`c`](./v1.md) [d](../start.md)"),
  "[a b](https://x.test/site/docs/guide/upgrade#x) [`c`](https://x.test/site/docs/release-notes/v1-0) [d](https://x.test/site/docs/begin)",
);
check("link to its own page", body("---\nid: v2-0\n---\n[a](#new)"), "[a](https://x.test/site/docs/release-notes/v2-0#new)");
check("reference link", body("[a]: ../guide/upgrade.md\n"), "[a]: https://x.test/site/docs/guide/upgrade\n");
check("site path", body("[a](/docs/begin)"), "[a](https://x.test/site/docs/begin)");
check("full address", body("[a](https://y.test/z.md#q)"), "[a](https://y.test/z.md#q)");
check("heading id", body("## New `x` {#new}\n\nkeep {#this}"), "## New `x`\n\nkeep {#this}");
check("box with a title", body(":::caution[Read [this](./v1.md)]\n\ntext\n\n:::\nend"),
  "**Read [this](https://x.test/site/docs/release-notes/v1-0)**\n\n\ntext\n\nend");
check("box with a bare title", body(":::caution Counts drop\ntext\n:::\n"), "**Counts drop**\n\ntext\n");
check("box without a title", body(":::note\ntext\n:::\n"), "**Note**\n\ntext\n");
const code = "````md\n```\n:::note\n## A {#a}\n[a](./none.md)\n````";
for (const [name, text, joined] of [
  ["paragraph", "a\nb `c\nd`\n\ne\nf", "a b `c d`\n\ne f"],
  ["list items", "- a\n  b\n- c\n  d\n\n  e\n  f\n1. g\n   h", "- a b\n- c d\n\n  e f\n1. g h"],
  ["nested list", "- a\n  b\n    - c\n      d", "- a b\n    - c d"],
  ["quote", "> a\n> b\n>\n> c\nd", "> a b\n>\n> c d"],
  ["address at the start of a line", "see\n<https://y.test>", "see <https://y.test>"],
  ["heading", "# A\nb\nc\n## D\ne", "# A\nb c\n## D\ne"],
  ["underlined heading and rule", "A\n---\nb\n\n***\nc", "A\n---\nb\n\n***\nc"],
  ["table", "a\n| x |\n|---|\n| y |", "a\n| x |\n|---|\n| y |"],
  ["comment", "a\n<!-- b\nc\nd -->\ne\nf", "a\n<!-- b\nc\nd -->\ne f"],
  ["HTML block", "<details>\n<summary>a</summary>\n\nb\nc", "<details>\n<summary>a</summary>\n\nb c"],
  ["break that is meant", "a  \nb\\\nc<br>\nd", "a  \nb\\\nc<br>\nd"],
  ["link definitions", "[a]: x\n[b]: y", "[a]: x\n[b]: y"],
  ["indented code", "a\n\n    b\n    c\n\nd", "a\n\n    b\n    c\n\nd"],
]) {
  check(`joined lines: ${name}`, joinLines(text), joined);
}
check("fenced code", body(`${code}\n\`[a](./none.md)\``), `${code}\n\`[a](./none.md)\``);
for (const link of ["[a](./none.md)", "[a](../../outside.md)", "[a]: ./none.md"]) {
  let said = "";
  try {
    body(link);
  } catch (error) {
    said = error.message;
  }
  check(`no such page: ${link}`, said.includes("names no page of the docs"), true);
}

// Every note of the repository.
const site = siteAddress(fs.readFileSync(path.join(DOCS, "../docusaurus.config.ts"), "utf8"));
const pages = new Map();
for (const entry of fs.readdirSync(DOCS, { recursive: true })) {
  const file = entry.split(path.sep).join("/");
  if (!/\.mdx?$/.test(file)) continue;
  const source = fs.readFileSync(path.join(DOCS, file), "utf8");
  pages.set(site + pagePath(file, source), source);
}
const slug = (heading) =>
  heading.replace(/\[([^\]]*)\]\([^)]*\)/g, "$1").toLowerCase().replace(/[^\p{L}\p{N}\p{M}_\- ]/gu, "").trim().replace(/ /g, "-");
const anchors = (source) =>
  new Set([
    ...[...source.matchAll(/\{#([^}]+)\}/g)].map((m) => m[1]),
    ...[...source.matchAll(/^#{2,6} (.+)$/gm)].map((m) => slug(m[1])),
    ...[...source.matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]),
  ]);
let links = 0;
for (const name of fs.readdirSync(path.join(DOCS, "release-notes"))) {
  const out = renderFile(path.join(DOCS, "release-notes", name));
  const prose = out.replace(/^\s*(`{3,}|~{3,})[\s\S]*?^\s*\1/gm, "").replace(/`[^`]*`/g, "");
  check(`${name}: nothing of the site's syntax is left`, prose.match(/^\s*:::.*|\{#[^}]*\}|\]\((?!https?:|mailto:)[^)]*/gm), null);
  for (const [, page, anchor] of out.matchAll(/\]\(([^)#\s]+)(?:#([^)\s]+))?/g)) {
    if (!page.startsWith(`${site}/docs`)) continue;
    links += 1;
    check(`${name}: ${page} is a page`, pages.has(page), true);
    if (anchor && pages.has(page)) {
      check(`${name}: ${page}#${anchor} is there`, anchors(pages.get(page)).has(anchor), true);
    }
  }
}
check("the notes have links to check", links > 20, true);

const run = (file) => spawnSync(process.execPath, [path.join(HERE, "render.mjs"), file], { encoding: "utf8" });
const missing = run(path.join(DOCS, "release-notes/none.md"));
check("a note that cannot be read fails and prints no body", [missing.status, missing.stdout], [1, ""]);
check("the command prints the body", run(path.join(DOCS, "release-notes/v0.31.0.md")).stdout.startsWith("# v0.31.0"), true);

if (failures) {
  console.error(`release-body self-test: ${failures} failure(s)`);
  process.exit(1);
}
console.log(`release-body self-test OK (${links} links in the release notes)`);
