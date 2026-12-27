// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Static checks on the documentation sources (`npm run check-docs`, and part of
// `npm test`, which the docs-build job runs):
//
//   paths        repository paths, pytest node ids, `python -m`, `celery -A`,
//                `make` and `npm run` targets written in the docs and in
//                CONTRIBUTING.md exist. Release notes describe their own
//                release and are not read.
//   sidebar      sidebars.ts lists the same pages as docs/, apart from the old
//                addresses listed in plugins/redirects.ts, and every category has a
//                Korean label.
//   frontmatter  every page has title, description and sidebar_label, and the
//                Korean value is not the English one.
//
// Exceptions, each with its reason, are in check-docs-allow.json.

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

// Both come with Docusaurus.
const require = createRequire(import.meta.url);
const matter = require("gray-matter");
const jiti = require("jiti")(fileURLToPath(import.meta.url), { interopDefault: false });

const DOCS = "docs-site/docs";
const KO = "docs-site/i18n/ko/docusaurus-plugin-content-docs/current";
const KO_LABELS = "docs-site/i18n/ko/docusaurus-plugin-content-docs/current.json";
const PAGE = /\.mdx?$/;
// A release note is labelled with its number in both languages.
const VERSION = /^v?\d+(\.\d+)+$/;
// Where a command in a page may be run from.
const BASES = ["", "apps/backend/", "apps/frontend/", "docs-site/"];
const TOP = "(?:apps|scripts|tools|charts|docs-site|\\.github)";

function walk(dir) {
  if (!fs.existsSync(dir)) return [];
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const full = path.join(dir, entry.name);
    return entry.isDirectory() ? walk(full) : [full];
  });
}

/** Page paths below `dir`, with forward slashes. */
function pages(root, dir) {
  const base = path.join(root, dir);
  return walk(base)
    .filter((file) => PAGE.test(file))
    .map((file) => path.relative(base, file).split(path.sep).join("/"))
    .sort();
}

const read = (root, file) => fs.readFileSync(path.join(root, file), "utf8");

export function trackedFiles(root) {
  return execFileSync("git", ["ls-files", "-z"], { cwd: root, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 })
    .split("\0")
    .filter(Boolean);
}

/** The code in a page: fenced lines and inline spans, each with its line number. */
export function codeSegments(text) {
  const segments = [];
  let fence = null;
  let prose = [];
  const flush = () => {
    // A span may run over a line break inside one paragraph.
    const joined = prose.map((entry) => entry.text).join("\n");
    for (const match of joined.matchAll(/(`+)((?:(?!\n[ \t]*\n)[\s\S])+?)\1/g)) {
      const line = prose[0].line + joined.slice(0, match.index).split("\n").length - 1;
      segments.push({ line, text: match[2].replace(/\n/g, " ").trim() });
    }
    prose = [];
  };
  text.split("\n").forEach((line, index) => {
    const marker = line.match(/^\s*(`{3,}|~{3,})/)?.[1];
    if (fence) {
      if (marker && marker[0] === fence[0] && marker.length >= fence.length) fence = null;
      else segments.push({ line: index + 1, text: line });
    } else if (marker) {
      flush();
      fence = marker;
    } else {
      prose.push({ line: index + 1, text: line });
    }
  });
  flush();
  return segments;
}

function repository(files) {
  const set = new Set(files);
  const dirs = new Set();
  for (const file of files) {
    for (let dir = path.posix.dirname(file); dir !== "."; dir = path.posix.dirname(dir)) dirs.add(dir);
  }
  const has = (name) => set.has(name) || dirs.has(name.replace(/\/+$/, ""));
  return {
    has,
    find: (name) => BASES.map((base) => base + name).find(has),
    matching: (pattern) => [...set, ...dirs].some((name) => pattern.test(name)),
  };
}

// `*`, `<name>`, `{en,ko}` and `...` stand for something the reader fills in.
function pathExists(repo, written) {
  const name = written.replace(/[.,:;]+$/, "").replace(/\/+$/, "");
  if (!/[*<{]|\.\.\./.test(name)) return Boolean(repo.find(name));
  const source = name
    .split(/(\*\*|\*|<[^>]*>|\{[^}]*\}|\.\.\.)/)
    .map((part, i) => (i % 2 === 0 ? part.replace(/[.+?^$()|[\]\\]/g, "\\$&") : part === "*" || part[0] === "<" ? "[^/]+" : ".*"))
    .join("");
  return BASES.some((base) => repo.matching(new RegExp(`^${base.replace(/\./g, "\\.")}${source}$`)));
}

/** Every reference in one line of code that does not resolve: [key, message]. */
function badReferences(line, repo, targets) {
  const bad = [];
  const report = (key, what) => bad.push([key, `${what} \`${key}\``]);

  const paths = new RegExp(`(?<![\\w./$-])(?:\\./)?(${TOP}/(?:[\\w.*{},/-]|<[\\w .-]*>)*)`, "g");
  for (const [, name] of line.matchAll(paths)) {
    const clean = name.replace(/[.,]+$/, "");
    if (!pathExists(repo, clean)) report(clean, "no such path");
  }

  for (const [, file, ...rest] of line.matchAll(/([\w./-]+\.py)((?:::[\w[\]-]+)+)/g)) {
    const found = repo.find(file);
    const id = `${file}${rest.join("")}`;
    if (!found) report(id, "no such test file");
    else {
      const source = targets.read(found);
      for (const part of rest.join("").split("::").filter(Boolean)) {
        const name = part.replace(/\[.*$/, "");
        if (!new RegExp(`^\\s*(?:async def|def|class) ${name}\\b`, "m").test(source)) report(id, "no such test");
      }
    }
  }

  if (/(^|[\s;&|])pytest\s/.test(line)) {
    for (const [, name] of line.matchAll(/\s((?:\.\/)?tests\/[\w./-]*)(?![\w./:-])/g)) {
      const clean = name.replace(/^\.\//, "");
      if (!repo.find(clean.replace(/\/+$/, ""))) report(clean, "no such test path");
    }
  }

  for (const [, name] of line.matchAll(/(?:\bpython3?\s+-m|\bcelery\s+(?:-A|--app[= ]))\s*([A-Za-z_][\w.]*)/g)) {
    const file = name.replace(/\./g, "/");
    if (!repo.find(`${file}.py`) && !repo.find(`${file}/__init__.py`)) report(name, "no such module");
  }

  for (const [, name] of line.matchAll(/(?:^\s*(?:\$\s+)?|[;&|]\s*)make\s+([A-Za-z][\w.-]*)/g)) {
    if (!targets.make.has(name)) report(name, "no such make target");
  }

  for (const [, name] of line.matchAll(/\bnpm run\s+([A-Za-z][\w:.-]*)/g)) {
    if (!targets.npm.has(name.replace(/\.$/, ""))) report(name, "no such npm script");
  }
  return bad;
}

export function checkPaths(root, { files = trackedFiles(root), allow = {} } = {}) {
  const repo = repository(files);
  const targets = {
    read: (file) => read(root, file),
    make: new Set(
      files.includes("Makefile") ? [...read(root, "Makefile").matchAll(/^([A-Za-z][\w.-]*):/gm)].map((m) => m[1]) : [],
    ),
    npm: new Set(
      files
        .filter((file) => path.posix.basename(file) === "package.json")
        .flatMap((file) => Object.keys(JSON.parse(read(root, file)).scripts ?? {})),
    ),
  };
  const sources = [DOCS, KO]
    .flatMap((dir) => pages(root, dir).map((page) => `${dir}/${page}`))
    .filter((file) => !file.includes("/release-notes/"));
  if (files.includes("CONTRIBUTING.md")) sources.push("CONTRIBUTING.md");

  const problems = [];
  const used = new Set();
  const report = (file, line, key, message) => {
    if (Object.hasOwn(allow, key)) used.add(key);
    else problems.push(`${file}:${line} ${message}`);
  };
  for (const file of sources) {
    const text = read(root, file);
    for (const segment of codeSegments(text)) {
      for (const [key, message] of badReferences(segment.text, repo, targets)) report(file, segment.line, key, message);
    }
    // Links into this repository on GitHub.
    text.split("\n").forEach((line, index) => {
      const links = /github\.com\/bomlens\/bomlens-portal\/(?:blob|tree)\/main\/([\w./-]+)/g;
      for (const [, name] of line.matchAll(links)) {
        const clean = name.replace(/\.+$/, "");
        if (!repo.has(clean)) report(file, index + 1, clean, `link to a path that is not there \`${clean}\``);
      }
    });
  }
  return { problems, used };
}

/** Docusaurus id of a page: its path, with `id` from the frontmatter if set. */
function docId(root, page) {
  const { data } = matter(read(root, `${DOCS}/${page}`));
  const id = page.replace(PAGE, "");
  return data.id ? path.posix.join(path.posix.dirname(id), String(data.id)) : id;
}

export function checkSidebar(root, { sidebars, oldAddresses, labels } = {}) {
  sidebars ??= jiti(path.join(root, "docs-site/sidebars.ts")).default;
  if (!oldAddresses) {
    const { FORWARDS, RETIRED } = jiti(path.join(root, "docs-site/plugins/redirects.ts"));
    oldAddresses = [...Object.keys(FORWARDS), ...RETIRED];
  }
  labels ??= JSON.parse(read(root, KO_LABELS));

  const listed = new Set();
  const problems = [];
  const label = (key) => {
    if (!labels[key]?.message) problems.push(`${KO_LABELS}: no Korean text for \`${key}\``);
  };
  const visit = (item, sidebar) => {
    if (typeof item === "string") return void listed.add(item);
    if (item.type === "doc") return void listed.add(item.id);
    if (item.type !== "category") return;
    const key = `sidebar.${sidebar}.category.${item.label}`;
    label(key);
    if (item.link?.type === "doc") listed.add(item.link.id);
    if (item.link?.type === "generated-index") {
      label(`${key}.link.generated-index.title`);
      if (item.link.description) label(`${key}.link.generated-index.description`);
    }
    item.items.forEach((child) => visit(child, sidebar));
  };
  for (const [name, items] of Object.entries(sidebars)) items.forEach((item) => visit(item, name));

  const moved = new Set(oldAddresses.map((from) => from.replace(/^docs\//, "")));
  const present = new Set(pages(root, DOCS).map((page) => docId(root, page)));
  for (const id of [...present].sort()) {
    if (!listed.has(id) && !moved.has(id)) problems.push(`sidebars.ts does not list \`${id}\``);
    if (listed.has(id) && moved.has(id)) problems.push(`sidebars.ts lists the old address \`${id}\``);
  }
  for (const id of listed) {
    if (!present.has(id)) problems.push(`sidebars.ts lists \`${id}\`, which has no page`);
  }
  return problems;
}

export function checkFrontmatter(root, { allow = {} } = {}) {
  const problems = [];
  const used = new Set();
  for (const page of pages(root, DOCS)) {
    const en = matter(read(root, `${DOCS}/${page}`)).data;
    const hasKo = fs.existsSync(path.join(root, KO, page));
    if (!hasKo) problems.push(`${KO}/${page} is missing`);
    const ko = hasKo ? matter(read(root, `${KO}/${page}`)).data : null;
    for (const field of ["title", "description", "sidebar_label"]) {
      if (!en[field]) problems.push(`${DOCS}/${page} has no ${field}`);
      if (!ko) continue;
      if (!ko[field]) problems.push(`${KO}/${page} has no ${field}`);
      else if (String(ko[field]) === String(en[field]) && !VERSION.test(ko[field])) {
        if (Object.hasOwn(allow, ko[field])) used.add(String(ko[field]));
        else problems.push(`${KO}/${page} ${field} is the English text \`${ko[field]}\``);
      }
    }
  }
  return { problems, used };
}

/** Run the three checks on the repository; an unused exception is a problem too. */
export function checkDocs(root) {
  const allow = JSON.parse(read(root, "docs-site/scripts/check-docs-allow.json"));
  const paths = checkPaths(root, { allow: allow.references });
  const frontmatter = checkFrontmatter(root, { allow: allow.sameInKorean });
  const stale = [
    ...Object.keys(allow.references).filter((key) => !paths.used.has(key)),
    ...Object.keys(allow.sameInKorean).filter((key) => !frontmatter.used.has(key)),
  ].map((key) => `check-docs-allow.json: \`${key}\` is no longer needed`);
  return [...paths.problems, ...checkSidebar(root), ...frontmatter.problems, ...stale];
}

export const ROOT = fileURLToPath(new URL("../..", import.meta.url));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const problems = checkDocs(ROOT);
  for (const problem of problems) console.error(problem);
  console.log(problems.length ? `check-docs: ${problems.length} problem(s)` : "check-docs: ok");
  process.exitCode = problems.length ? 1 : 0;
}
