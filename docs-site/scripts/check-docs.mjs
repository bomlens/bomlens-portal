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
// Exceptions are in check-docs-allow.json, each with its reason and the pages it
// is for: a path below docs/ (the Korean mirror counts as the same page),
// CONTRIBUTING.md or sidebars.ts.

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
const ALLOW = "docs-site/scripts/check-docs-allow.json";

export const HINT =
  `A line about the reader's own files or commands (an npm run, a make target, an apps/ path in a CI example) ` +
  `is allowed by adding it to ${ALLOW} with the page and the reason.`;

/** Entries of one section of the allow list, and which of them were needed. */
function allowList(entries = {}) {
  const used = new Set();
  return {
    used,
    allows(key, page) {
      if (!Object.hasOwn(entries, key) || !entries[key].pages?.includes(page)) return false;
      used.add(`${key}\n${page}`);
      return true;
    },
  };
}

/** What is wrong with the allow list itself: an empty reason, a page not needed. */
export function checkAllow(allow, used) {
  const problems = [];
  for (const [section, entries] of Object.entries(allow)) {
    for (const [key, { reason, pages: listed }] of Object.entries(entries)) {
      if (!String(reason ?? "").trim()) problems.push(`${ALLOW}: \`${key}\` in ${section} has no reason`);
      if (!listed?.length) problems.push(`${ALLOW}: \`${key}\` in ${section} names no page`);
      for (const page of listed ?? []) {
        if (!used.has(`${key}\n${page}`)) problems.push(`${ALLOW}: \`${key}\` is no longer needed for ${page}`);
      }
    }
  }
  return problems;
}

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
  let block = 0;
  let continued = null;
  let prose = [];
  const code = (line, number) => {
    if (continued) continued.text += ` ${line.trim()}`;
    else continued = { line: number, block, text: line };
    if (/\\\s*$/.test(line)) continued.text = continued.text.replace(/\\\s*$/, "");
    else close();
  };
  const close = () => {
    if (continued) segments.push(continued);
    continued = null;
  };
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
      if (marker && marker[0] === fence[0] && marker.length >= fence.length) {
        close();
        fence = null;
      } else code(line, index + 1);
    } else if (marker) {
      flush();
      fence = marker;
      block += 1;
    } else {
      prose.push({ line: index + 1, text: line });
    }
  });
  close();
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

const escapeRegExp = (text) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

// `*`, `<name>`, `{en,ko}` and `...` stand for something the reader fills in.
function pathExists(repo, written) {
  const name = written.replace(/[.,:;]+$/, "").replace(/\/+$/, "");
  if (!/[*<{]|\.\.\./.test(name)) return Boolean(repo.find(name));
  const source = name
    .split(/(\*\*|\*|<[^>]*>|\{[^}]*\}|\.\.\.)/)
    .map((part, i) => (i % 2 === 0 ? escapeRegExp(part) : part === "*" || part[0] === "<" ? "[^/]+" : ".*"))
    .join("");
  return BASES.some((base) => repo.matching(new RegExp(`^${escapeRegExp(base)}${source}$`)));
}

// A value starts with a quoted part or with another character, never both ways,
// so a long line of assignments does not backtrack.
const MAKE = /(?:^\s*(?:\$\s+)?|[;&|(]\s*)(?:[A-Za-z_]\w*=(?:(?:"[^"]*"|'[^']*'|[^\s"'])\S*)?\s+)*make\s+([^;&|#)]*)/g;

/** The package a command in `dir` belongs to, or null when it cannot be told. */
function packageOf(dir, npm) {
  for (let at = dir; at && at !== "." && !at.startsWith(".."); at = path.posix.dirname(at)) {
    if (npm.has(at)) return at;
  }
  return null;
}

/** Where `cd target` leads from `dir`, or null for a directory that is not ours. */
function changeDir(dir, target, repo) {
  const name = target.replace(/^["']|["']$/g, "").replace(/\/+$/, "");
  if (/^[/~$-]/.test(name)) return null;
  const joined = path.posix.normalize(path.posix.join(dir ?? "", name));
  if (dir && repo.has(joined)) return joined;
  return repo.find(name) ?? null;
}

function badCommands(line, repo, targets, state, report) {
  // `cd` and `npm` in the order they are written; a `cd` in parentheses ends there.
  const outer = (state.outer ??= []);
  const tokens = /([()])|\bcd\s+([^\s;&|)]+)|\bnpm\s+(?:--prefix[= ](\S+)\s+)?run\s+([A-Za-z][\w:.-]*)([^;&|#()]*)/g;
  for (const [, paren, cd, prefix, script, rest] of line.matchAll(tokens)) {
    if (paren === "(") outer.push(state.dir);
    else if (paren === ")") state.dir = outer.length ? outer.pop() : state.dir;
    else if (cd) {
      state.dir = changeDir(state.dir, cd, repo);
    }
    if (!script) continue;
    const name = script.replace(/\.$/, "");
    const given = prefix ?? rest.match(/--prefix[= ](\S+)/)?.[1];
    const dir = packageOf(given ? changeDir(state.dir, given, repo) : state.dir, targets.npm);
    const scripts = dir ? [targets.npm.get(dir)] : [...targets.npm.values()];
    if (!scripts.some((set) => set.has(name))) report(name, dir ? `no such npm script in ${dir}:` : "no such npm script");
  }

  for (const [, args] of line.matchAll(MAKE)) {
    // `make -C dir` reads another Makefile.
    if (/(^|\s)-[Cf]/.test(args)) continue;
    for (const word of args.trim().split(/\s+/)) {
      if (word.startsWith("-") || word.includes("=")) continue;
      if (!/^[A-Za-z][\w.-]*$/.test(word)) break;
      if (!targets.make.has(word)) report(word, "no such make target");
    }
  }
}

/** Every reference in one line of code that does not resolve: [key, message]. */
function badReferences(line, repo, targets, state) {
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

  // A module of another name is the reader's, the standard library's or a tool's.
  for (const [, name] of line.matchAll(/\bpython3?\s+-m\s+([A-Za-z_][\w.]*)/g)) {
    if (targets.packages.has(name.split(".")[0])) module(name);
  }
  for (const [, name] of line.matchAll(/\bcelery\s+(?:-A|--app[= ])\s*([A-Za-z_][\w.]*)/g)) module(name);

  function module(name) {
    const file = name.replace(/\./g, "/");
    if (!repo.find(`${file}.py`) && !repo.find(`${file}/__init__.py`)) report(name, "no such module");
  }

  badCommands(line, repo, targets, state, report);
  return bad;
}

export function checkPaths(root, { files = trackedFiles(root), allow = {} } = {}) {
  const repo = repository(files);
  const targets = {
    read: (file) => read(root, file),
    make: new Set(
      files.includes("Makefile") ? [...read(root, "Makefile").matchAll(/^([A-Za-z][\w.-]*):/gm)].map((m) => m[1]) : [],
    ),
    npm: new Map(
      files
        .filter((file) => path.posix.basename(file) === "package.json")
        .map((file) => [path.posix.dirname(file), new Set(Object.keys(JSON.parse(read(root, file)).scripts ?? {}))]),
    ),
    // Top-level names of our own Python code.
    packages: new Set(
      files
        .filter((file) => file.endsWith(".py"))
        .map((file) => file.replace(/^apps\/backend\//, "").split("/")[0].replace(/\.py$/, "")),
    ),
  };
  const sources = [DOCS, KO]
    .flatMap((dir) => pages(root, dir).map((page) => `${dir}/${page}`))
    .filter((file) => !file.includes("/release-notes/"));
  if (files.includes("CONTRIBUTING.md")) sources.push("CONTRIBUTING.md");

  const problems = [];
  const { used, allows } = allowList(allow);
  const report = (file, line, key, message) => {
    const page = file.replace(`${DOCS}/`, "").replace(`${KO}/`, "");
    if (!allows(key, page)) problems.push(`${file}:${line} ${message}`);
  };
  for (const file of sources) {
    const text = read(root, file);
    // `cd` holds until the end of its code block.
    const states = new Map();
    for (const segment of codeSegments(text)) {
      const state = (segment.block && states.get(segment.block)) || { dir: null };
      if (segment.block) states.set(segment.block, state);
      for (const [key, message] of badReferences(segment.text, repo, targets, state)) {
        report(file, segment.line, key, message);
      }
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

export function checkSidebar(root, { sidebars, oldAddresses, labels, allow } = {}) {
  sidebars ??= jiti(path.join(root, "docs-site/sidebars.ts")).default;
  if (!oldAddresses) {
    const { FORWARDS, RETIRED } = jiti(path.join(root, "docs-site/plugins/redirects.ts"));
    oldAddresses = [...Object.keys(FORWARDS), ...RETIRED];
  }
  labels ??= JSON.parse(read(root, KO_LABELS));

  const listed = new Set();
  const problems = [];
  const { used, allows } = allowList(allow);
  // `english` is given for a name, which has to be translated.
  const label = (key, english) => {
    const korean = labels[key]?.message?.trim();
    if (!korean) problems.push(`${KO_LABELS}: no Korean text for \`${key}\``);
    else if (korean === english && !allows(english, "sidebars.ts")) {
      problems.push(`${KO_LABELS}: \`${key}\` is the English name \`${english}\``);
    }
  };
  const visit = (item, sidebar) => {
    if (typeof item === "string") return void listed.add(item);
    if (item.type === "doc") return void listed.add(item.id);
    if (item.type !== "category") return;
    const key = `sidebar.${sidebar}.category.${item.label}`;
    label(key, item.label);
    if (item.link?.type === "doc") listed.add(item.link.id);
    if (item.link?.type === "generated-index") {
      label(`${key}.link.generated-index.title`, item.link.title ?? item.label);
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
  return { problems, used };
}

export function checkFrontmatter(root, { allow } = {}) {
  const problems = [];
  const { used, allows } = allowList(allow);
  const sources = new Set(pages(root, DOCS));
  for (const page of pages(root, KO)) {
    if (!sources.has(page)) problems.push(`${KO}/${page} has no English page`);
  }
  const text = (value) => String(value ?? "").trim();
  for (const page of sources) {
    const en = matter(read(root, `${DOCS}/${page}`)).data;
    const hasKo = fs.existsSync(path.join(root, KO, page));
    if (!hasKo) problems.push(`${KO}/${page} is missing`);
    const ko = hasKo ? matter(read(root, `${KO}/${page}`)).data : null;
    for (const field of ["title", "description", "sidebar_label"]) {
      if (!text(en[field])) problems.push(`${DOCS}/${page} has no ${field}`);
      if (!ko) continue;
      const value = text(ko[field]);
      if (!value) problems.push(`${KO}/${page} has no ${field}`);
      else if (value === text(en[field]) && !VERSION.test(value) && !allows(value, page)) {
        problems.push(`${KO}/${page} ${field} is the English text \`${value}\``);
      }
    }
  }
  return { problems, used };
}

/** Run the three checks on the repository and check the allow list. */
export function checkDocs(root) {
  const allow = JSON.parse(read(root, ALLOW));
  const paths = checkPaths(root, { allow: allow.references });
  const sidebar = checkSidebar(root, { allow: allow.sameInKorean });
  const frontmatter = checkFrontmatter(root, { allow: allow.sameInKorean });
  const used = new Set([...paths.used, ...sidebar.used, ...frontmatter.used]);
  return [...paths.problems, ...sidebar.problems, ...frontmatter.problems, ...checkAllow(allow, used)];
}

export const ROOT = fileURLToPath(new URL("../..", import.meta.url));

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const problems = checkDocs(ROOT);
  for (const problem of problems) console.error(problem);
  if (problems.length) console.error(`\n${HINT}`);
  console.log(problems.length ? `check-docs: ${problems.length} problem(s)` : "check-docs: ok");
  process.exitCode = problems.length ? 1 : 0;
}
