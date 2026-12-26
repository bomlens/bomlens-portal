#!/usr/bin/env node
/**
 * Release notes as the body of a GitHub Release.
 *
 * The notes are a page of the docs site. GitHub renders plain Markdown, so the
 * body needs three changes, all outside code: links relative to the page point
 * at the published site, `:::note` boxes become paragraphs, and heading ids
 * (`{#id}`) and the front matter go.
 *
 *   node tools/release-body/render.mjs docs-site/docs/release-notes/vX.Y.Z.md
 *
 * Prints the body. Exits 1, with the reason on stderr, when a link names no
 * page of the docs; release.yml then uses the notes as they are. Whether an
 * anchor exists is checked by the docs build, not here.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const REPO = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const SITE = path.join(REPO, "docs-site");

/** The address of the site, from its own configuration. */
export function siteAddress(config) {
  const value = (key) => config.match(new RegExp(`^  ${key}: "([^"]+)"`, "m"))?.[1];
  const url = value("url");
  const base = value("baseUrl");
  if (!url || !base) throw new Error("no url and baseUrl in docusaurus.config.ts");
  return (url + base).replace(/\/$/, "");
}

export function splitFrontMatter(text) {
  const match = text.match(/^---\n([\s\S]*?)\n---\n/);
  return match ? [match[1], text.slice(match[0].length)] : ["", text];
}

/** The path of a page on the site, as Docusaurus makes it: slug, else id, else file name. */
export function pagePath(file, source) {
  const [front] = splitFrontMatter(source);
  const value = (key) =>
    front.match(new RegExp(`^${key}:[ \\t]*(.+?)[ \\t]*$`, "m"))?.[1].replace(/^(["'])(.*)\1$/, "$2");
  const dir = path.posix.dirname(file);
  const name = path.posix.basename(file).replace(/\.mdx?$/, "");
  const slug = value("slug");
  if (slug) return path.posix.join("/docs", slug.startsWith("/") ? "" : dir, slug);
  const isIndex = ["index", "readme", path.posix.basename(dir)].includes(name.toLowerCase());
  return path.posix.join("/docs", dir, isIndex ? "" : (value("id") ?? name)).replace(/\/$/, "");
}

/**
 * @param text  the notes
 * @param file  their path under docs-site/docs
 * @param site  the address of the site
 * @param read  (path under docs-site/docs) => source, or null when there is none
 */
export function render(text, file, site, read) {
  const address = (target) => {
    if (/^[a-z][a-z0-9+.-]*:/i.test(target)) return target;
    const [, page, anchor] = target.match(/^([^#]*)(#.*)?$/);
    if (page.startsWith("/")) return site + target;
    const linked = page ? path.posix.join(path.posix.dirname(file), decodeURI(page)) : file;
    const source = page ? read(linked) : text;
    if (source === null || !/\.mdx?$/.test(linked)) {
      throw new Error(`${file}: the link ${target} names no page of the docs`);
    }
    return site + pagePath(linked, source) + (anchor ?? "");
  };

  const prose = (part) =>
    part
      .replace(/^([ \t]*):::+[ \t]*([a-z]+)[ \t]*(?:\[(.*)\]|(.*))[ \t]*$/gm, (_, indent, kind, a, b) => {
        const title = (a ?? b ?? "").trim() || kind[0].toUpperCase() + kind.slice(1);
        return `${indent}**${title}**\n`;
      })
      .replace(/^[ \t]*:::+[ \t]*\n?/gm, "")
      .replace(/^(#{1,6} .*?)[ \t]*\{#[^}]+\}[ \t]*$/gm, "$1")
      // A code span is matched first, so that a link inside one stays as it is.
      .replace(
        /(?<!`)(`+)(?!`)(?:(?!\n\n)[\s\S])*?(?<!`)\1(?!`)|\]\(\s*<?([^)\s>]+)>?/g,
        (whole, ticks, target) => (ticks ? whole : `](${address(target)}`),
      )
      .replace(/^( {0,3}\[[^\]^][^\]]*\]:[ \t]*)(\S+)/gm, (_, head, target) => head + address(target));

  // Fenced code is copied; everything between is prose.
  const out = [];
  let lines = [];
  let fence = null;
  const flush = () => {
    if (lines.length) out.push(fence ? lines.join("\n") : prose(lines.join("\n")));
    lines = [];
  };
  for (const line of splitFrontMatter(text)[1].split("\n")) {
    const mark = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
    if (!fence && mark) {
      flush();
      fence = mark[1];
      lines.push(line);
    } else if (fence && mark && mark[1].startsWith(fence) && !mark[2].trim()) {
      lines.push(line);
      flush();
      fence = null;
    } else {
      lines.push(line);
    }
  }
  flush();
  return out.join("\n").replace(/^\n+/, "");
}

export function renderFile(notes, site = SITE) {
  const docs = path.join(site, "docs");
  const file = path.relative(docs, path.resolve(notes)).split(path.sep).join("/");
  const read = (page) => {
    const full = path.join(docs, page);
    return !page.startsWith("..") && fs.existsSync(full) ? fs.readFileSync(full, "utf8") : null;
  };
  const config = fs.readFileSync(path.join(site, "docusaurus.config.ts"), "utf8");
  return render(fs.readFileSync(notes, "utf8"), file, siteAddress(config), read);
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    if (process.argv.length !== 3) throw new Error("usage: render.mjs <release notes file>");
    process.stdout.write(renderFile(process.argv[2]));
  } catch (error) {
    console.error(`release-body: ${error.message}`);
    process.exitCode = 1;
  }
}
