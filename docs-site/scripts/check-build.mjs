// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Reads the finished build (`npm run check-build`) and fails when there is no
// HTML in it, when a file still holds a NUL character (so a build without
// plugins/nul-characters.ts is noticed) or when an id occurs twice in one page,
// which sends a link to the wrong heading, or when `**` shows as text in the
// body of a page (outside code), which is bold that the Markdown parser did not
// turn into bold. It happens when a closing `**` follows punctuation and sits
// directly before a letter, as with Korean particles.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

// Redoc writes the ids of this page, some of them twice.
const GENERATED_IDS = /(^|\/)reference\/api\.html$/;

// Elements whose content is not read as markup or as text, and any other tag.
const SKIPPED_OR_TAG = /<(script|style|pre|code)\b[\s\S]*?<\/\1>|<[^>]+>/g;
const SCRIPT_OR_STYLE = /<(script|style)\b[\s\S]*?<\/\1>/g;

/** `html` read once, with each match of `pattern` exchanged for `instead(match)`. */
function exchange(html, pattern, instead) {
  const parts = [];
  let end = 0;
  for (const match of html.matchAll(pattern)) {
    parts.push(html.slice(end, match.index), instead(match));
    end = match.index + match[0].length;
  }
  parts.push(html.slice(end));
  return parts.join("");
}

// The text of the article without script, style and code (`<code>` and `<pre>`).
export function bodyText(html) {
  const article = html.match(/<article[\s\S]*<\/article>/)?.[0] ?? "";
  return exchange(article, SKIPPED_OR_TAG, ([, element]) => (element ? "\u241f" : ""));
}

export const markupOf = (html) => exchange(html, SCRIPT_OR_STYLE, () => "");

export function checkBuild(dir) {
  const files = (fs.existsSync(dir) ? fs.readdirSync(dir, { recursive: true }) : [])
    .map((file) => file.split(path.sep).join("/"))
    .filter((file) => file.endsWith(".html"));
  if (files.length === 0) return [`no HTML file in ${dir}`];

  const problems = [];
  for (const file of files) {
    const html = fs.readFileSync(path.join(dir, file), "utf8");
    if (html.includes("\0")) problems.push(`${file}: NUL character`);
    if (GENERATED_IDS.test(file)) continue;
    const stars = bodyText(html).match(/.{0,20}\*\*.{0,20}/);
    if (stars) problems.push(`${file}: "**" shows as text near "${stars[0].trim()}"`);
    const counts = new Map();
    for (const [, quoted, bare] of markupOf(html).matchAll(/<[a-z][^<>]*?\sid=(?:"([^"]*)"|([^\s">]+))/gi)) {
      const id = quoted ?? bare;
      counts.set(id, (counts.get(id) ?? 0) + 1);
    }
    for (const [id, count] of counts) {
      if (count > 1) problems.push(`${file}: id "${id}" occurs ${count} times`);
    }
  }
  return problems;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const problems = checkBuild(fileURLToPath(new URL("../build", import.meta.url)));
  problems.forEach((problem) => console.error(problem));
  if (problems.length > 0) process.exit(1);
  console.log("check-build: ok");
}
