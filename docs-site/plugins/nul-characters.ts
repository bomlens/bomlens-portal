// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Removes NUL characters from the generated HTML. React's streaming renderer
// can write them next to a multi-byte character that falls on the edge of its
// buffer (facebook/react#31134). They are invisible in text, but inside an id
// or href they break the anchor, and Korean pages are full of them.
//
// Docusaurus starts the postBuild of every plugin at once, in the order of the
// configuration. This one stays synchronous and first in `plugins`, so it is
// finished before the search theme reads the HTML for its index.

import fs from "node:fs";
import path from "node:path";
import type { Plugin } from "@docusaurus/types";

const NUL = 0;

function htmlFiles(dir: string): string[] {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const file = path.join(dir, entry.name);
    if (entry.isDirectory()) return htmlFiles(file);
    return entry.isFile() && entry.name.endsWith(".html") ? [file] : [];
  });
}

/** Cleans every HTML file below `dir`; returns how many files and characters. */
export function removeNulCharacters(dir: string): { files: number; characters: number } {
  let files = 0;
  let characters = 0;
  for (const file of htmlFiles(dir)) {
    const before = fs.readFileSync(file);
    if (!before.includes(NUL)) continue;
    const after = before.filter((byte) => byte !== NUL);
    fs.writeFileSync(file, after);
    files += 1;
    characters += before.length - after.length;
  }
  return { files, characters };
}

/** Throws when an HTML file below `dir` still holds a NUL character. */
export function assertNoNulCharacters(dir: string): void {
  const left = htmlFiles(dir).filter((file) => fs.readFileSync(file).includes(NUL));
  if (left.length > 0) {
    throw new Error(`nul-characters: still in ${left.length} file(s): ${left.join(", ")}`);
  }
}

export default function nulCharactersPlugin(): Plugin {
  return {
    name: "bomlens-nul-characters",
    async postBuild({ outDir }) {
      const { files, characters } = removeNulCharacters(outDir);
      assertNoNulCharacters(outDir);
      if (files > 0) {
        console.log(`nul-characters: removed ${characters} from ${files} HTML file(s)`);
      }
    },
  };
}
