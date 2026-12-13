// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Serves the BomLens design tokens to the docs site, so the site and the app
// read the same values. The source is the copy the app pins in
// apps/frontend/design-tokens/ (provenance and parity test live there); this
// plugin does not keep a second copy.
//
// The tokens switch to dark under `.dark`, the app's class. Docusaurus marks
// the dark theme with `data-theme="dark"` on <html>, so the one `.dark` rule is
// rewritten to that selector. The CSS goes into <head> as a <style> element,
// which keeps the values in place before the first paint in both themes.

import fs from "node:fs";
import path from "node:path";
import type { Plugin } from "@docusaurus/types";

export const TOKENS_PATH = path.resolve(
  __dirname,
  "../../apps/frontend/design-tokens/bomlens-tokens.css",
);

export function docsTokenCss(source: string): string {
  const darkRule = /^\.dark \{$/gm;
  const found = source.match(darkRule)?.length ?? 0;
  if (found !== 1) {
    throw new Error(
      `bomlens-tokens: expected one ".dark {" rule in ${TOKENS_PATH}, found ${found}`,
    );
  }
  return source.replace(darkRule, "[data-theme='dark'] {");
}

export default function bomlensTokensPlugin(): Plugin {
  return {
    name: "bomlens-tokens",
    getPathsToWatch() {
      return [TOKENS_PATH];
    },
    injectHtmlTags() {
      const css = docsTokenCss(fs.readFileSync(TOKENS_PATH, "utf8"));
      return {
        headTags: [
          {
            tagName: "style",
            attributes: { "data-source": "bomlens-tokens" },
            innerHTML: css,
          },
        ],
      };
    },
  };
}
