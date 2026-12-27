// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Writes a small HTML page for an address that has no page of its own and sends
// the reader on, in both locales. GitHub Pages cannot answer with a redirect.
//
// A page that moves inside docs/ normally keeps a short page at its old address
// with a link; add an address to REDIRECTS only when no page is left there. When
// a whole page moved with its headings, add it to FORWARDS: the short page then
// sends the reader on with the anchor, names the new page as the canonical one and
// stays out of the sitemap (docusaurus.config.ts). Every target is fixed here, so nothing in
// the address the reader opened can choose where they go.

import fs from "node:fs";
import path from "node:path";
import type { Plugin } from "@docusaurus/types";

/** Address without a page -> address that has one, both below the base URL. */
export const REDIRECTS: Record<string, string> = {
  "docs/": "docs/intro",
};

/** Short page left at an old address -> page that holds the same headings now. */
export const FORWARDS: Record<string, string> = {
  "docs/reference/design-system": "docs/contributor-guide/design-system",
  "docs/installation/uat-checklist": "docs/contributor-guide/uat-checklist",
};

/** Short page kept for an address whose subject was dropped: not in the menu or the sitemap. */
export const RETIRED: string[] = ["docs/installation/gcp-deploy"];

const CANONICAL = /(<link\b[^>]*\brel="canonical"[^>]*\bhref=")[^"]*"/;

/** The HTML of a short page with a script that forwards, hash included. */
export function forwardPage(html: string, target: string, canonical: string): string {
  if (!html.includes("<head>")) throw new Error(`redirects: no <head> to forward to ${target}`);
  if (!CANONICAL.test(html)) throw new Error(`redirects: no canonical link to point to ${target}`);
  const script = `<script>location.replace(${JSON.stringify(target)} + location.hash);</script>`;
  return html
    .replace(CANONICAL, (_, start: string) => `${start}${canonical}"`)
    .replace("<head>", () => `<head>${script}`);
}

export function redirectHtml(target: string, canonical: string): string {
  return `<!DOCTYPE html>
<html>
  <head>
    <meta charset="utf-8">
    <title>BomLens Portal</title>
    <link rel="canonical" href="${canonical}">
    <script>location.replace(${JSON.stringify(target)} + location.search + location.hash);</script>
    <noscript><meta http-equiv="refresh" content="0; url=${target}"></noscript>
  </head>
  <body><a href="${target}">${canonical}</a></body>
</html>
`;
}

export default function redirectsPlugin(): Plugin {
  return {
    name: "bomlens-redirects",
    async postBuild({ outDir, baseUrl, siteConfig, routesPaths }) {
      const routes = new Set(routesPaths);
      for (const [from, to] of Object.entries(REDIRECTS)) {
        const target = `${baseUrl}${to}`;
        if (!routes.has(target)) {
          throw new Error(`redirects: ${from} points to ${target}, which has no page`);
        }
        const file = path.join(outDir, from, "index.html");
        if (fs.existsSync(file)) {
          throw new Error(`redirects: ${from} already has a page`);
        }
        fs.mkdirSync(path.dirname(file), { recursive: true });
        fs.writeFileSync(file, redirectHtml(target, `${siteConfig.url}${target}`));
      }
      for (const [from, to] of Object.entries(FORWARDS)) {
        const target = `${baseUrl}${to}`;
        if (!routes.has(target)) {
          throw new Error(`redirects: ${from} forwards to ${target}, which has no page`);
        }
        const file = path.join(outDir, `${from}.html`);
        const html = fs.readFileSync(file, "utf8");
        fs.writeFileSync(file, forwardPage(html, target, `${siteConfig.url}${target}`));
      }
    },
  };
}
