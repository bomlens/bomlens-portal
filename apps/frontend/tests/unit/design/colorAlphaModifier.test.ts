// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Every slashed colour class the source uses must compile to a rule.
 *
 * `bg-brand/40` and `bg-brand/70` sat in the DevSecOps maturity bar while
 * `tailwind.config.ts` mapped `brand` to a bare `var(--brand)`. Tailwind
 * cannot split a bare `var()` into channels, so it emitted nothing for the
 * slashed classes and the level 2 and level 3 segments rendered empty. That
 * is the defect `riskTintOpacity.test.ts` caught for the risk family in G0-7,
 * back again through a family that test does not cover.
 *
 * So this test does not list families. It collects every
 * `<colour utility>-<theme colour>/<alpha>` class written in `src/`, compiles
 * them all with the real config, and fails on each one that produced no rule,
 * naming the file. A theme colour that cannot take an alpha is therefore only
 * a problem once someone writes the slash, and then it is a test failure
 * instead of an invisible element.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import postcss from "postcss";
import tailwind from "tailwindcss";
import { describe, expect, it } from "vitest";

import config from "../../../tailwind.config";
import { stripComments } from "../../../scripts/token-lint.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.join(__dirname, "..", "..", "..");
const SRC_ROOT = path.join(FRONTEND_ROOT, "src");

const UTILITIES =
  "bg|text|border|border-[trblxy]|ring|ring-offset|outline|divide|fill|stroke|from|via|to|decoration|shadow|accent|caret|placeholder";

/** Theme colour names from the config's `extend.colors`, flattened (`status-success-subtle`). */
function themeColours(): Set<string> {
  const out = new Set<string>();
  const walk = (prefix: string, value: unknown) => {
    if (typeof value === "string") {
      out.add(prefix);
      return;
    }
    for (const [key, child] of Object.entries(value as Record<string, unknown>)) {
      walk(key === "DEFAULT" ? prefix : prefix ? `${prefix}-${key}` : key, child);
    }
  };
  walk("", config.theme?.extend?.colors ?? {});
  return out;
}

function sourceFiles(dir: string, out: string[] = []): string[] {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) sourceFiles(full, out);
    else if (/\.(ts|tsx)$/.test(entry.name)) out.push(full);
  }
  return out;
}

/** Slashed classes on theme colours, with the files that use each one. */
function slashedThemeClasses(
  sources: Array<{ file: string; text: string }>,
  colours: Set<string>,
): Map<string, Set<string>> {
  const re = new RegExp(
    String.raw`(?<![\w-])((?:[\w-]+:)*(?:${UTILITIES})-([a-z][a-z0-9-]*)\/(?:\d{1,3}))(?![\w-/])`,
    "g",
  );
  const found = new Map<string, Set<string>>();
  for (const { file, text } of sources) {
    for (const m of stripComments(text).matchAll(re)) {
      if (!colours.has(m[2])) continue;
      const files = found.get(m[1]) ?? new Set<string>();
      files.add(file);
      found.set(m[1], files);
    }
  }
  return found;
}

async function compile(classes: readonly string[]): Promise<string> {
  const result = await postcss([
    tailwind({
      ...config,
      content: [{ raw: classes.map((c) => `<i class="${c}">`).join(""), extension: "html" }],
    }),
  ]).process("@tailwind utilities;", { from: undefined });
  return result.css;
}

const escapeClass = (c: string) => c.replace(/[:/.[\]]/g, "\\$&");

describe("colour alpha modifiers", () => {
  const colours = themeColours();
  const sources = sourceFiles(SRC_ROOT).map((absolute) => ({
    file: path.relative(FRONTEND_ROOT, absolute).split(path.sep).join("/"),
    text: fs.readFileSync(absolute, "utf8"),
  }));
  const used = slashedThemeClasses(sources, colours);

  it("finds the classes it is meant to check", () => {
    // Vacuous-pass guard: an extraction that matches nothing passes below.
    expect(colours.has("brand")).toBe(true);
    expect(colours.has("status-success-subtle")).toBe(true);
    // The DevSecOps maturity bar that held `bg-brand/40` now draws its
    // segments through DistributionBar with token fills, so the guard reads
    // a slashed class that is still in use.
    expect(used.has("bg-muted/40")).toBe(true);
    expect(used.size).toBeGreaterThan(30);
  });

  it("emits a rule for every slashed theme colour class in src", async () => {
    const css = await compile([...used.keys()]);
    const missing = [...used.entries()]
      .filter(([cls]) => !css.includes(`.${escapeClass(cls)}`))
      .map(([cls, files]) => `${cls} (${[...files].sort().join(", ")})`);
    expect(missing).toEqual([]);
  });

  it("would catch a slashed class on a colour that cannot take an alpha", async () => {
    // The status family is a bare `var()` today. If that changes, pick
    // another bare colour: the point is that the check above can fail.
    const probe = slashedThemeClasses(
      [{ file: "probe.tsx", text: 'const c = "bg-status-success/40";' }],
      colours,
    );
    const css = await compile([...probe.keys()]);
    expect([...probe.keys()]).toEqual(["bg-status-success/40"]);
    expect(css).not.toContain(".bg-status-success\\/40");
  });

  it("composes the brand alpha from the token, not a copy of its value", async () => {
    const css = await compile(["bg-brand/40"]);
    expect(css).toContain("var(--brand)");
    expect(css).not.toContain("#1d4ed8");
  });
});
