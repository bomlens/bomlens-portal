// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
//
// Every colour a code block can use must reach 4.5:1 (WCAG AA) on the
// background the block is painted with, in both themes.

import assert from "node:assert/strict";
import fs from "node:fs";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const load = require("jiti")(fileURLToPath(import.meta.url), { interopDefault: false });
const { lightCodeTheme, darkCodeTheme } = load("./prism-themes.ts");
const { TOKENS_PATH } = load("./bomlens-tokens.ts");

const tokens = fs.readFileSync(TOKENS_PATH, "utf8");
const css = fs.readFileSync(new URL("../src/css/custom.css", import.meta.url), "utf8");

function hslToRgb(h, s, l) {
  const a = (s / 100) * Math.min(l / 100, 1 - l / 100);
  const f = (n) => {
    const k = (n + h / 30) % 12;
    return 255 * (l / 100 - a * Math.max(-1, Math.min(k - 3, 9 - k, 1)));
  };
  return [f(0), f(8), f(4)];
}

function parseColor(value) {
  const hex = /^#([0-9a-f]{6})$/i.exec(value);
  if (hex) return [0, 2, 4].map((i) => parseInt(hex[1].slice(i, i + 2), 16));
  const hsl = /^hsl\((\d+), (\d+)%, (\d+)%\)$/.exec(value);
  if (hsl) return hslToRgb(...hsl.slice(1).map(Number));
  throw new Error(`cannot read colour ${value}`);
}

/** The --muted value of the block that starts with `selector {`. */
function muted(selector) {
  const start = tokens.indexOf(`\n${selector} {`);
  assert.notEqual(start, -1, `no ${selector} rule in the tokens`);
  const found = /--muted: (\d+) (\d+)% (\d+)%;/.exec(tokens.slice(start));
  assert.ok(found, `no --muted under ${selector}`);
  return hslToRgb(...found.slice(1).map(Number));
}

function luminance(rgb) {
  const [r, g, b] = rgb.map((v) => {
    const c = v / 255;
    return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
  });
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}

function contrast(a, b) {
  const [hi, lo] = [luminance(a), luminance(b)].sort((x, y) => y - x);
  return (hi + 0.05) / (lo + 0.05);
}

test("both themes paint the muted surface the colours are checked on", () => {
  for (const theme of [lightCodeTheme, darkCodeTheme]) {
    assert.equal(theme.plain.backgroundColor, "hsl(var(--muted))");
  }
  assert.match(css, /\.theme-code-block \{\s*--prism-background-color: hsl\(var\(--muted\)\) !important;/);
});

for (const [name, theme, selector] of [
  ["light", lightCodeTheme, ":root"],
  ["dark", darkCodeTheme, ".dark"],
]) {
  test(`every code colour of the ${name} theme reaches 4.5:1`, () => {
    const background = muted(selector);
    const styles = [{ types: ["plain"], style: theme.plain }, ...theme.styles];
    const low = [];
    for (const { types, style } of styles) {
      const color = parseColor(style.color ?? theme.plain.color);
      // `opacity` mixes the text with the background behind it.
      const alpha = style.opacity ?? 1;
      const shown = color.map((v, i) => alpha * v + (1 - alpha) * background[i]);
      const ratio = contrast(shown, background);
      if (ratio < 4.5) low.push(`${types.join(",")} ${style.color} ${ratio.toFixed(2)}`);
    }
    assert.deepEqual(low, []);
  });
}
