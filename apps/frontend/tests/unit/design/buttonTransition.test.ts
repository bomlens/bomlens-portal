// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Buttons fade their background and border only (design-system principle
 * 14). Primer fades `color` and `fill` too, over 80 ms; a button leaving the
 * disabled state (the Admin backup Refresh button once its list arrived)
 * then showed Primer's grey disabled label on its grey face, 3.07:1, and the
 * static demo's accessibility walk caught it in that window. src/primer.css
 * drops the two properties; this checks the rule is there, keeps them out,
 * and out-ranks Primer's own button rule whichever stylesheet loads last.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  cmp,
  parseDeclarations,
  parseRules,
  readCssTree,
  specificity,
  splitSelectors,
} from "./helpers/cssRules";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const FRONTEND_ROOT = path.join(__dirname, "..", "..", "..");
const primerCss = fs.readFileSync(path.join(FRONTEND_ROOT, "src", "primer.css"), "utf8");

const BUTTON_BASE = /prc-Button-ButtonBase-/;

const setsTransitionProperty = (body: string) =>
  parseDeclarations(body).some(([name]) => name === "transition-property");

/** Primer's own rules on the button base class that set the transition properties. */
function primerButtonRules() {
  return readCssTree(path.join(FRONTEND_ROOT, "node_modules", "@primer", "react", "dist", "Button"))
    .flatMap(({ css }) => parseRules(css))
    .filter((r) => BUTTON_BASE.test(r.selector) && setsTransitionProperty(r.body));
}

const ours = parseRules(primerCss).filter(
  (r) => BUTTON_BASE.test(r.selector) && setsTransitionProperty(r.body),
);

describe("button transitions", () => {
  it("finds Primer's button rule that fades the label colour", () => {
    // If Primer stops fading the colour, this guard has nothing left to guard.
    const theirs = primerButtonRules();
    expect(theirs.length).toBeGreaterThan(0);
    const value = Object.fromEntries(parseDeclarations(theirs[0].body))["transition-property"];
    expect(value).toMatch(/(^|,)\s*color\b/);
  });

  it("fades only the background and the border", () => {
    expect(ours).toHaveLength(1);
    const value = Object.fromEntries(parseDeclarations(ours[0].body))["transition-property"];
    expect(value.split(",").map((p) => p.trim())).toEqual(["background-color", "border-color"]);
  });

  it("out-ranks every Primer button rule that sets the transition properties", () => {
    const mine = splitSelectors(ours[0].selector).map(specificity);
    const theirs = primerButtonRules().flatMap((r) => splitSelectors(r.selector));
    expect(theirs.length).toBeGreaterThan(0);
    for (const selector of theirs) {
      for (const spec of mine) {
        expect(cmp(spec, specificity(selector)), selector).toBeGreaterThan(0);
      }
    }
  });
});
