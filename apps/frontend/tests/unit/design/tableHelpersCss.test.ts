// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The CSS behind the table helpers (DA-1): the compact density sets the
 * shared row height, and the sticky utilities fix the header row and the
 * first column with opaque backgrounds (BomLens components-table.css).
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import { parseDeclarations, parseRules } from "./helpers/cssRules";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const css = fs.readFileSync(path.join(__dirname, "..", "..", "..", "src", "index.css"), "utf8");
const rules = parseRules(css);

/** The declarations that apply to `selector`, later rules overriding earlier ones. */
function declarations(selector: string): Record<string, string> {
  const matching = rules.filter((r) => r.selector.split(",").map((s) => s.trim()).includes(selector));
  expect(matching.length, `no rule for ${selector}`).toBeGreaterThan(0);
  return Object.assign({}, ...matching.map((r) => Object.fromEntries(parseDeclarations(r.body))));
}

describe("table helper CSS", () => {
  it("makes the compact density a 32 px row through --table-row", () => {
    expect(declarations(':root[data-table-density="compact"]')["--table-row"]).toBe("32px");
    // The comfortable step keeps the 40 px row defined with the other tokens.
    expect(css).toMatch(/--table-row:\s*40px;/);
  });

  it("fixes the header row with an opaque background", () => {
    const head = declarations(".table-sticky-head thead th");
    expect(head.position).toBe("sticky");
    expect(head.top).toBe("0");
    expect(head.background).toBe("hsl(var(--muted))");
  });

  it("fixes the first column above the other cells, with the header cell on top", () => {
    const first = declarations(".table-sticky-first tbody tr > :first-child");
    expect(first.position).toBe("sticky");
    expect(first.left).toBe("0");
    expect(first.background).toBe("hsl(var(--background))");
    const corner = declarations(".table-sticky-first thead tr > :first-child");
    expect(Number(corner["z-index"])).toBeGreaterThan(Number(first["z-index"]));
  });
});
