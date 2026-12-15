// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The maturity meter takes its fill from the project's bucket in the
 * distribution bar, never the navy accent (design-system principle 6), and
 * every bucket colour is a token spelled so the browser can draw it.
 */
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { MaturityMeter } from "@/features/devsecops/MaturityMeter";
import { MATURITY_BUCKET_STYLE } from "@/features/devsecops/vocabulary";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const indexCss = fs.readFileSync(
  path.join(__dirname, "..", "..", "..", "..", "src", "index.css"),
  "utf8",
);

/** Whether an index.css token is HSL channels ("240 4% 44%") or a colour. */
function spelling(token: string): "channels" | "colour" | undefined {
  const m = indexCss.match(new RegExp(`^\\s*--${token}:\\s*([^;]+);`, "m"));
  if (!m) return undefined;
  const value = m[1].replace(/\/\*.*?\*\//g, "").trim();
  return /^-?[\d.]+\s+[\d.]+%\s+[\d.]+%$/.test(value) ? "channels" : "colour";
}

describe("MaturityMeter", () => {
  it.each([
    [1, [], "level_1"],
    [2, [], "level_2"],
    [3, [], "level_3"],
    [3, ["dast"], "level_3_na"],
  ] as const)("fills level %s with its distribution bucket colour", (level, na, bucket) => {
    render(<MaturityMeter maturity={{ level, not_applicable_in_level: na }} />);
    const meter = screen.getByTestId("maturity-meter");
    expect(meter).toHaveAttribute("data-bucket", bucket);
    const segments = Array.from(meter.children) as HTMLElement[];
    expect(segments).toHaveLength(4);
    const filled = segments.filter((s) => s.dataset.filled === "true");
    expect(filled).toHaveLength(level);
    for (const s of filled) {
      expect(s.getAttribute("style")).toContain(MATURITY_BUCKET_STYLE[bucket].color);
      expect(s.className).not.toContain("bg-brand");
    }
    // Level 4 has no rule yet: the last segment is never filled.
    expect(segments[3].dataset.filled).toBe("false");
  });

  it.each(Object.entries(MATURITY_BUCKET_STYLE))(
    "spells the %s colour so it renders",
    (_bucket, { color }) => {
      const m = color.match(/^(hsl\()?var\(--([a-z0-9-]+)\)\)?$/);
      expect(m, color).not.toBeNull();
      const kind = spelling(m![2]);
      expect(kind, `--${m![2]} is not an index.css token`).toBeDefined();
      // HSL channels need hsl() around them, or the fill is invalid and the
      // segment draws nothing; a complete colour must not be wrapped.
      expect(Boolean(m![1])).toBe(kind === "channels");
      expect(m![2]).not.toMatch(/^(brand|primary)/);
    },
  );
});
