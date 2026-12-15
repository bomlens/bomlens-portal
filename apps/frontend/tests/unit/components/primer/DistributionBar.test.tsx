// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * DistributionBar: an 8 px segmented bar and a legend of shape, number and
 * label, where a zero is dimmed and a count filters (design-system
 * principle 5).
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";

import { DistributionBar } from "@/components/primer/DistributionBar";
import {
  LEGEND_CELL_MIN_WIDTH,
  licenseClassSegments,
  severitySegments,
} from "@/components/primer/distributionSegments";

const word = (k: string) => k.charAt(0).toUpperCase() + k.slice(1);

function Where() {
  const l = useLocation();
  return <p data-testid="where">{l.pathname + l.search}</p>;
}

function renderBar(ui: React.ReactNode) {
  return render(
    <MemoryRouter>
      <Routes>
        <Route path="*" element={<>{ui}<Where /></>} />
      </Routes>
    </MemoryRouter>,
  );
}

describe("DistributionBar", () => {
  it("draws one segment per non-zero class, sized by its count", () => {
    const onSelect = vi.fn();
    renderBar(
      <DistributionBar
        label="Severity distribution"
        segments={severitySegments({ critical: 1, high: 3, medium: 0 }, word, { onSelect })}
        data-testid="sev"
      />,
    );
    const bar = screen.getByTestId("sev-bar");
    expect(bar.className).toContain("h-2");
    expect(bar.className).toContain("rounded-full");
    expect(bar).toHaveAttribute("role", "img");
    expect(bar).toHaveAttribute(
      "aria-label",
      "Severity distribution: Critical 1, High 3, Medium 0, Low 0, Info 0, Unknown 0",
    );
    const segments = bar.querySelectorAll("[data-testid^='sev-segment-']");
    expect(Array.from(segments).map((s) => s.getAttribute("data-testid"))).toEqual([
      "sev-segment-critical",
      "sev-segment-high",
    ]);
    expect((segments[1] as HTMLElement).style.flexGrow).toBe("3");
    expect((segments[0] as HTMLElement).style.backgroundColor).toBe("var(--risk-critical)");
  });

  it("lists every class with shape, number and label, and filters on a count", () => {
    const onSelect = vi.fn();
    renderBar(
      <DistributionBar
        label="Severity distribution"
        segments={severitySegments({ critical: 1, high: 3 }, word, { onSelect, selected: "high" })}
        data-testid="sev"
      />,
    );
    const high = screen.getByTestId("sev-legend-high");
    expect(high.tagName).toBe("BUTTON");
    expect(high).toHaveAttribute("aria-pressed", "true");
    expect(screen.getByTestId("sev-legend-critical")).toHaveAttribute("aria-pressed", "false");
    expect(high.querySelector("svg")).toHaveAttribute("data-marker", "triangle");
    const count = screen.getByTestId("sev-legend-high-count");
    expect(count.className).toContain("tabular-nums");
    expect(count.textContent).toBe("3");
    expect(high).toHaveTextContent("High");
    fireEvent.click(high);
    expect(onSelect).toHaveBeenCalledWith("high");
  });

  it("dims a zero entry and makes it inert", () => {
    const onSelect = vi.fn();
    renderBar(
      <DistributionBar
        label="Severity distribution"
        segments={severitySegments({ critical: 1 }, word, { onSelect })}
        data-testid="sev"
      />,
    );
    const low = screen.getByTestId("sev-legend-low");
    expect(low.tagName).toBe("SPAN");
    expect(low).toHaveAttribute("aria-disabled", "true");
    expect(low.className).toContain("opacity-50");
    fireEvent.click(low);
    expect(onSelect).not.toHaveBeenCalled();
  });

  it("links an entry to a filtered list", () => {
    renderBar(
      <DistributionBar
        label="Licences"
        legend="chips"
        segments={licenseClassSegments({ forbidden: 2, allowed: 8 }, word, {
          to: (k) => `/components?license_category=${k}`,
        })}
        data-testid="lic"
      />,
    );
    const forbidden = screen.getByTestId("lic-legend-forbidden");
    expect(forbidden.tagName).toBe("A");
    expect(forbidden.className).toContain("rounded-full");
    expect(forbidden.querySelector("svg")).toHaveAttribute("data-marker", "plus");
    fireEvent.click(forbidden);
    expect(screen.getByTestId("where")).toHaveTextContent("/components?license_category=forbidden");
  });

  it("draws an empty bar when every count is zero", () => {
    renderBar(
      <DistributionBar label="Severity" segments={severitySegments({}, word)} data-testid="sev" />,
    );
    expect(screen.getByTestId("sev-bar").children).toHaveLength(0);
  });

  it("selects a chip in neutral near-black, never the accent", () => {
    renderBar(
      <DistributionBar
        label="Licences"
        legend="chips"
        segments={licenseClassSegments({ forbidden: 2 }, word, {
          onSelect: () => undefined,
          selected: "forbidden",
        })}
        data-testid="lic"
      />,
    );
    const chip = screen.getByTestId("lic-legend-forbidden");
    expect(chip.className).toContain("bg-foreground");
    expect(chip.className).not.toMatch(/brand|primary/);
  });

  describe("legend wraps inside its box (narrow-screen gate, widened numbers)", () => {
    // jsdom does no layout, so this pins the two things the layout depends
    // on: the cells are sized by a minimum width rather than one column per
    // class, and that minimum holds the widest number the narrow-screen gate
    // writes into every numeric node. The gate itself measures the real page
    // in CI (tests/responsive/narrow.spec.ts, "dashboard (widened)").
    const WIDEST_NUMBER = "9,999,999";
    const REM = 16;
    // Inter at 14 px semibold with tabular figures: a digit advances about
    // 0.62 em and a comma about 0.28 em. Rounded up, not down.
    const DIGIT_EM = 0.62;
    const COMMA_EM = 0.28;
    const FONT_PX = 14;
    const MARKER_PX = 10;
    const GAP_PX = 4; // gap-1 between the shape and the number
    const PADDING_PX = 4; // px-0.5 on both sides of the cell

    function requiredCellWidth(text: string): number {
      const digits = text.replace(/[^0-9]/g, "").length;
      const commas = text.replace(/[^,]/g, "").length;
      const textPx = (digits * DIGIT_EM + commas * COMMA_EM) * FONT_PX;
      return Math.ceil(textPx + MARKER_PX + GAP_PX + PADDING_PX);
    }

    function cellMinWidthPx(): number {
      const match = /^([\d.]+)rem$/.exec(LEGEND_CELL_MIN_WIDTH);
      expect(match, "LEGEND_CELL_MIN_WIDTH is a rem length").not.toBeNull();
      return Number(match![1]) * REM;
    }

    it("lays the cells out as many columns as fit, not one per class", () => {
      renderBar(
        <DistributionBar
          label="Severity distribution"
          segments={severitySegments(
            { critical: 9999999, high: 1, medium: 0, low: 2, info: 0, none: 3 },
            word,
            {},
            ["critical", "high", "medium", "low", "info", "none"],
          )}
          data-testid="sev"
        />,
      );
      const legend = screen.getByTestId("sev-legend");
      expect(legend.style.gridTemplateColumns).toBe(
        `repeat(auto-fit, minmax(${LEGEND_CELL_MIN_WIDTH}, 1fr))`,
      );
      // The old template named the class count, which is what pushed six
      // cells past a 340 px box.
      expect(legend.style.gridTemplateColumns).not.toContain("repeat(6");
      // A label longer than its cell ends in an ellipsis instead of spilling.
      const label = screen.getByTestId("sev-legend-none").lastElementChild;
      expect(label?.className).toMatch(/\bmax-w-full\b/);
      expect(label?.className).toMatch(/\btruncate\b/);
    });

    it("gives each cell room for the widest number the gate writes", () => {
      expect(cellMinWidthPx()).toBeGreaterThanOrEqual(requiredCellWidth(WIDEST_NUMBER));
    });

    it("fits three cells in a row in the dashboard's 340 px column and on a 390 px phone", () => {
      // 340 px box minus its 1 px borders and 16 px padding each side; a
      // 390 px phone minus the page's 24 px gutters, the borders and padding.
      const inner = [340 - 2 - 32, 390 - 48 - 2 - 32];
      for (const width of inner) {
        const columns = Math.floor((width + 2) / (cellMinWidthPx() + 2));
        expect(columns).toBeGreaterThanOrEqual(3);
        // Six classes wrap to two rows rather than running past the edge.
        expect(Math.ceil(6 / columns)).toBeLessThanOrEqual(2);
      }
    });

    it("lets the chip row wrap and keeps each chip within the box", () => {
      renderBar(
        <DistributionBar
          label="License classification"
          legend="chips"
          segments={licenseClassSegments(
            { forbidden: 9999999, conditional: 9999999, unknown: 9999999, allowed: 9999999 },
            word,
          )}
          data-testid="lic"
        />,
      );
      expect(screen.getByTestId("lic-legend").className).toContain("flex-wrap");
      expect(screen.getByTestId("lic-legend-allowed").className).toMatch(/\bmax-w-full\b/);
    });
  });
});
