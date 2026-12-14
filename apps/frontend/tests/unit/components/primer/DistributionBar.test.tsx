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
});
