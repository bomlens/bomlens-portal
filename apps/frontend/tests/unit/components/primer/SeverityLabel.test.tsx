// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * SeverityLabel and LicenseClassLabel: shape plus word, never colour alone
 * (design-system "Severity shapes").
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { LicenseClassLabel } from "@/components/primer/LicenseClassLabel";
import {
  LICENSE_CLASS_SHAPE,
  SEVERITY_SHAPE,
  type LicenseClassKey,
  type SeverityKey,
} from "@/components/primer/Marker";
import { SeverityLabel } from "@/components/primer/SeverityLabel";

const GRADES: [SeverityKey, string, string][] = [
  ["critical", "Critical", "diamond"],
  ["high", "High", "triangle"],
  ["medium", "Medium", "circle"],
  ["low", "Low", "square"],
  ["info", "Info", "ring"],
  ["none", "None", "dash"],
  ["unknown", "Unknown", "dash"],
];

describe("SeverityLabel", () => {
  it.each(GRADES)("draws %s as its word and the %s shape", (severity, word, shape) => {
    render(<SeverityLabel severity={severity} data-testid="label" />);
    const label = screen.getByTestId("label");
    expect(label).toHaveAttribute("data-severity", severity);
    expect(label).toHaveTextContent(word);
    const marker = label.querySelector("svg");
    expect(marker).toHaveAttribute("data-marker", shape);
    expect(marker).toHaveAttribute("aria-hidden", "true");
  });

  it("gives every grade a shape of the agreed order", () => {
    expect(SEVERITY_SHAPE).toEqual({
      critical: "diamond",
      high: "triangle",
      medium: "circle",
      low: "square",
      info: "ring",
      none: "dash",
      unknown: "dash",
    });
  });

  it("puts the count in its own tabular number node", () => {
    render(<SeverityLabel severity="high" count={1234} data-testid="label" />);
    const count = screen.getByTestId("label").querySelector("[data-severity-count]");
    expect(count).not.toBeNull();
    expect(count?.className).toContain("tabular-nums");
    // One text node holding only digits, so the narrow-screen gate can widen it.
    expect(count?.childNodes).toHaveLength(1);
    expect(count?.textContent).toBe("1,234");
  });

  it("renders no count node without a count", () => {
    render(<SeverityLabel severity="high" data-testid="label" />);
    expect(screen.getByTestId("label").querySelector("[data-severity-count]")).toBeNull();
  });

  it("outlines in the grade colour and writes the word in its foreground shade", () => {
    render(<SeverityLabel severity="medium" data-testid="label" />);
    const label = screen.getByTestId("label");
    expect(label.className).toContain("border-risk-medium");
    expect(label.className).toContain("text-risk-medium-foreground");
    // Outlined, not a painted tint.
    expect(label.className).not.toMatch(/\bbg-risk-/);
    expect(label.querySelector("svg")?.getAttribute("style")).toContain("var(--risk-medium)");
  });

  it("drops the outline colour when quiet, except for Critical", () => {
    const { rerender } = render(<SeverityLabel severity="high" quiet data-testid="label" />);
    expect(screen.getByTestId("label").className).toContain("border-border");
    expect(screen.getByTestId("label").className).toContain("text-risk-high-foreground");
    rerender(<SeverityLabel severity="critical" quiet data-testid="label" />);
    expect(screen.getByTestId("label").className).toContain("border-risk-critical");
    expect(screen.getByTestId("label").className).not.toContain("border-border");
  });

  it("puts the colour on the shape only when plain, Critical's word in body text", () => {
    const { rerender } = render(<SeverityLabel severity="high" plain data-testid="label" />);
    let label = screen.getByTestId("label");
    expect(label.className).toContain("border-transparent");
    expect(label.className).toContain("text-muted-foreground");
    expect(label.className).not.toMatch(/border-risk-|text-risk-/);
    expect(label.querySelector("svg")?.getAttribute("style")).toContain("var(--risk-high)");
    expect(label).toHaveTextContent("High");
    rerender(<SeverityLabel severity="critical" plain data-testid="label" />);
    label = screen.getByTestId("label");
    expect(label.className).toContain("text-foreground");
    expect(label.className).not.toMatch(/text-muted-foreground|border-risk-|text-risk-/);
    expect(label.querySelector("svg")?.getAttribute("style")).toContain("var(--risk-critical)");
  });
});

const CLASSES: [LicenseClassKey, string, string][] = [
  ["forbidden", "Forbidden", "plus"],
  ["conditional", "Conditional", "hexagon"],
  ["allowed", "Allowed", "ring"],
  ["unknown", "Unknown", "dash"],
];

describe("LicenseClassLabel", () => {
  it.each(CLASSES)("draws %s as its name and the %s shape", (licenseClass, word, shape) => {
    render(<LicenseClassLabel licenseClass={licenseClass} data-testid="lic" />);
    const label = screen.getByTestId("lic");
    expect(label).toHaveAttribute("data-license-class", licenseClass);
    expect(label).toHaveTextContent(word);
    expect(label.querySelector("svg")).toHaveAttribute("data-marker", shape);
  });

  it("uses shapes apart from the severity set for the classes that need attention", () => {
    const severityShapes = new Set(Object.values(SEVERITY_SHAPE));
    expect(severityShapes.has(LICENSE_CLASS_SHAPE.forbidden)).toBe(false);
    expect(severityShapes.has(LICENSE_CLASS_SHAPE.conditional)).toBe(false);
  });

  it("colours a forbidden licence with the danger status, not the Critical grade", () => {
    render(<LicenseClassLabel licenseClass="forbidden" count={3} data-testid="lic" />);
    const label = screen.getByTestId("lic");
    expect(label.className).toContain("text-status-danger-foreground");
    expect(label.className).not.toContain("risk-critical");
    expect(label.querySelector(".tabular-nums")?.textContent).toBe("3");
  });

  it("puts the colour on the shape only when plain, Forbidden's word in body text", () => {
    const { rerender } = render(<LicenseClassLabel licenseClass="conditional" plain data-testid="lic" />);
    let label = screen.getByTestId("lic");
    expect(label.className).toContain("border-transparent");
    expect(label.className).toContain("text-muted-foreground");
    expect(label.className).not.toMatch(/border-status-|text-status-/);
    expect(label.querySelector("svg")?.getAttribute("style")).toContain("var(--status-warning-foreground)");
    rerender(<LicenseClassLabel licenseClass="forbidden" plain data-testid="lic" />);
    label = screen.getByTestId("lic");
    expect(label.className).toContain("text-foreground");
    expect(label.className).not.toMatch(/text-muted-foreground|border-status-|text-status-/);
    expect(label.querySelector("svg")?.getAttribute("style")).toContain("var(--status-danger)");
  });
});
