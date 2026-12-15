// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { PathText } from "@/components/PathText";

describe("PathText", () => {
  it("offers a line break after each slash and nowhere else", () => {
    render(<PathText path="docs/security/AGENTS.md" data-testid="p" />);
    const el = screen.getByTestId("p");
    // Copying the path gives the path back unchanged.
    expect(el.textContent).toBe("docs/security/AGENTS.md");
    const breaks = el.querySelectorAll("wbr");
    expect(breaks).toHaveLength(2);
    for (const wbr of breaks) {
      expect(wbr.previousSibling?.textContent?.endsWith("/")).toBe(true);
    }
    // Not cut at any character: only an over-long segment may break inside.
    expect(el.className).toContain("break-words");
    expect(el.className).not.toContain("break-all");
  });

  it("draws a bare name with no break at all", () => {
    render(<PathText path="README.md" data-testid="p" />);
    expect(screen.getByTestId("p").querySelector("wbr")).toBeNull();
  });
});
