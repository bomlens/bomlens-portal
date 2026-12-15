// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { ToolName } from "@/features/projects/devsecops/ToolName";

describe("ToolName", () => {
  it("keeps a long tool name on one line with the full text in its tooltip", () => {
    const text = "semgrep-supply-chain-enterprise-edition 1.97.0";
    render(<ToolName text={text} />);
    const el = screen.getByTestId("devsecops-tool-name");
    expect(el).toHaveTextContent(text);
    expect(el).toHaveAttribute("title", text);
    expect(el.className).toContain("truncate");
    expect(el.className).toContain("whitespace-nowrap");
    expect(el.className).toMatch(/\bmax-w-/);
  });

  it("draws nothing for an empty name", () => {
    const { container } = render(<ToolName text=" " />);
    expect(container).toBeEmptyDOMElement();
  });
});
