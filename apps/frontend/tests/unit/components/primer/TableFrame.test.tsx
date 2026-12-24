// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * TableFrame: the frame and fixed parts of a plain table (design-system
 * principle 12, BomLens components-table.css).
 */
import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { TableFrame } from "@/components/primer/TableFrame";

describe("TableFrame", () => {
  it("fixes the header by default and scrolls sideways rather than clipping", () => {
    render(
      <TableFrame data-testid="frame">
        <table />
      </TableFrame>,
    );
    const frame = screen.getByTestId("frame");
    expect(frame.className).toContain("table-sticky-head");
    expect(frame.className).not.toContain("table-sticky-first");
    // A table wider than a phone must stay reachable: clipping it hid the
    // right-hand columns of the scans and users lists at 390 px.
    expect(frame.className).toContain("overflow-auto");
    expect(frame.className).not.toContain("overflow-x-clip");
    expect(frame.className).toContain("rounded-md");
    // Its fixed cells must not paint over an open dialog.
    expect(frame.className.split(" ")).toContain("isolate");
  });

  it("scrolls sideways when the first column is fixed, or when it has a height", () => {
    const { rerender } = render(
      <TableFrame stickyFirstColumn data-testid="frame">
        <table />
      </TableFrame>,
    );
    expect(screen.getByTestId("frame").className).toContain("table-sticky-first");
    expect(screen.getByTestId("frame").className).toContain("overflow-auto");
    rerender(
      <TableFrame maxHeight="60vh" stickyHeader={false} data-testid="frame">
        <table />
      </TableFrame>,
    );
    expect(screen.getByTestId("frame").style.maxHeight).toBe("60vh");
    expect(screen.getByTestId("frame").className).not.toContain("table-sticky-head");
  });
});
