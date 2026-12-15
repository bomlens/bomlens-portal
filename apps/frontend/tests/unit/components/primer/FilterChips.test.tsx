// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Counter and the counted filter chips (design-system principles 1, 2 and 6):
 * a count is its own tabular node, a zero is muted, a chip with no rows
 * cannot be chosen, and the chosen chip is neutral rather than the accent.
 */
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";

import { Counter } from "@/components/primer/Counter";
import { FilterChips } from "@/components/primer/FilterChips";

describe("Counter", () => {
  it("draws the count as one tabular node with its raw value", () => {
    render(<Counter count={1234} data-testid="c" />);
    const node = screen.getByTestId("c");
    expect(node).toHaveTextContent("1,234");
    expect(node).toHaveAttribute("data-value", "1234");
    expect(node.className).toContain("tabular-nums");
    expect(node.className).toContain("font-semibold");
  });

  it("mutes a zero", () => {
    render(<Counter count={0} data-testid="c" />);
    expect(screen.getByTestId("c").className).toContain("text-muted-foreground");
    expect(screen.getByTestId("c").className).not.toContain("font-semibold");
  });
});

describe("FilterChips", () => {
  const options = [
    { value: "all", label: "All", count: 5 },
    { value: "failed", label: "Last run failed", count: 2 },
    { value: "stale", label: "Stale", count: 0 },
  ] as const;

  it("is a labelled group of pressed buttons with counts", () => {
    render(
      <FilterChips
        options={options}
        value="all"
        onChange={() => {}}
        label="Filter by check state"
        data-testid="chips"
      />,
    );
    expect(screen.getByRole("group", { name: "Filter by check state" })).toBeInTheDocument();
    const all = screen.getByTestId("chips-all");
    expect(all).toHaveAttribute("aria-pressed", "true");
    expect(all).toHaveAttribute("data-count", "5");
    expect(screen.getByTestId("chips-failed")).toHaveAttribute("aria-pressed", "false");
    expect(screen.getByTestId("chips-failed")).toHaveTextContent("Last run failed2");
  });

  it("selects in neutral near-black, never the accent", () => {
    render(
      <FilterChips options={options} value="failed" onChange={() => {}} label="x" data-testid="chips" />,
    );
    const chosen = screen.getByTestId("chips-failed");
    expect(chosen.className).toContain("bg-foreground");
    expect(chosen.className).not.toMatch(/brand/);
  });

  it("calls onChange with the chip's value", () => {
    const onChange = vi.fn();
    render(<FilterChips options={options} value="all" onChange={onChange} label="x" data-testid="chips" />);
    fireEvent.click(screen.getByTestId("chips-failed"));
    expect(onChange).toHaveBeenCalledWith("failed");
    // Choosing the chosen chip again changes nothing.
    fireEvent.click(screen.getByTestId("chips-all"));
    expect(onChange).toHaveBeenCalledTimes(1);
  });

  it("dims a chip with no rows and does not let it be chosen", () => {
    const onChange = vi.fn();
    render(<FilterChips options={options} value="all" onChange={onChange} label="x" data-testid="chips" />);
    const stale = screen.getByTestId("chips-stale");
    expect(stale).toBeDisabled();
    expect(stale.className).toContain("opacity-50");
    fireEvent.click(stale);
    expect(onChange).not.toHaveBeenCalled();
  });

  it("keeps a chosen zero chip enabled so the filter can still be read and left", () => {
    render(<FilterChips options={options} value="stale" onChange={() => {}} label="x" data-testid="chips" />);
    expect(screen.getByTestId("chips-stale")).not.toBeDisabled();
    expect(screen.getByTestId("chips-stale")).toHaveAttribute("aria-pressed", "true");
  });
});
