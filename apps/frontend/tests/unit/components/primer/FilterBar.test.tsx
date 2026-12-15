// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * FilterBar, ViewMenu, applied filter chips, the shared density and row
 * actions (design-system principle 12).
 */
import { act, fireEvent, render, renderHook, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AppliedFilterChips } from "@/components/primer/AppliedFilterChips";
import { FilterBar } from "@/components/primer/FilterBar";
import { ROW_ACTIONS_ROW_CLASS, RowActions } from "@/components/primer/RowActions";
import { useApplyTableDensity, useTableDensity } from "@/hooks/useTableDensity";
import { DENSITY_KEY, resetDensityCache, setDensity } from "@/lib/tableDensity";

afterEach(() => {
  window.localStorage.removeItem(DENSITY_KEY);
  resetDensityCache();
  delete document.documentElement.dataset.tableDensity;
});

describe("FilterBar", () => {
  it("puts search, filters, View and Export on one row", () => {
    const onChange = vi.fn();
    render(
      <FilterBar
        search={{ value: "", onChange, label: "Search components" }}
        filters={<button data-testid="licence-filter">License</button>}
        exportAction={<button data-testid="export">Export CSV</button>}
      />,
    );
    const row = screen.getByTestId("filter-bar-row");
    expect(row).toHaveAttribute("role", "group");
    expect(row).toHaveAccessibleName("Filters");
    const search = screen.getByRole("searchbox", { name: "Search components" });
    expect(row).toContainElement(search);
    expect(row).toContainElement(screen.getByTestId("licence-filter"));
    const end = screen.getByTestId("filter-bar-end");
    expect(end.className).toContain("ml-auto");
    expect(end).toContainElement(screen.getByTestId("filter-bar-view-trigger"));
    expect(end).toContainElement(screen.getByTestId("export"));
    // View comes before Export, as in BomLens.
    const order = Array.from(end.querySelectorAll("[data-testid]")).map((n) => n.getAttribute("data-testid"));
    expect(order.indexOf("filter-bar-view-trigger")).toBeLessThan(order.indexOf("export"));
    fireEvent.change(search, { target: { value: "openssl" } });
    expect(onChange).toHaveBeenCalledWith("openssl");
  });

  it("draws no chip row when nothing is filtered, and chips when something is", () => {
    const { rerender } = render(<FilterBar view={false} />);
    expect(screen.queryByTestId("filter-bar-applied")).toBeNull();
    expect(screen.queryByTestId("filter-bar-end")).toBeNull();
    const onRemove = vi.fn();
    rerender(<FilterBar view={false} applied={[{ id: "sev", label: "Severity: High", onRemove }]} />);
    expect(screen.getByTestId("filter-bar-applied")).toHaveTextContent("Severity: High");
  });
});

describe("AppliedFilterChips", () => {
  it("removes one filter, or all of them", () => {
    const a = vi.fn();
    const b = vi.fn();
    const clear = vi.fn();
    render(
      <AppliedFilterChips
        filters={[
          { id: "sev", label: "Severity: High", onRemove: a },
          { id: "lic", label: "License: MIT", onRemove: b },
        ]}
        onClearAll={clear}
      />,
    );
    fireEvent.click(screen.getByRole("button", { name: "Remove filter: License: MIT" }));
    expect(b).toHaveBeenCalledTimes(1);
    expect(a).not.toHaveBeenCalled();
    fireEvent.click(screen.getByTestId("applied-filters-clear"));
    expect(clear).toHaveBeenCalledTimes(1);
  });

  it("offers Clear all only when there is more than one filter", () => {
    render(
      <AppliedFilterChips
        filters={[{ id: "sev", label: "Severity: High", onRemove: () => undefined }]}
        onClearAll={() => undefined}
      />,
    );
    expect(screen.queryByTestId("applied-filters-clear")).toBeNull();
  });
});

describe("ViewMenu", () => {
  it("sets the shared density and remembers it", async () => {
    render(<FilterBar view={{}} />);
    fireEvent.click(screen.getByTestId("filter-bar-view-trigger"));
    const compact = await screen.findByTestId("filter-bar-view-density-compact");
    expect(compact).toHaveTextContent("Compact (32 px)");
    expect(screen.getByTestId("filter-bar-view-density-comfortable")).toHaveAttribute("aria-checked", "true");
    fireEvent.click(compact);
    expect(window.localStorage.getItem(DENSITY_KEY)).toBe("compact");
  });

  it("toggles an optional column and never a required one", async () => {
    const onColumnsChange = vi.fn();
    render(
      <FilterBar
        view={{
          columns: [
            { id: "name", label: "Name", required: true },
            { id: "epss", label: "EPSS" },
          ],
          visibleColumns: new Set(["name", "epss"]),
          onColumnsChange,
        }}
      />,
    );
    fireEvent.click(screen.getByTestId("filter-bar-view-trigger"));
    fireEvent.click(await screen.findByTestId("filter-bar-view-column-epss"));
    expect(onColumnsChange).toHaveBeenLastCalledWith(new Set(["name"]));
    const name = screen.getByTestId("filter-bar-view-column-name");
    // The disabled item is the one guard: selecting it does nothing.
    expect(name).toHaveAttribute("aria-disabled", "true");
    fireEvent.click(name);
    expect(onColumnsChange).toHaveBeenCalledTimes(1);
  });
});

describe("table density hooks", () => {
  it("gives every table the same density and row height", () => {
    const one = renderHook(() => useTableDensity());
    const two = renderHook(() => useTableDensity());
    expect(one.result.current.rowHeight).toBe(40);
    act(() => one.result.current.setDensity("compact"));
    expect(two.result.current.density).toBe("compact");
    expect(two.result.current.rowHeight).toBe(32);
  });

  it("writes the choice on the root element for the --table-row variable", () => {
    renderHook(() => useApplyTableDensity());
    expect(document.documentElement.dataset.tableDensity).toBe("comfortable");
    act(() => setDensity("compact"));
    expect(document.documentElement.dataset.tableDensity).toBe("compact");
  });
});

describe("RowActions", () => {
  it("fades the actions until the row is hovered or focused, and keeps them reachable", () => {
    render(
      <table>
        <tbody>
          <tr className={ROW_ACTIONS_ROW_CLASS}>
            <td>
              <RowActions data-testid="actions">
                <button type="button">Open</button>
              </RowActions>
            </td>
          </tr>
        </tbody>
      </table>,
    );
    const actions = screen.getByTestId("actions");
    expect(actions.className).toContain("opacity-0");
    expect(actions.className).toContain("group-hover/row:opacity-100");
    expect(actions.className).toContain("group-focus-within/row:opacity-100");
    expect(actions.className).toContain("[@media(hover:none)]:opacity-100");
    expect(ROW_ACTIONS_ROW_CLASS).toBe("group/row");
    // Faded, not removed: the button is still in the tab order.
    expect(screen.getByRole("button", { name: "Open" })).not.toHaveAttribute("tabindex", "-1");
  });
  it("wraps its row and its end group instead of overflowing a phone", () => {
    render(<FilterBar search={{ value: "", onChange: () => {}, label: "Search" }} />);
    expect(screen.getByTestId("filter-bar-row").className).toContain("flex-wrap");
    expect(screen.getByTestId("filter-bar-end").className).toContain("flex-wrap");
  });
});
