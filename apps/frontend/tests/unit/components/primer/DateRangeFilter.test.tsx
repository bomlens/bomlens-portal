// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it, vi } from "vitest";

import { DateRangeFilter } from "@/components/primer/DateRangeFilter";
import { daysBefore, isIsoDate } from "@/components/primer/dateRange";
import { ListPagination } from "@/components/primer/ListPagination";

describe("DateRangeFilter", () => {
  it("accepts only real calendar days in ISO form", () => {
    expect(isIsoDate("2026-02-28")).toBe(true);
    expect(isIsoDate("2028-02-29")).toBe(true);
    expect(isIsoDate("2026-02-29")).toBe(false);
    expect(isIsoDate("2026-13-01")).toBe(false);
    expect(isIsoDate("2026-1-01")).toBe(false);
    expect(isIsoDate("01/02/2026")).toBe(false);
  });

  it("counts preset days back from the local calendar day", () => {
    const today = new Date(2026, 2, 3); // 3 March, local time
    expect(daysBefore(today, 7)).toBe("2026-02-24");
    expect(daysBefore(today, 30)).toBe("2026-02-01");
  });

  it("names a preset range by its length and sends its first day", async () => {
    const onChange = vi.fn();
    const today = new Date(2026, 2, 3);
    const { rerender } = render(
      <DateRangeFilter
        label="Requested"
        fromLabel="From"
        toLabel="To"
        idPrefix="t"
        from=""
        to=""
        today={today}
        onChange={onChange}
      />,
    );
    expect(screen.getByTestId("t-range")).toHaveTextContent("Any time");
    await userEvent.click(screen.getByTestId("t-range"));
    await userEvent.click(await screen.findByTestId("t-range-7"));
    expect(onChange).toHaveBeenCalledWith({ from: "2026-02-24", to: "" });

    rerender(
      <DateRangeFilter
        label="Requested"
        fromLabel="From"
        toLabel="To"
        idPrefix="t"
        from="2026-02-24"
        to=""
        today={today}
        onChange={onChange}
      />,
    );
    expect(screen.getByTestId("t-range")).toHaveTextContent("Last 7 days");
    expect(screen.queryByTestId("t-from-dt")).toBeNull();
  });

  it("shows the fields for a range that is not a preset", () => {
    render(
      <DateRangeFilter
        label="Requested"
        fromLabel="From"
        toLabel="To"
        idPrefix="t"
        from="2026-01-01"
        to="2026-01-31"
        today={new Date(2026, 2, 3)}
        onChange={() => {}}
      />,
    );
    expect(screen.getByTestId("t-range")).toHaveTextContent("Custom range");
    expect(screen.getByTestId("t-from-dt")).toHaveValue("2026-01-01");
    expect(screen.getByTestId("t-to-dt")).toHaveValue("2026-01-31");
  });
});

describe("ListPagination", () => {
  it("disables the ends and reports the position", async () => {
    const onPrevious = vi.fn();
    const onNext = vi.fn();
    render(
      <ListPagination
        page={1}
        totalPages={3}
        summary="Page 1 of 3"
        onPrevious={onPrevious}
        onNext={onNext}
        previousLabel="Previous"
        nextLabel="Next"
        data-testid="p"
        previousTestId="p-prev"
        nextTestId="p-next"
      />,
    );
    expect(screen.getByRole("navigation", { name: "Pagination" })).toHaveTextContent(
      "Page 1 of 3",
    );
    expect(screen.getByTestId("p-prev")).toHaveAttribute("aria-disabled", "true");
    await userEvent.click(screen.getByTestId("p-next"));
    expect(onNext).toHaveBeenCalledOnce();
    expect(onPrevious).not.toHaveBeenCalled();
  });

  it("wraps its two halves instead of overflowing a phone", () => {
    render(
      <ListPagination
        page={1}
        totalPages={3}
        summary="Page 1 of 3"
        onPrevious={() => {}}
        onNext={() => {}}
        previousLabel="Previous"
        nextLabel="Next"
        start={<span>Rows per page</span>}
        data-testid="p"
      />,
    );
    // The narrow-screen gate (tests/responsive/narrow.spec.ts) measures the
    // real layout; this pins the property it depends on.
    expect(screen.getByTestId("p").className).toContain("flex-wrap");
    expect(screen.getByTestId("p").firstElementChild?.className).toContain(
      "flex-wrap",
    );
  });
});
