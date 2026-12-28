import { renderHook } from "@testing-library/react";
import { describe, expect, it } from "vitest";

import { usePagesWhileLoading } from "@/hooks/usePagesWhileLoading";

const LOADING = { isLoading: true, isSuccess: false };
const LOADED = { isLoading: false, isSuccess: true };
const FAILED = { isLoading: false, isSuccess: false };

function start() {
  return renderHook(
    ({ query, pages, list }) => usePagesWhileLoading(query, pages, list),
    { initialProps: { query: LOADED, pages: 3, list: "a" } },
  );
}

describe("usePagesWhileLoading", () => {
  it("shows the last count while another page of the list loads", () => {
    const { result, rerender } = start();
    expect(result.current).toBe(3);
    rerender({ query: LOADING, pages: 1, list: "a" });
    expect(result.current).toBe(3);
    rerender({ query: LOADED, pages: 2, list: "a" });
    expect(result.current).toBe(2);
  });

  it("does not show the count of another list", () => {
    const { result, rerender } = start();
    rerender({ query: LOADING, pages: 1, list: "b" });
    expect(result.current).toBe(1);
  });

  it("forgets the count when a load fails, also for the retry", () => {
    const { result, rerender } = start();
    rerender({ query: LOADING, pages: 1, list: "a" });
    rerender({ query: FAILED, pages: 1, list: "a" });
    expect(result.current).toBe(1);
    rerender({ query: LOADING, pages: 1, list: "a" });
    expect(result.current).toBe(1);
  });
});
