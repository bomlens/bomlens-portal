// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Table density: two steps, one shared preference, kept in browser storage
 * (design-system principle 12, the BomLens lib/tableDensity.ts).
 */
import { afterEach, describe, expect, it, vi } from "vitest";

import {
  DEFAULT_DENSITY,
  DENSITY_KEY,
  ROW_HEIGHT_PX,
  getDensity,
  parseDensity,
  readDensity,
  resetDensityCache,
  setDensity,
  subscribeDensity,
  writeDensity,
  type DensityStorage,
} from "@/lib/tableDensity";

function memory(initial: Record<string, string> = {}): DensityStorage & { data: Record<string, string> } {
  const data = { ...initial };
  return {
    data,
    getItem: (k) => (k in data ? data[k] : null),
    setItem: (k, v) => {
      data[k] = v;
    },
  };
}

afterEach(() => {
  window.localStorage.removeItem(DENSITY_KEY);
  resetDensityCache();
});

describe("table density", () => {
  it("has two steps, 32 and 40 px, and defaults to 40", () => {
    expect(ROW_HEIGHT_PX).toEqual({ compact: 32, comfortable: 40 });
    expect(DEFAULT_DENSITY).toBe("comfortable");
  });

  it("trusts only a known stored value", () => {
    expect(parseDensity("compact")).toBe("compact");
    expect(parseDensity("comfortable")).toBe("comfortable");
    expect(parseDensity("huge")).toBe("comfortable");
    expect(parseDensity(null)).toBe("comfortable");
  });

  it("reads and writes through the storage it is given", () => {
    const store = memory();
    writeDensity("compact", store);
    expect(store.data[DENSITY_KEY]).toBe("compact");
    expect(readDensity(store)).toBe("compact");
    expect(readDensity(null)).toBe("comfortable");
  });

  it("falls back to the default when storage throws", () => {
    const broken: DensityStorage = {
      getItem: () => {
        throw new Error("blocked");
      },
      setItem: () => {
        throw new Error("quota");
      },
    };
    expect(readDensity(broken)).toBe("comfortable");
    expect(() => writeDensity("compact", broken)).not.toThrow();
  });

  it("remembers a choice across a reload and tells subscribers", () => {
    const listener = vi.fn();
    const unsubscribe = subscribeDensity(listener);
    setDensity("compact");
    expect(listener).toHaveBeenCalledTimes(1);
    expect(window.localStorage.getItem(DENSITY_KEY)).toBe("compact");
    resetDensityCache();
    expect(getDensity()).toBe("compact");
    unsubscribe();
    setDensity("comfortable");
    expect(listener).toHaveBeenCalledTimes(1);
  });

  it("follows a change made in another tab", () => {
    const listener = vi.fn();
    const unsubscribe = subscribeDensity(listener);
    window.dispatchEvent(new StorageEvent("storage", { key: DENSITY_KEY, newValue: "compact" }));
    expect(listener).toHaveBeenCalledTimes(1);
    expect(getDensity()).toBe("compact");
    window.dispatchEvent(new StorageEvent("storage", { key: "other", newValue: "x" }));
    expect(listener).toHaveBeenCalledTimes(1);
    unsubscribe();
  });
});
