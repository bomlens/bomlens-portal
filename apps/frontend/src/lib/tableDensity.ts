// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors

/**
 * Row density of the tables, and how the choice survives a reload. The
 * BomLens lib/tableDensity.ts, with a small store on top so every table on
 * the screen follows a change at once.
 *
 * Two steps, not a free size: compact rows are 32 px, comfortable rows 40 px
 * (the portal's default, design-system "Table"). The choice is one
 * preference for every table: a reader who wants dense rows wants them on
 * every list. It is browser-local, like the column choice.
 *
 * Tables read it through the `--table-row` variable: the root element carries
 * `data-table-density`, and index.css sets `--table-row` from it, so a row
 * drawn at `height: var(--table-row)` follows without knowing about this
 * module (see `useApplyTableDensity`).
 */
export type Density = "compact" | "comfortable";

export const DENSITIES: readonly Density[] = ["compact", "comfortable"];
export const DEFAULT_DENSITY: Density = "comfortable";

/** localStorage key. */
export const DENSITY_KEY = "table-density";

/** Row height of each step, in px, for a virtual list that estimates heights. */
export const ROW_HEIGHT_PX: Readonly<Record<Density, number>> = {
  compact: 32,
  comfortable: 40,
};

/** The part of `Storage` the store needs, injectable for tests. */
export interface DensityStorage {
  getItem(key: string): string | null;
  setItem(key: string, value: string): void;
}

function defaultStorage(): DensityStorage | null {
  try {
    return typeof window !== "undefined" && window.localStorage ? window.localStorage : null;
  } catch {
    return null;
  }
}

/** A stored value is trusted only if it is one of the two known steps. */
export function parseDensity(raw: string | null | undefined): Density {
  return DENSITIES.find((d) => d === raw) ?? DEFAULT_DENSITY;
}

export function readDensity(storage: DensityStorage | null = defaultStorage()): Density {
  if (!storage) return DEFAULT_DENSITY;
  try {
    return parseDensity(storage.getItem(DENSITY_KEY));
  } catch {
    return DEFAULT_DENSITY;
  }
}

/** Silent when storage is unavailable: the choice then lasts for the session. */
export function writeDensity(density: Density, storage: DensityStorage | null = defaultStorage()): void {
  if (!storage) return;
  try {
    storage.setItem(DENSITY_KEY, density);
  } catch {
    // Out of quota or blocked.
  }
}

let current: Density | null = null;
const listeners = new Set<() => void>();

export function getDensity(): Density {
  if (current === null) current = readDensity();
  return current;
}

export function setDensity(next: Density): void {
  current = next;
  writeDensity(next);
  listeners.forEach((fn) => fn());
}

/** Subscribe to changes, including a change made in another tab. */
export function subscribeDensity(listener: () => void): () => void {
  listeners.add(listener);
  const onStorage = (event: StorageEvent) => {
    if (event.key !== DENSITY_KEY) return;
    current = parseDensity(event.newValue);
    listener();
  };
  if (typeof window !== "undefined") window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(listener);
    if (typeof window !== "undefined") window.removeEventListener("storage", onStorage);
  };
}

/** Forget the cached value, so the next read goes to storage. For tests. */
export function resetDensityCache(): void {
  current = null;
}
