// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useEffect, useSyncExternalStore } from "react";

import {
  ROW_HEIGHT_PX,
  getDensity,
  setDensity,
  subscribeDensity,
  type Density,
} from "@/lib/tableDensity";

export interface TableDensityState {
  density: Density;
  setDensity: (next: Density) => void;
  /** Row height in px, for a virtual list's estimate. */
  rowHeight: number;
}

/** The reader's table row density, shared by every table and remembered per browser. */
export function useTableDensity(): TableDensityState {
  const density = useSyncExternalStore(subscribeDensity, getDensity, getDensity);
  return { density, setDensity, rowHeight: ROW_HEIGHT_PX[density] };
}

/**
 * Write the density on the root element, where index.css turns it into
 * `--table-row`. Mounted once by the app shell, so every table that draws its
 * rows at `var(--table-row)` follows the choice.
 */
export function useApplyTableDensity(): void {
  const { density } = useTableDensity();
  useEffect(() => {
    document.documentElement.dataset.tableDensity = density;
  }, [density]);
}
