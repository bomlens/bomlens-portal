// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors

/** Size of the sparkline in a summary box metric row, in px. */
export const SPARK_W = 64;
export const SPARK_H = 16;

/** SVG polyline points for a sparkline, scaled into the 64 x 16 box. */
export function sparklinePoints(values: readonly number[]): string {
  const finite = values.filter((v) => Number.isFinite(v));
  if (finite.length < 2) return "";
  const min = Math.min(...finite);
  const max = Math.max(...finite);
  const span = max - min || 1;
  const step = SPARK_W / (finite.length - 1);
  return finite
    .map((v, i) => {
      const x = i * step;
      // A flat series sits in the middle rather than on the floor.
      const y = max === min ? SPARK_H / 2 : SPARK_H - 1 - ((v - min) / span) * (SPARK_H - 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    })
    .join(" ");
}
