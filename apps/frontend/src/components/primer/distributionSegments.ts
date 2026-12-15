// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import type { DistributionSegment } from "@/components/primer/DistributionBar";
import { LICENSE_CLASS_MARKER_COLOR } from "@/components/primer/LicenseClassLabel";
import {
  LICENSE_CLASS_SHAPE,
  SEVERITY_SHAPE,
  type LicenseClassKey,
  type SeverityKey,
} from "@/components/primer/Marker";
import { SEVERITY_MARKER_COLOR } from "@/components/primer/SeverityLabel";

/**
 * Narrowest legend cell: room for the shape, a gap and the widest count the
 * narrow-screen gate writes into every number ("9,999,999", semibold 14 px
 * tabular figures, about 76 px), plus the cell's own padding.
 */
export const LEGEND_CELL_MIN_WIDTH = "6rem";

/** The grades a severity bar shows, most urgent first (BomLens order, Info added). */
export const SEVERITY_BAR_ORDER: readonly SeverityKey[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "unknown",
];

export const LICENSE_CLASS_BAR_ORDER: readonly LicenseClassKey[] = [
  "forbidden",
  "conditional",
  "unknown",
  "allowed",
];

/** What an entry does when chosen: a route, a handler, or the current selection. */
export interface SegmentTarget<K extends string> {
  to?: (key: K) => string;
  onSelect?: (key: K) => void;
  selected?: K | null;
}

function segments<K extends string>(
  order: readonly K[],
  counts: Partial<Record<K, number>>,
  word: (key: K) => string,
  shape: Readonly<Record<K, DistributionSegment["shape"]>>,
  color: Readonly<Record<K, string>>,
  target: SegmentTarget<K>,
): DistributionSegment[] {
  return order.map((key) => ({
    key,
    label: word(key),
    count: counts[key] ?? 0,
    color: color[key],
    shape: shape[key],
    to: target.to?.(key),
    onSelect: target.onSelect ? () => target.onSelect?.(key) : undefined,
    selected: target.selected === undefined ? undefined : target.selected === key,
  }));
}

/** Severity segments for a DistributionBar, with the grade shapes and colours. */
export function severitySegments(
  counts: Partial<Record<SeverityKey, number>>,
  word: (key: SeverityKey) => string,
  target: SegmentTarget<SeverityKey> = {},
  order: readonly SeverityKey[] = SEVERITY_BAR_ORDER,
): DistributionSegment[] {
  return segments(order, counts, word, SEVERITY_SHAPE, SEVERITY_MARKER_COLOR, target);
}

/** Licence class segments for a DistributionBar, with the class shapes and colours. */
export function licenseClassSegments(
  counts: Partial<Record<LicenseClassKey, number>>,
  word: (key: LicenseClassKey) => string,
  target: SegmentTarget<LicenseClassKey> = {},
  order: readonly LicenseClassKey[] = LICENSE_CLASS_BAR_ORDER,
): DistributionSegment[] {
  return segments(order, counts, word, LICENSE_CLASS_SHAPE, LICENSE_CLASS_MARKER_COLOR, target);
}
