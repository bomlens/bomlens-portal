// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors

/** The periods the "unused for" filters offer, in days. */
export const UNUSED_DAY_CHOICES = [30, 90, 180] as const;

export type UnusedDays = (typeof UNUSED_DAY_CHOICES)[number];

export const DEFAULT_UNUSED_DAYS: UnusedDays = 90;

/** A `unused_days` URL value the filter can show, or null. */
export function parseUnusedDays(raw: string | null): UnusedDays | null {
  return UNUSED_DAY_CHOICES.find((days) => String(days) === raw) ?? null;
}
