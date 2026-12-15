// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Type surface for the design rules, so unit tests can import them under tsc. */

export interface DesignRule {
  name: string;
  origin: "bomlens" | "portal";
  re?: RegExp;
  test?: (line: string, file: string) => boolean;
}

export const RULES: DesignRule[];
export const BRAND_ALLOWED_FILES: RegExp[];
export const WEIGHT_EXEMPT_FILES: RegExp[];
export const BRAND_TOKEN: RegExp;
export const MEANING_TINT: RegExp;
export const SURFACE_PADDING: RegExp;

/** Rule names a comment-stripped line breaks; `raw` is read for the ignore marker. */
export function lintLine(code: string, file?: string, raw?: string): string[];
