// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The dashboard's right column is 340 px wide. Its summary boxes put a hint
 * on the right of the head, and a hint that does not fit beside the title
 * wraps under it, which the DA-5 screen pair comparison found on both boxes.
 * jsdom measures no text, so the budget is in characters: title plus hint
 * must stay within what fits beside each other in that column at the head's
 * sizes (14 px title, 12 px hint). The budgets were set from the copy that
 * fits in the CI capture, with a margin.
 */
import { describe, expect, it } from "vitest";

import en from "@/locales/en/dashboard.json";
import ko from "@/locales/ko/dashboard.json";

/** Characters of title and hint together that fit on one head line. */
const BUDGET = { en: 40, ko: 16 } as const;

const PAIRS = [
  ["severity_heading", "hint_severity"],
  ["license_heading", "hint_license"],
] as const;

describe("dashboard right-column box heads", () => {
  it.each([
    ["en", en],
    ["ko", ko],
  ] as const)("keep title and hint on one line in %s", (lang, catalog) => {
    for (const [title, hint] of PAIRS) {
      const length = catalog.chart[title].length + catalog.chart[hint].length;
      expect({ key: hint, length }).toEqual({
        key: hint,
        length: Math.min(length, BUDGET[lang]),
      });
    }
  });
});
