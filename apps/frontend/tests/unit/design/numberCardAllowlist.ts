// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Number cards that existed when the detector was introduced (design
 * principle 1). This list only shrinks: `numberCards.test.ts` fails on a card
 * that is not listed here and on an entry whose card is gone, so removing a
 * card and removing its entry happen in the same change. The design alignment
 * step named in each reason replaces the card; the list is empty at the end of
 * that step.
 */
import type { AllowlistEntry } from "./helpers/numberCards";

export const NUMBER_CARD_ALLOWLIST: AllowlistEntry[] = [
  {
    file: "src/features/projects/components/GovernanceBand.tsx",
    component: "Tile",
    reason: "Band above every project tab; moves to Overview, the header meta line keeps gate, score and approvals (DA-2.2).",
  },
  {
    file: "src/features/projects/components/GovernanceBand.tsx",
    component: "GovernanceBand",
    reason: "Critical trend box in the same band; becomes a metric row on Overview (DA-2.2).",
  },
];
