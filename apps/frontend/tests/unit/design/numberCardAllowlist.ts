// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Number cards allowed to exist (design principle 1). The list started with
 * the cards that existed when the detector was introduced and only shrank:
 * `numberCards.test.ts` fails on a card that is not listed here and on an
 * entry whose card is gone. Design alignment step DA-2 removed the last of
 * them, and the same test now asserts the list stays empty, so a new number
 * card cannot be let in by adding an entry.
 */
import type { AllowlistEntry } from "./helpers/numberCards";

export const NUMBER_CARD_ALLOWLIST: AllowlistEntry[] = [];
