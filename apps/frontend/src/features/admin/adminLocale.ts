// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The `admin` translations, registered when the first admin screen's chunk is
 * loaded rather than with the entry chunk (`lib/i18n.ts`).
 *
 * Every module `router.tsx` loads from `features/admin` imports this file, so
 * both languages are in place before anything renders, and a language switch
 * needs no request. `tests/unit/features/admin/adminLocale.test.ts` fails when
 * a screen leaves it out. Menu labels live in `common.json`, because the
 * sidebar and the command menu show them before any admin screen is loaded.
 */
import i18n from "@/lib/i18n";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

i18n.addResourceBundle("en", "admin", en, true, true);
i18n.addResourceBundle("ko", "admin", ko, true, true);
