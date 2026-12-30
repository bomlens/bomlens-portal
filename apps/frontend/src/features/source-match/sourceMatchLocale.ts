// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The `source_match` translations, registered with the screens that show them
 * rather than with the entry chunk, as `features/admin/adminLocale.ts` does for
 * the administration screens. Every module that reads the namespace imports
 * this file; `sourceMatchLocale.test.ts` fails when one does not.
 */
import i18n from "@/lib/i18n";
import en from "@/locales/en/source_match.json";
import ko from "@/locales/ko/source_match.json";

i18n.addResourceBundle("en", "source_match", en, true, true);
i18n.addResourceBundle("ko", "source_match", ko, true, true);
