/**
 * The `source_match` translations are not in the entry chunk: every module that
 * reads them has to bring them. One that forgets would show raw keys when its
 * screen is the first one opened. The shared test setup does not register them,
 * so the tests of the screens read them the way the product does.
 */
import { describe, expect, it, vi } from "vitest";

const NAMESPACE = "source_match";
const modules = import.meta.glob("/src/**/*.{ts,tsx}");
const sources = import.meta.glob<string>("/src/**/*.{ts,tsx}", {
  query: "?raw",
  import: "default",
  eager: true,
});
const uses =
  /useTranslation\([^)]*["'`]source_match["'`]|["'`]source_match:|\bns\s*[:=]\s*[{[]*\s*["'`]source_match["'`]|getFixedT\([^)]*["'`]source_match["'`]/;
const readers = Object.keys(sources).filter((path) => uses.test(sources[path]));

describe("source match translations", () => {
  it("finds the modules that read them", () => {
    // Guards the pattern above: an empty list would pass every case below.
    expect(readers).toEqual(
      expect.arrayContaining([
        "/src/features/admin/source-match/AdminSourceMatchPage.tsx",
        "/src/features/projects/components/IdentificationTab.tsx",
        "/src/features/projects/components/SourceMatchSection.tsx",
        "/src/features/projects/components/SourceMatchVulnerabilityNote.tsx",
        "/src/features/source-match/WhatIsSent.tsx",
        "/src/features/source-match/sourceMatchError.ts",
      ]),
    );
  });

  it("are not there before one of those modules is loaded", async () => {
    vi.resetModules();
    const i18n = (await import("@/lib/i18n")).default;
    i18n.removeResourceBundle("en", NAMESPACE);
    i18n.removeResourceBundle("ko", NAMESPACE);

    await import("@/components/AppShell");

    expect(i18n.hasResourceBundle("en", NAMESPACE)).toBe(false);
    expect(i18n.hasResourceBundle("ko", NAMESPACE)).toBe(false);
  });

  it.each(readers)("%s registers both languages when it is loaded", async (path) => {
    expect(sources[path]).toContain('import "@/features/source-match/sourceMatchLocale";');
    vi.resetModules();
    const i18n = (await import("@/lib/i18n")).default;
    i18n.removeResourceBundle("en", NAMESPACE);
    i18n.removeResourceBundle("ko", NAMESPACE);

    await modules[path]();

    for (const lng of ["en", "ko"]) {
      const t = i18n.getFixedT(lng, NAMESPACE);
      for (const key of ["errors.failed", "sent.not_contents", "settings.title", "identification.title"]) {
        expect(i18n.exists(key, { ns: NAMESPACE, lng, fallbackLng: lng })).toBe(true);
        expect(t(key)).not.toBe(key);
      }
    }
  });
});
