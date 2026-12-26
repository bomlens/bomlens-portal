/**
 * The `admin` translations are not in the entry chunk: each screen the router
 * loads from `features/admin` has to bring them. A screen that forgets would
 * show raw keys when it is the first one opened.
 */
import { describe, expect, it, vi } from "vitest";

import routerSource from "@/router.tsx?raw";

const screens = import.meta.glob("/src/features/admin/**/*.tsx");

const routed = [
  ...new Set(
    [...routerSource.matchAll(/import\("@\/(features\/admin\/[^"]+)"\)/g)].map(
      (match) => `/src/${match[1]}.tsx`,
    ),
  ),
];

describe("admin translations", () => {
  it("finds the admin screens the router loads", () => {
    // Guards the pattern above: an empty list would pass every case below.
    expect(routed).toContain("/src/features/admin/AdminLayout.tsx");
    expect(routed).toContain("/src/features/admin/AdminNotFound.tsx");
    expect(routed.length).toBeGreaterThanOrEqual(10);
  });

  it.each(routed)("%s registers both languages when it is loaded", async (path) => {
    vi.resetModules();
    const i18n = (await import("@/lib/i18n")).default;
    i18n.removeResourceBundle("en", "admin");
    i18n.removeResourceBundle("ko", "admin");

    await screens[path]();

    expect(i18n.hasResourceBundle("en", "admin")).toBe(true);
    expect(i18n.hasResourceBundle("ko", "admin")).toBe(true);
  });

  it("is not used outside the admin screens", () => {
    // The shared test setup registers the namespace for every test, so a key
    // used elsewhere would render in tests and show raw in the product.
    const uses =
      /useTranslation\([^)]*["'`]admin["'`]|["'`]admin:|\bns\s*[:=]\s*[{[]*\s*["'`]admin["'`]|getFixedT\([^)]*["'`]admin["'`]/;
    expect(uses.test('useTranslation(["common", "admin"])')).toBe(true);
    expect(uses.test('t("admin:nav.users")')).toBe(true);
    expect(uses.test('<Trans ns="admin" />')).toBe(true);

    const sources = import.meta.glob<string>("/src/**/*.{ts,tsx}", {
      query: "?raw",
      import: "default",
      eager: true,
    });
    const paths = Object.keys(sources);
    const inside = (path: string) => path.startsWith("/src/features/admin/");
    expect(paths.some((path) => inside(path) && uses.test(sources[path]))).toBe(true);
    expect(paths.filter((path) => !inside(path) && uses.test(sources[path]))).toEqual([]);
  });
});
