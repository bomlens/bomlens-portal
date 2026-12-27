// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Only `tests/_harness/urls.ts` names the dev-stack ports.
 *
 * A harness with its own copy ignores `PLAYWRIGHT_BASE_URL`, and a run aimed
 * at another stack then drives whatever listens on the default ports.
 */
import { describe, expect, it } from "vitest";

const sources = import.meta.glob<string>("../_harness/*.ts", {
  query: "?raw",
  import: "default",
  eager: true,
});

describe("harness addresses", () => {
  it("takes the app and API addresses from urls.ts", () => {
    const offenders = Object.entries(sources)
      .filter(([path]) => !path.endsWith("/urls.ts"))
      .filter(([, text]) => /["'`]https?:\/\/localhost:(5173|8000)/.test(text))
      .map(([path]) => path);

    expect(Object.keys(sources).length).toBeGreaterThan(20);
    expect(offenders).toEqual([]);
  });
});
