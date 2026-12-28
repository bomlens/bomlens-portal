/**
 * The words the screen has for the server's health codes. The list is
 * `tests/contracts/health-detail-codes.json`, which a backend test pins to
 * the health service, so a new code without a sentence fails here.
 */
import { describe, expect, it } from "vitest";

import contract from "../../../../../../../tests/contracts/health-detail-codes.json";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

function codesWithWords(detail: Record<string, Record<string, string>>): string[] {
  return Object.entries(detail)
    .flatMap(([component, states]) =>
      Object.keys(states)
        .filter((state) => !state.endsWith("_other"))
        .map((state) => `${component}.${state}`),
    )
    .sort();
}

describe.each([
  ["en", en.admin.health],
  ["ko", ko.admin.health],
])("health words (%s)", (_language, words) => {
  it("has a sentence for every detail code, and no code the server never sends", () => {
    expect(codesWithWords(words.detail)).toEqual([...contract.codes].sort());
    for (const states of Object.values(words.detail)) {
      for (const sentence of Object.values(states)) expect(sentence).not.toBe("");
    }
  });
});
