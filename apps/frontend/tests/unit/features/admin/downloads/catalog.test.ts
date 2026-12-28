/**
 * The words the screen has for the download types, compared with
 * `tests/contracts/admin-report-download-types.json`, which a backend test pins.
 */
import { describe, expect, it } from "vitest";

import contract from "../../../../../../../tests/contracts/admin-report-download-types.json";
import { DOWNLOAD_TYPES, TYPE_PERIOD_DAYS } from "@/features/admin/downloads/api";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

it("lists what the server can send", () => {
  expect([...DOWNLOAD_TYPES].sort()).toEqual([...contract.types].sort());
  expect(TYPE_PERIOD_DAYS).toBe(contract.type_period_days);
});

describe.each([
  ["en", en.admin.downloads],
  ["ko", ko.admin.downloads],
])("download history words (%s)", (_language, words) => {
  it("has one for every type", () => {
    expect(Object.keys(words.type).sort()).toEqual([...contract.types].sort());
  });
});
