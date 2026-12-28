/**
 * The words the screen has for the server's vocabulary, compared with
 * `tests/contracts/notification-delivery.json`, which a backend test pins.
 */
import { describe, expect, it } from "vitest";

import contract from "../../../../../../../tests/contracts/notification-delivery.json";
import {
  CHANNELS,
  DELIVERY_CODES,
  DELIVERY_KINDS,
  DELIVERY_STATUSES,
} from "@/features/admin/notifications/api";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

it("lists what the server can send", () => {
  expect([...CHANNELS].sort()).toEqual([...contract.channels].sort());
  expect([...DELIVERY_STATUSES].sort()).toEqual([...contract.statuses].sort());
  expect([...DELIVERY_CODES].sort()).toEqual([...contract.codes].sort());
  expect([...DELIVERY_KINDS].sort()).toEqual([...contract.kinds].sort());
});

describe.each([
  ["en", en.admin.notifications],
  ["ko", ko.admin.notifications],
])("notification delivery words (%s)", (_language, words) => {
  it.each([
    ["channel", contract.channels],
    ["status", contract.statuses],
    ["code", contract.codes],
    ["advice", contract.codes],
    ["kind", contract.kinds],
  ] as const)("has one for every %s", (group, values) => {
    expect(Object.keys(words[group]).sort()).toEqual([...values].sort());
  });
});
