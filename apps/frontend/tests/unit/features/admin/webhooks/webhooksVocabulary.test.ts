/**
 * The outcome vocabulary: the screen's list against the file the backend tests
 * read, and a label and two sentences in each language for every row the
 * screen can show.
 */
import { describe, expect, it } from "vitest";

import {
  NO_OUTCOME,
  WEBHOOK_OUTCOMES,
} from "@/features/admin/webhooks/api/adminWebhooksApi";
import {
  OUTCOME_TONE,
  outcomeKey,
} from "@/features/admin/webhooks/outcomeText";
import en from "@/locales/en/admin.json";
import ko from "@/locales/ko/admin.json";

import contract from "../../../../../../../tests/contracts/webhook-outcomes.json";

const KEYS = [
  ...WEBHOOK_OUTCOMES,
  "enqueued_scan_deleted",
  "status_enqueued",
  "status_ignored",
  NO_OUTCOME,
];

describe("webhook outcome vocabulary", () => {
  it("is the one the backend tests read", () => {
    expect([...WEBHOOK_OUTCOMES].sort()).toEqual([...contract.outcomes].sort());
    expect(NO_OUTCOME).toBe(contract.no_record);
    expect(Object.keys(OUTCOME_TONE).sort()).toEqual(
      [...contract.outcomes].sort(),
    );
  });

  it.each([
    ["en", en],
    ["ko", ko],
  ])("has a label, meaning and action for every row in %s", (_, bundle) => {
    const webhooks = bundle.admin.webhooks as Record<
      string,
      Record<string, string> | unknown
    >;
    for (const part of ["label", "meaning", "action"]) {
      const strings = webhooks[part] as Record<string, string>;
      for (const key of KEYS)
        expect(strings[key], `${part}.${key}`).toBeTruthy();
    }
    for (const part of ["meaning", "action"]) {
      expect((webhooks[part] as Record<string, string>).unknown).toBeTruthy();
    }
  });

  it("tells the reader to redeliver only where a redelivery runs again", () => {
    const actions = en.admin.webhooks.action as Record<string, string>;
    const redeliver = KEYS.filter((key) =>
      /redeliver it/i.test(actions[key] ?? ""),
    );
    expect(redeliver.sort()).toEqual([...contract.redeliverable].sort());
  });

  it("separates the meanings of enqueued", () => {
    const base = { outcome: "enqueued", enqueued_scan_id: "s" } as const;
    expect(outcomeKey({ ...base, kind: "scan" })).toBe("enqueued");
    expect(outcomeKey({ ...base, kind: "scan", enqueued_scan_id: null })).toBe(
      "enqueued_scan_deleted",
    );
    expect(
      outcomeKey({ ...base, kind: "commit_status", enqueued_scan_id: null }),
    ).toBe("status_enqueued");
    expect(
      outcomeKey({ outcome: "new_one", kind: "scan", enqueued_scan_id: null }),
    ).toBeNull();
    expect(
      outcomeKey({ outcome: null, kind: "scan", enqueued_scan_id: null }),
    ).toBe(NO_OUTCOME);
  });
});
