// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** A change request notification names its kind and what stayed as it was. */
import { describe, expect, it } from "vitest";

import { notificationText } from "@/features/notifications/notificationText";
import i18n from "@/lib/i18n";
import { CHANGE_REQUEST_KINDS } from "@/lib/changeRequestsApi";

const render = (lang: "en" | "ko", key: string, kind: string) =>
  notificationText(
    { title: "stored title", body: "stored body", message_key: key, params: { target_kind: kind } },
    i18n.getFixedT(lang),
    (k) => i18n.exists(k, { lng: lang }),
    lang,
  );

describe("change request notifications", () => {
  it.each(["en", "ko"] as const)("word every kind in %s", (lang) => {
    for (const kind of [...CHANGE_REQUEST_KINDS, "source_match_decisions"]) {
      for (const key of [
        "change_request_applied",
        "change_request_rejected",
        "change_request_expired",
        "change_request_replaced",
      ]) {
        const { body } = render(lang, key, kind);
        expect(body).not.toBe("stored body");
        expect(body).not.toContain(kind);
        expect(body).not.toContain("{{");
      }
    }
  });

  it("says what a refused service change left alone", () => {
    expect(render("en", "change_request_rejected", "service_attribute").body).toBe(
      "Your service exposure or environment change request was rejected. The service did not change.",
    );
  });

  it("tells the decisions of a source match from its evidence", () => {
    expect(render("en", "change_request_rejected", "source_match_decisions").body).toBe(
      "Your source match decisions change request was rejected. The decisions did not take effect.",
    );
    expect(render("en", "change_request_rejected", "source_match").body).toBe(
      "Your source match evidence change request was rejected. The evidence was not released.",
    );
  });

  it("keeps the stored text for a kind it does not know", () => {
    expect(render("en", "change_request_rejected", "new_kind").body).toBe("stored body");
  });
});
