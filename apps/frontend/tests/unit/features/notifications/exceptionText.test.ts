// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Exception notifications (unit 4-22a) render in the reader's language. */
import { describe, expect, it } from "vitest";

import { notificationText } from "@/features/notifications/notificationText";
import i18n from "@/lib/i18n";

const render = (lang: "en" | "ko", key: string) =>
  notificationText(
    {
      title: "stored title",
      body: "stored body",
      message_key: key,
      params: { place: "portal-web", target: "CVE-2024-99001" },
    },
    i18n.getFixedT(lang),
    (k) => i18n.exists(k, { lng: lang }),
    lang,
  );

describe("exception notifications", () => {
  it.each(["en", "ko"] as const)("word every outcome in %s", (lang) => {
    for (const key of ["exception_requested", "exception_approved", "exception_rejected"]) {
      const { title, body } = render(lang, key);
      expect(title).toContain("portal-web");
      expect(body).toContain("CVE-2024-99001");
      expect(`${title}${body}`).not.toContain("{{");
    }
  });

  it("says an approval leaves the other blocking reasons", () => {
    expect(render("en", "exception_approved").body).toContain(
      "other blocking reasons still count",
    );
  });
});
