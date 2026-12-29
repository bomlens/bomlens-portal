// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Operator alerts render in the reader's language, names left as they are. */
import { describe, expect, it } from "vitest";

import { notificationText } from "@/features/notifications/notificationText";
import i18n from "@/lib/i18n";

const render = (lang: "en" | "ko", key: string, params: Record<string, string>) =>
  notificationText(
    { title: "stored title", body: "stored body", message_key: key, params },
    i18n.getFixedT(lang),
    (k) => i18n.exists(k, { lng: lang }),
    lang,
  );

describe("operator alerts", () => {
  it.each([
    ["en", "Critical"],
    ["ko", "위험"],
  ] as const)("word a full volume in %s", (lang, level) => {
    const { title, body } = render(lang, "operator_alert_disk_problem_unreadable", {
      alert_level: "critical",
      volumes: "trivy_db 92.1%",
      unreadable: "workspace",
    });
    expect(title).toContain(`(${level})`);
    expect(body).toContain("trivy_db 92.1%");
    expect(body).toContain("workspace");
    expect(`${title}${body}`).not.toContain("{{");
  });

  it.each(["en", "ko"] as const)("name the late tasks in %s", (lang) => {
    const tasks = "a-daily, b-hourly, c, d, e (+2)";
    expect(render(lang, "operator_alert_tasks_problem", { tasks }).body).toContain(tasks);
  });
});
