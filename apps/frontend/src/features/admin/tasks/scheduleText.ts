// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Words for a schedule sent as data. Crontab times are UTC. A shape this file
 * does not know is shown as its raw fields rather than guessed at.
 */
import type { TFunction } from "i18next";

import type { ScheduleSpec } from "@/features/admin/tasks/api";

const WEEKDAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"] as const;
const NUMBER = /^\d+$/;

function two(value: string): string {
  return value.padStart(2, "0");
}

export function durationText(seconds: number, t: TFunction): string {
  if (seconds < 60) return t("admin:admin.tasks.duration.seconds", { count: Math.round(seconds * 10) / 10 });
  if (seconds < 3600) return t("admin:admin.tasks.duration.minutes", { count: Math.round(seconds / 60) });
  if (seconds < 86_400)
    return t("admin:admin.tasks.duration.hours", { count: Math.round((seconds / 3600) * 10) / 10 });
  return t("admin:admin.tasks.duration.days", { count: Math.round((seconds / 86_400) * 10) / 10 });
}

export function scheduleText(spec: ScheduleSpec | null, t: TFunction): string {
  if (!spec) return t("admin:admin.tasks.schedule.unlisted");
  if (spec.kind === "interval") {
    return t("admin:admin.tasks.schedule.every", {
      period: durationText(spec.every_seconds ?? 0, t),
    });
  }
  const { minute, hour, day_of_week: weekday, day_of_month: day, month_of_year: month } = spec;
  const raw = t("admin:admin.tasks.schedule.crontab", {
    value: [minute, hour, day, month, weekday].join(" "),
  });
  if (!minute || !NUMBER.test(minute) || day !== "*" || month !== "*") return raw;
  if (weekday === "*") {
    if (hour === "*") return t("admin:admin.tasks.schedule.hourly", { minute: two(minute) });
    const step = /^\*\/(\d+)$/.exec(hour ?? "");
    if (step) {
      return t("admin:admin.tasks.schedule.every_hours", { count: Number(step[1]), minute: two(minute) });
    }
    if (hour && NUMBER.test(hour)) {
      return t("admin:admin.tasks.schedule.daily", { time: `${two(hour)}:${two(minute)}` });
    }
    return raw;
  }
  const index = WEEKDAYS.indexOf(weekday as (typeof WEEKDAYS)[number]);
  if (index >= 0 && hour && NUMBER.test(hour)) {
    return t("admin:admin.tasks.schedule.weekly", {
      day: t(`admin:admin.tasks.weekday.${WEEKDAYS[index]}`),
      time: `${two(hour)}:${two(minute)}`,
    });
  }
  return raw;
}
