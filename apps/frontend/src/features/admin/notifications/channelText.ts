// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import {
  AlertIcon,
  CheckCircleIcon,
  DashIcon,
  QuestionIcon,
  XCircleIcon,
  type Icon,
} from "@primer/octicons-react";
import type { TFunction } from "i18next";

import type { StatusPillTone } from "@/components/primer/status-pill";
import type { ChannelDelivery, DeliveryStatus } from "@/features/admin/notifications/api";

export const STATUS_LOOK: Record<DeliveryStatus, [StatusPillTone, Icon]> = {
  permanent: ["danger", XCircleIcon],
  temporary: ["warning", AlertIcon],
  sent: ["success", CheckCircleIcon],
  not_configured: ["neutral", DashIcon],
  no_record: ["neutral", QuestionIcon],
};

const COUNTS = ["sent", "already_sent", "temporary", "permanent"] as const;

/** A failure code with the reply numbers that came with it. */
export function codeText(channel: ChannelDelivery, code: string, t: TFunction<"admin">): string {
  const label = t(`admin.notifications.code.${code}`, { defaultValue: code });
  return [label, ...(channel.statuses[code] ?? [])].join(" ");
}

/** One channel on one line: what happened, then why. */
export function channelText(channel: ChannelDelivery, t: TFunction<"admin">): string {
  const counts = COUNTS.filter((key) => channel[key] > 0).map((key) =>
    // A webhook is one message; only email counts recipients.
    channel.channel === "email"
      ? t(`admin.notifications.recipients.${key}`, { count: channel[key] })
      : t(`admin.notifications.message.${key}`),
  );
  // Never sent, so there is no count to give.
  if (channel.codes.length === 1 && channel.codes[0] === "not_tried") {
    return codeText(channel, "not_tried", t);
  }
  // With nothing counted the channel is either not set up or, when an earlier
  // result could not be read, unknown.
  const none =
    channel.state === "no_record"
      ? t("admin.notifications.status.no_record", { ns: "admin" })
      : t("admin.notifications.status.not_configured", { ns: "admin" });
  const done = counts.length > 0 ? counts.join(", ") : none;
  const codes = channel.codes.map((code) => codeText(channel, code, t));
  return codes.length > 0 ? `${done} (${codes.join(", ")})` : done;
}
