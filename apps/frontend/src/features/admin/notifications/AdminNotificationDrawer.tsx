// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** One notification: what each channel did and what to check. */
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { StatusPill } from "@/components/primer/status-pill";
import type { Delivery } from "@/features/admin/notifications/api";
import { channelText, codeText, STATUS_LOOK } from "@/features/admin/notifications/channelText";

interface Props {
  item: Delivery | null;
  onOpenChange: (open: boolean) => void;
}

/** What is left to happen to a channel that failed temporarily. */
const AFTER_TEMPORARY = {
  retrying: "will_retry",
  failed: "gave_up",
  running: "in_progress",
  succeeded: "not_resent",
  skipped: "not_resent",
  interrupted: "interrupted",
} as const;

export function AdminNotificationDrawer({ item, onOpenChange }: Props) {
  const { t } = useTranslation("admin");
  const temporary = item?.channels.some((channel) => channel.state === "temporary") ?? false;
  const [tone, icon] = STATUS_LOOK[item?.status ?? "no_record"] ?? STATUS_LOOK.no_record;

  return (
    <PrimerDialog
      open={item !== null}
      onOpenChange={onOpenChange}
      title={
        item?.kind
          ? t(`admin.notifications.kind.${item.kind}`, { defaultValue: item.kind })
          : t("admin.notifications.kind_unknown")
      }
      position="right"
      width="large"
      testId="admin-notification-drawer"
    >
      {item ? (
        <div className="flex flex-col gap-4 text-sm">
          <section className="flex flex-wrap items-center gap-2">
            <StatusPill tone={tone} icon={icon}>
              {t(`admin.notifications.status.${item.status}`)}
            </StatusPill>
            <span className="text-xs text-muted-foreground">
              <RelativeTime value={item.started_at} display="absolute" />
              {", "}
              {t("admin.notifications.attempt", { count: item.attempt })}
            </span>
          </section>
          {temporary ? (
            <p data-testid="admin-notification-next">
              {t(`admin.notifications.next.${AFTER_TEMPORARY[item.run_outcome] ?? "unknown"}`)}
            </p>
          ) : null}
          {item.channels.length === 0 ? (
            <p>{t("admin.notifications.no_record_note")}</p>
          ) : (
            <ul className="divide-y rounded-md border">
              {item.channels.map((channel) => (
                <li
                  key={channel.channel}
                  className="space-y-1 px-3 py-2 text-xs"
                  data-testid={`admin-notification-detail-${channel.channel}`}
                >
                  <div className="font-semibold">
                    {t(`admin.notifications.channel.${channel.channel}`)}
                  </div>
                  <div>{channelText(channel, t)}</div>
                  {channel.state === "no_record" ? (
                    <p className="text-muted-foreground">
                      {t("admin.notifications.channel_no_record_note")}
                    </p>
                  ) : null}
                  {channel.codes.map((code) => (
                    <div key={code} data-testid="admin-notifications-code" data-code={code}>
                      <span>{codeText(channel, code, t)}</span>{" "}
                      <span className="text-muted-foreground">
                        {t(`admin.notifications.advice.${code}`, { defaultValue: "" })}
                      </span>
                    </div>
                  ))}
                </li>
              ))}
            </ul>
          )}
        </div>
      ) : null}
    </PrimerDialog>
  );
}
