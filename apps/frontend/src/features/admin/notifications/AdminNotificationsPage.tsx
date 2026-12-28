// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/admin/notifications`: what each notification did on each channel, one line
 * per notification. Opens on the ones that did not get through. Read only; the
 * filters live in the URL. A row is one line; what to check is in its drawer.
 */
import {
  BellIcon,
  ChevronRightIcon,
  SyncIcon,
} from "@primer/octicons-react";
import { Select } from "@primer/react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { DateRangeFilter } from "@/components/primer/DateRangeFilter";
import { isIsoDate } from "@/components/primer/dateRange";
import { FilterChips } from "@/components/primer/FilterChips";
import { FilterField } from "@/components/primer/FilterField";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/admin/adminLocale";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { AdminNotificationDrawer } from "@/features/admin/notifications/AdminNotificationDrawer";
import { channelText, STATUS_LOOK } from "@/features/admin/notifications/channelText";
import {
  CHANNELS,
  DELIVERY_KINDS,
  DELIVERY_STATUSES,
  useDeliveries,
  type Channel,
  type Delivery,
  type DeliveryStatus,
} from "@/features/admin/notifications/api";
import { useUrlEnum, useUrlText } from "@/hooks/useUrlState";
import { cn } from "@/lib/utils";

type Show = "failed" | "all" | DeliveryStatus;
const SHOW_VALUES: readonly Show[] = ["failed", "all", ...DELIVERY_STATUSES];
type ChannelChoice = "all" | Channel;
const CHANNEL_VALUES: readonly ChannelChoice[] = ["all", ...CHANNELS];
type KindChoice = "all" | (typeof DELIVERY_KINDS)[number];
const KIND_VALUES: readonly KindChoice[] = ["all", ...DELIVERY_KINDS];

export function AdminNotificationsPage() {
  const { t } = useTranslation("admin");
  const [show, setShow] = useUrlEnum<Show>("show", SHOW_VALUES, "failed");
  const [channel, setChannel] = useUrlEnum<ChannelChoice>("channel", CHANNEL_VALUES, "all");
  const [kind, setKind] = useUrlEnum<KindChoice>("kind", KIND_VALUES, "all");
  const [fromText] = useUrlText("from");
  const [toText] = useUrlText("to");
  const [, setSearchParams] = useSearchParams();
  // Both ends in one write: two writes in one go would keep only the second.
  const setRange = (next: { from: string; to: string }) =>
    setSearchParams((prev) => {
      const out = new URLSearchParams(prev);
      if (next.from) out.set("from", next.from);
      else out.delete("from");
      if (next.to) out.set("to", next.to);
      else out.delete("to");
      return out;
    });
  const [opened, setOpened] = useState<Delivery | null>(null);
  const from = isIsoDate(fromText) ? fromText : "";
  const to = isIsoDate(toText) ? toText : "";

  const query = useDeliveries({
    status: show === "all" ? null : show,
    channel: channel === "all" ? null : channel,
    kind: kind === "all" ? null : kind,
    from,
    to,
  });
  const items = query.data?.pages.flatMap((page) => page.items) ?? [];
  const narrowed = channel !== "all" || kind !== "all" || from !== "" || to !== "";
  const empty = query.data !== undefined && items.length === 0;
  // An empty list of failures can mean three things, and only the whole history
  // can say which: nothing was sent, everything got through, or some runs left
  // nothing to judge by.
  const probing = empty && show === "failed" && !narrowed;
  const whole = { channel: null, kind: null, from: "", to: "" };
  const unfiltered = useDeliveries({ status: null, ...whole }, probing);
  const unrecorded = useDeliveries({ status: "no_record", ...whole }, probing);
  const found = (probe: typeof unfiltered) => (probe.data?.pages[0].items.length ?? 0) > 0;
  const emptyKind = narrowed
    ? "filtered"
    : show === "all"
      ? "nothing"
      : show !== "failed"
        ? "filtered"
        : unfiltered.data === undefined || unrecorded.data === undefined
          ? null
          : found(unrecorded)
            ? "unrecorded"
            : found(unfiltered)
              ? "no_failures"
              : "nothing";
  const error =
    query.error ?? (probing ? (unfiltered.error ?? unrecorded.error) : null);
  // The snapshot keeps the drawer open when a new attempt gives the line a new id.
  const openItem = opened ? (items.find((item) => item.id === opened.id) ?? opened) : null;

  return (
    <div className="flex h-full flex-col" data-testid="admin-notifications-page">
      <PageHeader
        title={t("admin.notifications.title")}
        description={t("admin.notifications.subtitle")}
        actions={
          <Button
            size="sm"
            variant="outline"
            onClick={() => {
              void query.refetch();
              if (probing) {
                void unfiltered.refetch();
                void unrecorded.refetch();
              }
            }}
            disabled={query.isFetching}
            data-testid="admin-notifications-refresh"
          >
            <SyncIcon className={cn("h-4 w-4", query.isFetching && "animate-spin")} />
            {t("admin.notifications.refresh")}
          </Button>
        }
      />

      <div
        className="space-y-3 px-6 py-4"
        aria-busy={query.isLoading || (empty && emptyKind === null && !error)}
        data-testid="admin-notifications-table"
      >
        <FilterChips
          label={t("admin.notifications.filter.status")}
          value={show}
          onChange={setShow}
          options={SHOW_VALUES.map((value) => ({
            value,
            label:
              value === "failed" || value === "all"
                ? t(`admin.notifications.filter.${value}`)
                : t(`admin.notifications.status.${value}`),
          }))}
          data-testid="admin-notifications-status"
        />
        <div className="flex flex-wrap items-center gap-3">
          <FilterField label={t("admin.notifications.filter.channel")} htmlFor="admin-notifications-channel">
            <Select
              id="admin-notifications-channel"
              size="small"
              value={channel}
              onChange={(event) => setChannel(event.target.value as ChannelChoice)}
              data-testid="admin-notifications-channel"
            >
              {CHANNEL_VALUES.map((value) => (
                <option key={value} value={value}>
                  {value === "all"
                    ? t("admin.notifications.filter.all_channels")
                    : t(`admin.notifications.channel.${value}`)}
                </option>
              ))}
            </Select>
          </FilterField>
          <FilterField label={t("admin.notifications.filter.kind")} htmlFor="admin-notifications-kind">
            <Select
              id="admin-notifications-kind"
              size="small"
              value={kind}
              onChange={(event) => setKind(event.target.value as KindChoice)}
              data-testid="admin-notifications-kind"
            >
              {KIND_VALUES.map((value) => (
                <option key={value} value={value}>
                  {value === "all"
                    ? t("admin.notifications.filter.all_kinds")
                    : t(`admin.notifications.kind.${value}`)}
                </option>
              ))}
            </Select>
          </FilterField>
          <DateRangeFilter
            from={from}
            to={to}
            onChange={setRange}
            label={t("admin.notifications.filter.period")}
            fromLabel={t("admin.notifications.filter.from")}
            toLabel={t("admin.notifications.filter.to")}
            idPrefix="admin-notifications"
          />
        </div>

        {error ? (
          <Alert variant="destructive" data-testid="admin-notifications-error">
            <AlertDescription>{t(adminErrorMessageKey(error))}</AlertDescription>
          </Alert>
        ) : null}
        {query.isLoading ? <Skeleton className="h-40 w-full" /> : null}

        {/* A failed refresh keeps the old answer, which the error makes unconfirmed. */}
        {empty && emptyKind !== null && !error ? (
          <EmptyState
            icon={<BellIcon size={24} />}
            title={t(`admin.notifications.empty.${emptyKind}_title`)}
            description={t(`admin.notifications.empty.${emptyKind}`)}
            data-testid={`admin-notifications-empty-${emptyKind}`}
            action={
              emptyKind === "unrecorded" ? (
                <Button
                  size="sm"
                  variant="outline"
                  onClick={() => setShow("no_record")}
                  data-testid="admin-notifications-show-unrecorded"
                >
                  {t("admin.notifications.empty.show_unrecorded")}
                </Button>
              ) : undefined
            }
          />
        ) : null}

        {items.length > 0 ? (
          <TableFrame>
            <table className="w-full text-sm">
              <thead className="bg-card">
                <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                  <th className="px-3 py-2">{t("admin.notifications.column.when")}</th>
                  <th className="px-3 py-2">{t("admin.notifications.column.kind")}</th>
                  <th className="px-3 py-2">{t("admin.notifications.column.status")}</th>
                  <th className="px-3 py-2">{t("admin.notifications.column.channels")}</th>
                  <th className="px-3 py-2">
                    <span className="sr-only">{t("admin.notifications.column.details")}</span>
                  </th>
                </tr>
              </thead>
              <tbody data-testid="admin-notifications-tbody">
                {items.map((item) => (
                  <DeliveryRow key={item.id} item={item} onOpen={() => setOpened(item)} />
                ))}
              </tbody>
            </table>
          </TableFrame>
        ) : null}
        {query.hasNextPage ? (
          <Button
            size="sm"
            variant="outline"
            onClick={() => void query.fetchNextPage()}
            disabled={query.isFetchingNextPage}
            data-testid="admin-notifications-more"
          >
            {t("admin.notifications.load_more")}
          </Button>
        ) : null}
        <p className="text-xs text-muted-foreground">{t("admin.notifications.note")}</p>
      </div>

      <AdminNotificationDrawer
        item={openItem}
        onOpenChange={(open) => {
          if (!open) setOpened(null);
        }}
      />
    </div>
  );
}

function DeliveryRow({ item, onOpen }: { item: Delivery; onOpen: () => void }) {
  const { t } = useTranslation("admin");
  const [tone, icon] = STATUS_LOOK[item.status] ?? STATUS_LOOK.no_record;
  return (
    <tr
      className="cursor-pointer border-b transition-colors duration-fast ease-out-soft last:border-b-0 hover:bg-accent/40 focus-within:bg-accent/40"
      tabIndex={0}
      data-testid="admin-notifications-row"
      data-status={item.status}
      data-source={item.source}
      onClick={onOpen}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onOpen();
        }
      }}
    >
      <td className="whitespace-nowrap px-3 py-2 text-xs text-muted-foreground">
        <RelativeTime value={item.started_at} />
        {item.attempt > 1 ? (
          <> ({t("admin.notifications.attempt", { count: item.attempt })})</>
        ) : null}
      </td>
      <td className="whitespace-nowrap px-3 py-2 text-xs">
        {item.kind
          ? t(`admin.notifications.kind.${item.kind}`, { defaultValue: item.kind })
          : t("admin.notifications.kind_unknown")}
      </td>
      <td className="whitespace-nowrap px-3 py-2">
        <StatusPill tone={tone} icon={icon} data-testid="admin-notifications-state">
          {t(`admin.notifications.status.${item.status}`)}
        </StatusPill>
      </td>
      <td className="w-full max-w-0 truncate px-3 py-2 text-xs">
        {item.channels.length === 0 ? (
          <span className="text-muted-foreground">{t("admin.notifications.no_record_short")}</span>
        ) : (
          item.channels.map((channel, index) => (
            <span key={channel.channel}>
              {index > 0 ? " · " : null}
              <span data-testid={`admin-notifications-channel-${channel.channel}`}>
                <span className="font-semibold">
                  {t(`admin.notifications.channel.${channel.channel}`)}
                </span>
                {": "}
                {channelText(channel, t)}
              </span>
            </span>
          ))
        )}
      </td>
      <td className="px-3 py-2 text-muted-foreground">
        <ChevronRightIcon />
      </td>
    </tr>
  );
}
