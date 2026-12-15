// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * EolPanel: the endoflife.date snapshot row of the "Data feeds" box on
 * admin/health (Phase M).
 *
 * Same shape as {@link KevFeedPanel}: a status badge, four figures (snapshot
 * date, EOL-flagged components, stamped and cleared, next tick) and the
 * dataset origin and refresh setting in mono under the title. Status
 * precedence:
 *
 *   1. `enabled === false`         → muted "Disabled" badge (flagging off).
 *   2. snapshot older than 180 days → amber "Stale" badge — the staleness
 *      signal the plan calls for: on the default (no live refresh) posture
 *      the snapshot only moves with releases, so an operator sitting on a
 *      half-year-old dataset should see it at a glance.
 *   3. `last_result === "skipped"` → amber badge + raw skip reason.
 *   4. otherwise                   → emerald "OK" badge. Unlike the KEV
 *      row there is no never-ran state: the vendored snapshot ships with
 *      every release, so the dataset side always has content and only the
 *      beat figures show dashes before the first tick.
 *
 * e2e anchors: row `data-testid="eol-panel"` + `data-status`; each figure
 * carries `data-testid` + raw `data-value`.
 */
import {
  AlertIcon,
  CalendarIcon,
  CheckCircleIcon,
  CircleSlashIcon,
  ShieldIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { type EolStatus } from "@/features/admin/health/api/adminEolHealthApi";
import { useAdminEolHealth } from "@/features/admin/health/api/useAdminEolHealth";
import { FeedFooter, FeedRow, FeedRowSkeleton } from "@/features/admin/health/FeedRow";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { formatAbsoluteDate, formatAbsoluteTime } from "@/lib/absoluteTime";
import {
  formatNumber,
  formatSignedDelta,
  resolveLocale,
} from "@/lib/format";
import { formatRelativeToNow } from "@/lib/relativeTime";
import { cn } from "@/lib/utils";

const DASH = "—";

/** Snapshot age past which the panel escalates to the amber Stale badge. */
const STALE_AFTER_DAYS = 180;

type PanelStatus = "disabled" | "stale" | "skipped" | "ok";

function statusVisuals(status: PanelStatus): {
  icon: typeof CheckCircleIcon;
  badge: string;
} {
  if (status === "disabled") {
    return {
      icon: CircleSlashIcon,
      badge: "border-border bg-muted text-foreground/80",
    };
  }
  if (status === "stale" || status === "skipped") {
    return {
      icon: ShieldIcon,
      badge: "border-status-warning-border bg-status-warning-subtle text-status-warning-foreground",
    };
  }
  return {
    icon: CheckCircleIcon,
    badge: "border-status-success-border bg-status-success-subtle text-status-success-foreground",
  };
}

function snapshotAgeDays(snapshotDate: string | null, now: number): number | null {
  if (!snapshotDate) return null;
  const parsed = Date.parse(`${snapshotDate}T00:00:00Z`);
  if (Number.isNaN(parsed)) return null;
  return Math.floor((now - parsed) / (24 * 60 * 60 * 1000));
}

function formatCount(count: number | null, locale?: string): string {
  if (count == null) return DASH;
  return formatNumber(count, locale);
}

function formatStampedCleared(
  stamped: number | null,
  cleared: number | null,
  locale?: string,
): string {
  if (stamped == null && cleared == null) return DASH;
  // B4: the signs used to be static text, so a run that stamped nothing and
  // cleared nothing read "+0 / −0". The guard above only catches a run that
  // never wrote deltas at all, not one that wrote zeroes.
  return `${formatSignedDelta(stamped ?? 0, locale)} / ${formatSignedDelta(
    -(cleared ?? 0),
    locale,
  )}`;
}

interface EolPanelProps {
  /** Optional clock override for deterministic unit tests. */
  now?: number;
}

export function EolPanel({ now }: EolPanelProps = {}) {
  const { t, i18n } = useTranslation("admin");
  const query = useAdminEolHealth();
  const locale = resolveLocale(i18n);
  const clock = now ?? Date.now();

  const common = {
    icon: CalendarIcon,
    title: t("admin.eol.heading"),
    fetching: query.isFetching,
    fetchingTestId: "eol-fetching",
    "data-testid": "eol-panel",
  };

  if (query.isLoading) {
    return (
      <FeedRow {...common} busy>
        <FeedRowSkeleton testId="eol-skeleton" />
      </FeedRow>
    );
  }

  if (query.isError) {
    return (
      <FeedRow {...common}>
        <Alert variant="destructive" data-testid="eol-error">
          <AlertDescription>{t(adminErrorMessageKey(query.error))}</AlertDescription>
        </Alert>
      </FeedRow>
    );
  }

  const data: EolStatus | undefined = query.data;
  if (!data) {
    return null;
  }

  const ageDays = snapshotAgeDays(data.snapshot_date, clock);
  const isStale = ageDays != null && ageDays > STALE_AFTER_DAYS;

  const status: PanelStatus = !data.enabled
    ? "disabled"
    : isStale
      ? "stale"
      : data.last_result === "skipped"
        ? "skipped"
        : "ok";

  const visuals = statusVisuals(status);
  const StatusIcon = visuals.icon;

  return (
    <FeedRow
      {...common}
      status={status}
      badge={
        <Badge
          variant="outline"
          className={cn("gap-1 text-xs", visuals.badge)}
          data-testid="eol-status-badge"
          data-status={status}
        >
          <StatusIcon className="h-3 w-3" aria-hidden />
          {t(`admin.eol.status.${status}`)}
        </Badge>
      }
      notes={
        <>
          {status === "stale" ? (
            <p
              className="flex items-center gap-1.5 text-xs text-status-warning-foreground"
              data-testid="eol-stale-note"
            >
              <AlertIcon size={12} className="shrink-0" />
              {t("admin.eol.stale_note", { days: ageDays })}
            </p>
          ) : null}
          {status === "skipped" && data.skipped_reason ? (
            <p
              className="flex items-center gap-1.5 text-xs text-status-warning-foreground"
              data-testid="eol-skipped-reason"
            >
              <AlertIcon size={12} className="shrink-0" />
              {t("admin.eol.skipped_reason", { reason: data.skipped_reason })}
            </p>
          ) : null}
        </>
      }
      footer={
        <FeedFooter testId="eol-footer">
          <p>
            <span className="font-sans">{t("admin.eol.footer.origin")}:</span>{" "}
            {data.snapshot_origin ? t(`admin.eol.origin.${data.snapshot_origin}`) : DASH}
            {" · "}
            <span className="font-sans">{t("admin.eol.footer.products")}:</span>{" "}
            {formatCount(data.product_count, locale)}
          </p>
          <p>
            <span className="font-sans">{t("admin.eol.footer.refresh")}:</span>{" "}
            {data.refresh_enabled
              ? t("admin.eol.footer.refresh_on", { host: data.feed_host ?? DASH })
              : t("admin.eol.footer.refresh_off")}
          </p>
        </FeedFooter>
      }
      metrics={[
        {
          label: t("admin.eol.kpi.snapshot_date"),
          // B3: was the raw `2026-08-14` the backend sends.
          value: formatAbsoluteDate(data.snapshot_date, locale),
          tooltip: ageDays != null ? t("admin.eol.kpi.snapshot_age", { count: ageDays }) : undefined,
          testId: "eol-kpi-snapshot-date",
          dataValue: data.snapshot_date,
        },
        {
          label: t("admin.eol.kpi.flagged_total"),
          value: formatCount(data.eol_flagged_total, locale),
          testId: "eol-kpi-flagged-total",
          dataValue: data.eol_flagged_total,
        },
        {
          label: t("admin.eol.kpi.stamped_cleared"),
          value: formatStampedCleared(data.stamped, data.cleared, locale),
          testId: "eol-kpi-stamped-cleared",
          dataValue:
            data.stamped == null && data.cleared == null
              ? null
              : `${data.stamped ?? 0}/${data.cleared ?? 0}`,
        },
        {
          label: t("admin.eol.kpi.next_refresh"),
          value: data.next_refresh_at ? formatRelativeToNow(data.next_refresh_at, locale, now) : DASH,
          // B3: every absolute-time tooltip in the product reads the same
          // way and names its zone.
          tooltip: data.next_refresh_at ? formatAbsoluteTime(data.next_refresh_at, locale) : undefined,
          testId: "eol-kpi-next-refresh",
          dataValue: data.next_refresh_at,
        },
      ]}
    />
  );
}
