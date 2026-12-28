// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * MaliciousPanel: the malicious package snapshot row of the "Data feeds"
 * box on admin/health (#26).
 *
 * Sibling of {@link EolPanel}, with the same status precedence (disabled →
 * stale → skipped → ok) and two differences that matter.
 *
 * The staleness window is 60 days rather than 180. End-of-life dates move on
 * a product's release calendar; malicious advisories are published daily, so
 * a two-month-old snapshot has stopped answering the question it is asked.
 * The backend owns the threshold and sends `snapshot_stale`, so the panel
 * does not recompute it — the number can be tuned per deployment.
 *
 * The figures lead with `newly_flagged` rather than the running total. That
 * is the count this beat exists to produce: packages already in stock that an
 * advisory caught up with, which no scan would have surfaced because nobody
 * re-scans an old release.
 *
 * e2e anchors: row `data-testid="malicious-panel"` + `data-status`; each
 * figure carries `data-testid` + raw `data-value`.
 */
import {
  AlertIcon,
  CheckCircleIcon,
  CircleSlashIcon,
  ShieldIcon,
  ShieldXIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { type MaliciousStatus } from "@/features/admin/health/api/adminMaliciousHealthApi";
import { useAdminMaliciousHealth } from "@/features/admin/health/api/useAdminMaliciousHealth";
import { FeedFooter, FeedRow, FeedRowSkeleton } from "@/features/admin/health/FeedRow";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import {
  ABSENT,
  formatAbsoluteDate,
  formatAbsoluteTime,
} from "@/lib/absoluteTime";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

type PanelStatus = "ok" | "stale" | "skipped" | "disabled";

function statusVisuals(status: PanelStatus) {
  switch (status) {
    case "disabled":
      return { icon: CircleSlashIcon, badge: "text-muted-foreground" };
    case "stale":
    case "skipped":
      return {
        icon: AlertIcon,
        badge: "border-status-warning text-status-warning-foreground",
      };
    default:
      return {
        icon: CheckCircleIcon,
        badge: "border-status-success text-status-success-foreground",
      };
  }
}

export function MaliciousPanel() {
  const { t, i18n } = useTranslation("admin");
  const query = useAdminMaliciousHealth();
  const locale = resolveLocale(i18n);

  const common = {
    icon: ShieldXIcon,
    title: t("admin.malicious.heading"),
    fetching: query.isFetching,
    fetchingTestId: "malicious-fetching",
    "data-testid": "malicious-panel",
  };

  if (query.isLoading) {
    return (
      <FeedRow {...common} busy>
        <FeedRowSkeleton testId="malicious-skeleton" />
      </FeedRow>
    );
  }

  if (query.isError) {
    return (
      <FeedRow {...common}>
        <Alert variant="destructive" data-testid="malicious-error">
          <AlertDescription>{t(adminErrorMessageKey(query.error))}</AlertDescription>
        </Alert>
      </FeedRow>
    );
  }

  const data: MaliciousStatus | undefined = query.data;
  if (!data) return null;

  const status: PanelStatus = !data.enabled
    ? "disabled"
    : data.snapshot_stale
      ? "stale"
      : // A run can fetch the snapshot and fail afterwards, so the reason
        // decides, not the fetch outcome alone.
        data.skipped_reason !== "refresh_disabled" &&
          (data.last_result === "skipped" || data.skipped_reason !== null)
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
          data-testid="malicious-status-badge"
          data-status={status}
        >
          <StatusIcon className="h-3 w-3" aria-hidden />
          {t(`admin.malicious.status.${status}`)}
        </Badge>
      }
      notes={
        <>
          {status === "stale" ? (
            <p
              className="flex items-center gap-1.5 text-xs text-status-warning-foreground"
              data-testid="malicious-stale-note"
            >
              <AlertIcon size={12} className="shrink-0" />
              {t("admin.malicious.stale_note")}
            </p>
          ) : null}
          {data.newly_flagged ? (
            <p
              className="flex items-center gap-1.5 text-xs text-risk-critical-foreground"
              data-testid="malicious-newly-flagged-note"
            >
              <ShieldIcon size={12} className="shrink-0" />
              {t("admin.malicious.newly_flagged_note", { count: data.newly_flagged })}
            </p>
          ) : null}
        </>
      }
      footer={
        <FeedFooter testId="malicious-footer">
          <p>
            {t("admin.malicious.footer", {
              ecosystems: data.ecosystems.length,
              stamped: data.stamped ?? 0,
              last: formatAbsoluteTime(data.last_attempt_at, locale),
            })}
          </p>
        </FeedFooter>
      }
      metrics={[
        {
          label: t("admin.malicious.kpi.newly_flagged"),
          value: data.newly_flagged == null ? ABSENT : formatNumber(data.newly_flagged, locale),
          testId: "malicious-kpi-newly-flagged",
          dataValue: data.newly_flagged ?? "",
        },
        {
          label: t("admin.malicious.kpi.flagged_total"),
          value: data.flagged_total == null ? ABSENT : formatNumber(data.flagged_total, locale),
          testId: "malicious-kpi-flagged-total",
          dataValue: data.flagged_total ?? "",
        },
        {
          label: t("admin.malicious.kpi.snapshot"),
          // B3: was the raw `2026-08-14` the backend sends.
          value: formatAbsoluteDate(data.snapshot_date, locale),
          testId: "malicious-kpi-snapshot",
          dataValue: data.snapshot_date ?? "",
          hint: t("admin.malicious.kpi.snapshot_hint", { count: data.purl_count }),
        },
        {
          label: t("admin.malicious.kpi.next_tick"),
          value: formatAbsoluteTime(data.next_refresh_at, locale),
          testId: "malicious-kpi-next-tick",
          dataValue: data.next_refresh_at ?? "",
          hint: data.refresh_enabled
            ? t("admin.malicious.kpi.refresh_on")
            : t("admin.malicious.kpi.refresh_off"),
        },
      ]}
    />
  );
}
