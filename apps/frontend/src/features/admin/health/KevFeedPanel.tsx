// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * KevFeedPanel: the CISA KEV feed row of the "Data feeds" box on
 * admin/health (Phase C / C2).
 *
 * Same shape as {@link TrivyDBPanel}: a status badge, four figures (last
 * sync, KEV-flagged vulnerabilities, recently listed and delisted, next
 * sync) and the feed host in mono under the title. Status precedence:
 *
 *   1. `enabled === false`      → muted "Disabled" badge. The sync beat is
 *      switched off; the figures still show what the last run left behind
 *      (or the never-ran sentence).
 *   2. never ran (all-null row) → a sentence in place of the figures, the
 *      same convention as the Trivy "not yet downloaded" branch. No result
 *      badge: there is no result to describe yet.
 *   3. `last_result === "skipped"` → amber badge + the raw `skipped_reason`
 *      line so the operator sees *why* (e.g. feed not modified).
 *   4. `last_result === "synced"`  → emerald badge.
 *
 * Badges pair an icon with the translated text, so colour is never the
 * only signal.
 *
 * e2e anchors: row `data-testid="kev-feed-panel"` + `data-status`; each
 * figure carries `data-testid` and a raw `data-value` so Playwright can
 * assert against wire values instead of locale-formatted text.
 */
import {
  AlertIcon,
  CheckCircleIcon,
  CircleSlashIcon,
  ShieldIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { type KevFeedStatus } from "@/features/admin/health/api/adminKevHealthApi";
import { useAdminKevHealth } from "@/features/admin/health/api/useAdminKevHealth";
import { FeedFooter, FeedRow, FeedRowSkeleton } from "@/features/admin/health/FeedRow";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { formatAbsoluteTime } from "@/lib/absoluteTime";
import {
  formatNumber,
  formatSignedDelta,
  resolveLocale,
} from "@/lib/format";
import { formatRelativeToNow } from "@/lib/relativeTime";
import { cn } from "@/lib/utils";

const DASH = "—";

type PanelStatus = "disabled" | "skipped" | "synced";

function statusVisuals(status: PanelStatus): {
  icon: typeof CheckCircleIcon;
  badge: string;
} {
  if (status === "disabled") {
    // Muted — mirrors the Badge `muted` variant palette (BUG-001-safe slate).
    return {
      icon: CircleSlashIcon,
      badge: "border-border bg-muted text-foreground/80",
    };
  }
  if (status === "skipped") {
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

function formatCount(count: number | null, locale?: string): string {
  if (count == null) return DASH;
  return formatNumber(count, locale);
}

/** "+{listed} / −{delisted}" for the delta KPI; dash when the run never wrote deltas. */
function formatListedDelisted(
  listed: number | null,
  delisted: number | null,
  locale?: string,
): string {
  if (listed == null && delisted == null) return DASH;
  // B4: the signs used to be static text, so a sync that listed nothing and
  // delisted nothing read "+0 / −0". The guard above only catches a run that
  // never wrote deltas at all, not one that wrote zeroes.
  return `${formatSignedDelta(listed ?? 0, locale)} / ${formatSignedDelta(
    -(delisted ?? 0),
    locale,
  )}`;
}

interface KevFeedPanelProps {
  /** Optional override for unit tests so the relative-time output is deterministic. */
  now?: number;
}

export function KevFeedPanel({ now }: KevFeedPanelProps = {}) {
  const { t, i18n } = useTranslation("admin");
  const query = useAdminKevHealth();
  const locale = resolveLocale(i18n);

  const common = {
    icon: AlertIcon,
    title: t("admin.kev_feed.heading"),
    fetching: query.isFetching,
    fetchingTestId: "kev-feed-fetching",
    "data-testid": "kev-feed-panel",
  };

  if (query.isLoading) {
    return (
      <FeedRow {...common} busy>
        <FeedRowSkeleton testId="kev-feed-skeleton" />
      </FeedRow>
    );
  }

  if (query.isError) {
    return (
      <FeedRow {...common}>
        <Alert variant="destructive" data-testid="kev-feed-error">
          <AlertDescription>{t(adminErrorMessageKey(query.error))}</AlertDescription>
        </Alert>
      </FeedRow>
    );
  }

  const data: KevFeedStatus | undefined = query.data;
  if (!data) {
    return null;
  }

  // Never-ran contract: no state row on the backend ⇒ every run field is
  // null. `last_attempt_at` is the canonical sentinel (a skipped run still
  // stamps it); we also require `last_result === null` so a degenerate
  // half-written row falls through to the figures instead of hiding data.
  const neverRan = data.last_attempt_at === null && data.last_result === null;

  // Badge precedence: disabled > skipped > synced. The never-ran branch
  // shows a badge only when disabled (that config signal outranks "no runs
  // yet"); otherwise the sentence carries the message alone.
  const status: PanelStatus | null = !data.enabled
    ? "disabled"
    : data.last_result === "skipped"
      ? "skipped"
      : data.last_result === "synced"
        ? "synced"
        : null;

  let badge = null;
  if (status) {
    const visuals = statusVisuals(status);
    const Icon = visuals.icon;
    badge = (
      <Badge
        variant="outline"
        className={cn("gap-1 text-xs", visuals.badge)}
        data-testid="kev-feed-status-badge"
        data-status={status}
      >
        <Icon className="h-3 w-3" aria-hidden />
        {t(`admin.kev_feed.status.${status}`)}
      </Badge>
    );
  }

  const footer = (
    <FeedFooter testId="kev-feed-footer">
      <p>
        <span className="font-sans">{t("admin.kev_feed.footer.feed_host")}:</span> {data.feed_host}
      </p>
    </FeedFooter>
  );

  if (neverRan) {
    return (
      <FeedRow {...common} status={status ?? "empty"} badge={badge} footer={footer}>
        <div className="text-sm" data-testid="kev-feed-empty">
          <p>{t("admin.kev_feed.empty.title")}</p>
          <p className="text-xs text-muted-foreground">{t("admin.kev_feed.empty.description")}</p>
        </div>
      </FeedRow>
    );
  }

  return (
    <FeedRow
      {...common}
      status={status ?? "empty"}
      badge={badge}
      footer={footer}
      notes={
        status === "skipped" && data.skipped_reason ? (
          <p
            className="flex items-center gap-1.5 text-xs text-status-warning-foreground"
            data-testid="kev-feed-skipped-reason"
          >
            <AlertIcon size={12} className="shrink-0" />
            {t("admin.kev_feed.skipped_reason", { reason: data.skipped_reason })}
          </p>
        ) : null
      }
      metrics={[
        {
          label: t("admin.kev_feed.kpi.last_synced"),
          value: data.last_synced_at ? formatRelativeToNow(data.last_synced_at, locale, now) : DASH,
          // B3: every absolute-time tooltip in the product reads the same
          // way and names its zone.
          tooltip: data.last_synced_at ? formatAbsoluteTime(data.last_synced_at, locale) : undefined,
          testId: "kev-feed-kpi-last-synced",
          dataValue: data.last_synced_at,
        },
        {
          label: t("admin.kev_feed.kpi.kev_flagged_total"),
          value: formatCount(data.kev_flagged_total, locale),
          testId: "kev-feed-kpi-flagged-total",
          dataValue: data.kev_flagged_total,
        },
        {
          label: t("admin.kev_feed.kpi.listed_delisted"),
          value: formatListedDelisted(data.listed, data.delisted, locale),
          testId: "kev-feed-kpi-listed-delisted",
          dataValue:
            data.listed == null && data.delisted == null
              ? null
              : `${data.listed ?? 0}/${data.delisted ?? 0}`,
        },
        {
          label: t("admin.kev_feed.kpi.next_refresh"),
          value: data.next_refresh_at ? formatRelativeToNow(data.next_refresh_at, locale, now) : DASH,
          tooltip: data.next_refresh_at ? formatAbsoluteTime(data.next_refresh_at, locale) : undefined,
          testId: "kev-feed-kpi-next-refresh",
          dataValue: data.next_refresh_at,
        },
      ]}
    />
  );
}
