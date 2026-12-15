// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * TrivyDBPanel: the Trivy DB row of the "Data feeds" box on admin/health.
 *
 * A freshness badge, four figures (last update, vulnerabilities tracked, DB
 * version, next refresh) and the cache directory and repository in mono
 * under the title. When the worker has not downloaded the DB yet
 * (`last_update === null` or `freshness === "unknown"`) the figures give way
 * to a sentence that says so.
 *
 * The badge pairs an icon with the translated freshness, so colour is not
 * the only cue; the absolute timestamp is on the value's `title`.
 */
import {
  AlertIcon,
  CheckCircleIcon,
  DatabaseIcon,
  ShieldIcon,
} from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import {
  type TrivyDbFreshness,
  type TrivyDbStatus,
} from "@/features/admin/health/api/adminTrivyHealthApi";
import { useAdminTrivyHealth } from "@/features/admin/health/api/useAdminTrivyHealth";
import { FeedFooter, FeedRow, FeedRowSkeleton } from "@/features/admin/health/FeedRow";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { formatAbsoluteTime } from "@/lib/absoluteTime";
import { formatNumber, resolveLocale } from "@/lib/format";
import { formatRelativeToNow } from "@/lib/relativeTime";
import { cn } from "@/lib/utils";
import { formatBytes } from "@/lib/zipFolder";

const DASH = "—";

function freshnessVisuals(freshness: TrivyDbFreshness): {
  icon: typeof CheckCircleIcon;
  badge: string;
} {
  if (freshness === "fresh") {
    return {
      icon: CheckCircleIcon,
      badge: "border-status-success-border bg-status-success-subtle text-status-success-foreground",
    };
  }
  if (freshness === "stale") {
    return {
      icon: ShieldIcon,
      badge: "border-status-warning-border bg-status-warning-subtle text-status-warning-foreground",
    };
  }
  // very_stale — unknown never reaches here because the empty state owns it.
  return {
    icon: AlertIcon,
    badge: "border-status-danger-border bg-status-danger-subtle text-status-danger-foreground",
  };
}

function formatVulnCount(count: number | null, locale?: string): string {
  if (count == null) return DASH;
  // Locale-aware thousands separator; the choice is the platform's, not ours.
  // B4: through the shared helper, which is where the two identical copies
  // of this in the sibling panels went as well.
  return formatNumber(count, locale);
}

interface TrivyDBPanelProps {
  /** Optional override for unit tests so the relative-time output is deterministic. */
  now?: number;
}

export function TrivyDBPanel({ now }: TrivyDBPanelProps = {}) {
  const { t, i18n } = useTranslation("admin");
  const query = useAdminTrivyHealth();
  const locale = resolveLocale(i18n);

  const footer = (cacheDir: string, repository: string) => (
    <FeedFooter testId="admin-trivy-db-footer">
      <p>
        <span className="font-sans">{t("admin.trivy_db.footer.cache_dir")}:</span> {cacheDir}
      </p>
      <p>
        <span className="font-sans">{t("admin.trivy_db.footer.repository")}:</span> {repository}
      </p>
    </FeedFooter>
  );
  const common = {
    icon: DatabaseIcon,
    title: t("admin.trivy_db.heading"),
    fetching: query.isFetching,
    fetchingTestId: "admin-trivy-db-fetching",
    "data-testid": "admin-trivy-db-panel",
  };

  if (query.isLoading) {
    return (
      <FeedRow {...common} busy>
        <FeedRowSkeleton testId="admin-trivy-db-skeleton" />
      </FeedRow>
    );
  }

  if (query.isError) {
    return (
      <FeedRow {...common}>
        <Alert variant="destructive" data-testid="admin-trivy-db-error">
          <AlertDescription>{t(adminErrorMessageKey(query.error))}</AlertDescription>
        </Alert>
      </FeedRow>
    );
  }

  const data: TrivyDbStatus | undefined = query.data;
  if (!data) {
    return null;
  }

  // Not downloaded yet: the backend sends `last_update === null` or
  // `freshness === "unknown"` (it degrades to unknown when the cache
  // directory is unreadable instead of failing).
  const isEmpty = data.last_update === null || data.freshness === "unknown";

  if (isEmpty) {
    return (
      <FeedRow
        {...common}
        status="empty"
        footer={footer(data.cache_dir, data.repository)}
      >
        <div className="text-sm" data-testid="admin-trivy-db-empty">
          <p>{t("admin.trivy_db.empty.title")}</p>
          <p className="text-xs text-muted-foreground">{t("admin.trivy_db.empty.description")}</p>
        </div>
      </FeedRow>
    );
  }

  const visuals = freshnessVisuals(data.freshness);
  const Icon = visuals.icon;
  // B3: every absolute-time tooltip in the product reads the same way and
  // names its zone.
  const lastUpdateAbs = data.last_update ? formatAbsoluteTime(data.last_update, locale) : "";

  return (
    <FeedRow
      {...common}
      status={data.freshness}
      badge={
        <Badge
          variant="outline"
          className={cn("gap-1 text-xs", visuals.badge)}
          data-testid="admin-trivy-db-freshness-badge"
          data-freshness={data.freshness}
        >
          <Icon className="h-3 w-3" aria-hidden />
          {t(`admin.trivy_db.freshness.${data.freshness}`)}
        </Badge>
      }
      footer={footer(data.cache_dir, data.repository)}
      metrics={[
        {
          label: t("admin.trivy_db.kpi.last_update"),
          value: data.last_update ? formatRelativeToNow(data.last_update, locale, now) : DASH,
          tooltip: lastUpdateAbs,
          testId: "admin-trivy-db-kpi-last-update",
        },
        {
          label: t("admin.trivy_db.kpi.vuln_count"),
          value: formatVulnCount(data.vuln_count, locale),
          testId: "admin-trivy-db-kpi-vuln-count",
        },
        {
          label: t("admin.trivy_db.kpi.db_version"),
          value:
            data.db_size_bytes != null
              ? `${data.db_version ?? DASH} (${formatBytes(data.db_size_bytes)})`
              : (data.db_version ?? DASH),
          testId: "admin-trivy-db-kpi-db-version",
        },
        {
          // G0-5: the label states the field and the value states when, so
          // a refresh that is overdue reads "Next refresh: 5 days ago"
          // rather than "Next refresh in 5 days ago".
          label: t("admin.trivy_db.kpi.next_refresh"),
          value: data.next_refresh_at
            ? formatRelativeToNow(data.next_refresh_at, locale, now)
            : DASH,
          tooltip: data.next_refresh_at
            ? formatAbsoluteTime(data.next_refresh_at, locale)
            : undefined,
          testId: "admin-trivy-db-kpi-next-refresh",
        },
      ]}
    />
  );
}
