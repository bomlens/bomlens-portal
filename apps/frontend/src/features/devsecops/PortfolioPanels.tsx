// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The boxes around the matrix of `/devsecops`: the maturity distribution, the
 * recent failures and the evidence summary. Every number here is over all
 * visible projects: the API caps only the matrix and the failure list.
 */
import { Trans, useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { DistributionBar, type DistributionSegment } from "@/components/primer/DistributionBar";
import type { MarkerShape } from "@/components/primer/Marker";
import { SegmentedControl } from "@/components/primer/SegmentedControl";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { SummaryCountRow } from "@/components/primer/SummaryCountRow";
import { SeverityBadge } from "@/features/projects/components/SeverityBadge";

import type { DevSecOpsDashboard, MaturityBucket, OrganizationEvidence } from "./api";
import { EvidenceNoticeBanner } from "./EvidenceItems";
import { FailureReasonLabel } from "./labels";
import { EVIDENCE_ICON } from "./stateIcons";
import {
  EVIDENCE_STATES,
  FAILURE_WINDOWS,
  type FailureWindow,
  type MaturityBucketKey,
  type MaturityFilter,
} from "./vocabulary";

/** Bucket key for the i18n label, the level filter and the test id. */
function bucketKey(bucket: MaturityBucket): MaturityBucketKey {
  if (bucket.level < 3) return bucket.level === 1 ? "level_1" : "level_2";
  return bucket.includes_not_applicable ? "level_3_na" : "level_3";
}

/**
 * Segment fill and shape per bucket. Maturity is not a risk grade and not an
 * action, so the fills are the neutral and success status tokens, never the
 * accent (design-system principle 6). The shape and the word tell the two
 * level 3 buckets apart, not the shade.
 */
const BUCKET_STYLE: Record<MaturityBucketKey, { color: string; shape: MarkerShape }> = {
  level_1: { color: "var(--muted-foreground)", shape: "dash" },
  level_2: { color: "var(--status-success-border)", shape: "ring" },
  level_3: { color: "var(--status-success)", shape: "circle" },
  level_3_na: { color: "var(--status-success-foreground)", shape: "square" },
};

/** A count in a sentence, in its own tabular node. */
const COUNT_SLOT = <span className="tabular-nums" />;

export function MaturityDistribution({
  dashboard,
  level,
  onLevelChange,
}: {
  dashboard: DevSecOpsDashboard;
  level: MaturityFilter;
  onLevelChange: (level: MaturityFilter) => void;
}) {
  const { t } = useTranslation("devsecops");
  // The distribution counts every project; the matrix may hold only the
  // lowest 500. A legend entry filters the matrix only when the two agree,
  // so a count never opens fewer rows than it names.
  const interactive = !dashboard.truncated;
  const segments: DistributionSegment[] = dashboard.maturity_distribution.map((bucket) => {
    const key = bucketKey(bucket);
    return {
      key,
      label: t(`portfolio.distribution.${key}`),
      count: bucket.project_count,
      ...BUCKET_STYLE[key],
      onSelect: interactive ? () => onLevelChange(level === key ? "all" : key) : undefined,
      selected: interactive ? level === key : undefined,
    };
  });
  const total = dashboard.totals.project_count;
  return (
    <SummaryBox
      title={t("portfolio.distribution.title")}
      subtitle={
        <Trans
          t={t}
          i18nKey="portfolio.distribution.level3_count"
          values={{ count: dashboard.totals.level_three_or_above_count, total }}
          components={{ count: COUNT_SLOT, total: COUNT_SLOT }}
        />
      }
      end={interactive ? t("portfolio.distribution.hint") : undefined}
      layout="body"
      data-testid="devsecops-distribution"
    >
      <DistributionBar
        segments={segments}
        label={t("portfolio.distribution.title")}
        legend="chips"
        data-testid="devsecops-bucket"
        footer={
          <p className="text-xs text-muted-foreground">
            {t("portfolio.distribution.note")}{" "}
            {dashboard.level_four_decided ? null : (
              <span data-testid="devsecops-bucket-level_4">
                {t("portfolio.distribution.level_4_note")}
              </span>
            )}
          </p>
        }
      />
    </SummaryBox>
  );
}

export function RecentFailures({
  dashboard,
  days,
  onDaysChange,
}: {
  dashboard: DevSecOpsDashboard;
  days: FailureWindow;
  onDaysChange: (days: FailureWindow) => void;
}) {
  const { t } = useTranslation("devsecops");
  const failures = dashboard.recent_failures;
  return (
    <SummaryBox
      title={t("portfolio.failures.title")}
      subtitle={
        <span data-testid="devsecops-failures-count" data-value={dashboard.recent_failure_count}>
          <Trans
            t={t}
            i18nKey="portfolio.failures.count"
            values={{ count: dashboard.recent_failure_count, days: dashboard.failure_window_days }}
            count={dashboard.recent_failure_count}
            components={{ count: COUNT_SLOT }}
          />
        </span>
      }
      end={
        <SegmentedControl<FailureWindow>
          aria-label={t("portfolio.failures.window")}
          size="small"
          value={days}
          onChange={onDaysChange}
          options={FAILURE_WINDOWS.map((value) => ({
            value,
            label: t("portfolio.failures.days", { count: value }),
            testId: `devsecops-failures-days-${value}`,
          }))}
        />
      }
      data-testid="devsecops-failures"
    >
      {failures.length === 0 ? (
        <li className="px-4 py-3 text-sm text-muted-foreground" data-testid="devsecops-failures-empty">
          {t("portfolio.failures.empty", { days: dashboard.failure_window_days })}
        </li>
      ) : (
        failures.map((failure) => (
          <li
            key={failure.run_id}
            className="flex flex-col gap-1 px-4 py-2 text-sm"
            data-testid={`devsecops-failure-${failure.run_id}`}
          >
            <span className="flex flex-wrap items-center gap-2">
              <span className="font-semibold">{t(`check.${failure.check_type}`)}</span>
              <Link
                to={`/projects/${failure.project_id}?tab=devsecops`}
                className="text-brand hover:underline focus-visible:underline"
                data-testid={`devsecops-failure-link-${failure.run_id}`}
              >
                {failure.project_name}
              </Link>
              <FailureReasonLabel reason={failure.reason} />
            </span>
            <span className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
              {failure.tool_name ? (
                <span className="font-mono">
                  {failure.tool_name} {failure.tool_version ?? ""}
                </span>
              ) : null}
              <span>{t(`trigger.${failure.trigger}`)}</span>
              {failure.ref ? <span className="break-all font-mono">{failure.ref}</span> : null}
              {(["critical", "high"] as const)
                .filter((severity) => failure.counts[severity] > 0)
                .map((severity) => (
                  <span key={severity} className="inline-flex items-center gap-1">
                    <SeverityBadge severity={severity} />
                    <span className="tabular-nums text-foreground">{failure.counts[severity]}</span>
                  </span>
                ))}
              <RelativeTime value={failure.received_at} />
            </span>
          </li>
        ))
      )}
      {dashboard.recent_failure_count > failures.length ? (
        <li className="px-4 py-2 text-xs text-muted-foreground" data-testid="devsecops-failures-truncated">
          {t("portfolio.failures.truncated", {
            shown: failures.length,
            total: dashboard.recent_failure_count,
          })}
        </li>
      ) : null}
    </SummaryBox>
  );
}

/**
 * Items per evidence state. Each count opens the evidence view filtered to
 * that state, the rows it counts; a zero opens nothing.
 */
export function EvidenceSummary({ evidence }: { evidence: OrganizationEvidence }) {
  const { t } = useTranslation("devsecops");
  return (
    <SummaryBox
      title={t("portfolio.evidence.title")}
      subtitle={t("portfolio.evidence.note", { count: evidence.items.length })}
      end={
        <Link
          to="/devsecops/evidence"
          className="text-sm text-brand hover:underline focus-visible:underline"
          data-testid="devsecops-evidence-open"
        >
          {t("portfolio.evidence.open")}
        </Link>
      }
      data-testid="devsecops-evidence-summary"
    >
      {EVIDENCE_STATES.map((state) => (
        <SummaryCountRow
          key={state}
          icon={EVIDENCE_ICON[state]}
          label={t(`evidence.state.${state}`)}
          count={evidence.state_totals[state]}
          to={`/devsecops/evidence?state=${state}`}
          data-testid={`devsecops-evidence-total-${state}`}
        />
      ))}
      <li className="px-4 py-3">
        <EvidenceNoticeBanner notice={evidence.notice} compact />
      </li>
    </SummaryBox>
  );
}
