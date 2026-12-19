// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { ChecklistIcon, ShieldIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { SummaryCountRow } from "@/components/primer/SummaryCountRow";
import {
  SummaryMetricRow,
  type MetricDelta,
} from "@/components/primer/SummaryMetricRow";
import { RiskByCheck } from "@/features/projects/components/RiskByCheck";
import { RiskVersionsRow } from "@/features/projects/components/RiskVersionsRow";
import { useRiskV2Enabled } from "@/features/risk/useRiskV2Enabled";
import { useProjectGovernance } from "@/features/projects/api/governance";
import { formatNumber, formatSignedDelta, resolveLocale } from "@/lib/format";

/**
 * What a scan result cannot tell you about itself, on the Overview tab.
 *
 * A scan report says what is in the code. These two summary boxes say what
 * the organisation has decided about it and which way it is moving: whether
 * a known-exploited finding is near its deadline, whether someone is waiting
 * on an approval, the risk score, and the critical count over the last few
 * scans. The build gate's verdict and its reasons are the build gate box
 * beside them; the header meta line repeats the gate, the score and the
 * approvals above every tab.
 *
 * Count rows open the rows they count: the KEV deadline count opens the
 * Vulnerabilities tab filtered to those findings (`kev_due=1`, the same
 * predicate the count uses), the approvals count this project's approvals.
 * The risk score and the critical trend are
 * metric rows that link to the findings behind them. No surface is filled
 * with a risk colour.
 *
 * Live state only: the page leaves these out while a historical snapshot is
 * pinned, because approvals and KEV deadlines have no historical form.
 */
export interface GovernanceSummaryProps {
  projectId: string;
}

export function GovernanceSummary({ projectId }: GovernanceSummaryProps) {
  const { t, i18n } = useTranslation("project_detail");
  const locale = resolveLocale(i18n);
  const query = useProjectGovernance(projectId);
  const riskV2Enabled = useRiskV2Enabled();
  const attentionTitle = t("governance.attention_title");
  const riskTitle = t("governance.risk_title");
  const attentionSource = t("governance.box_source_attention");
  const riskSource = t("governance.box_source_risk");

  if (query.isPending) {
    return (
      <>
        {[attentionTitle, riskTitle].map((title) => (
          <SummaryBox
            key={title}
            title={title}
            source={title === attentionTitle ? attentionSource : riskSource}
            data-testid="governance-summary-loading"
          >
            {[0, 1].map((i) => (
              <li key={i} className="px-4 py-2">
                <Skeleton className="h-9" />
              </li>
            ))}
          </SummaryBox>
        ))}
      </>
    );
  }

  // A summary that failed to load must not read as no deadlines and no
  // approvals. It says nothing rather than something false.
  if (query.isError) {
    return (
      <SummaryBox
        title={attentionTitle}
        layout="body"
        className="md:col-span-2"
        source={attentionSource}
        data-testid="governance-summary-error"
      >
        <p className="text-muted-foreground">{t("governance.error")}</p>
      </SummaryBox>
    );
  }

  const band = query.data;
  const riskV2 = riskV2Enabled ? band.risk_v2 : undefined;
  const kevTotal = band.kev_sla.overdue + band.kev_sla.due_soon;
  const latest = band.trend.at(-1)?.critical ?? 0;
  const first = band.trend.at(0)?.critical ?? 0;
  const delta = latest - first;
  const trendDelta: MetricDelta | undefined =
    band.trend.length < 2
      ? undefined
      : {
          text: formatSignedDelta(delta, locale),
          direction: delta > 0 ? "up" : delta < 0 ? "down" : "flat",
          tone: delta > 0 ? "bad" : delta < 0 ? "good" : "neutral",
        };
  const vulnerabilitiesTab = `/projects/${band.project_id}?tab=vulnerabilities`;

  return (
    <>
      <SummaryBox
        title={attentionTitle}
        source={attentionSource}
        limit={t("governance.box_limit_attention")}
        data-testid="governance-attention"
      >
        <SummaryCountRow
          icon={ShieldIcon}
          label={t("governance.kev")}
          description={
            kevTotal > 0
              ? t("governance.kev_split", {
                  overdue: band.kev_sla.overdue,
                  dueSoon: band.kev_sla.due_soon,
                })
              : t("governance.kev_source")
          }
          count={kevTotal}
          to={`${vulnerabilitiesTab}&kev_due=1`}
          data-testid="governance-kev"
        />
        <SummaryCountRow
          icon={ChecklistIcon}
          label={t("governance.approvals")}
          description={t("governance.approvals_source")}
          count={band.pending_approvals}
          to={`/approvals?project=${band.project_id}`}
          data-testid="governance-approvals"
        />
      </SummaryBox>

      <SummaryBox
        title={riskTitle}
        source={riskSource}
        limit={band.scanned ? t("governance.box_limit_risk") : undefined}
        data-testid="governance-risk-box"
      >
        {riskV2 ? (
          <RiskVersionsRow
            v1={
              band.scanned
                ? formatNumber(Math.round(band.risk_score), locale)
                : t("governance.never_scanned")
            }
            v2={
              riskV2.overall === null
                ? t("risk_v2.unknown")
                : formatNumber(Math.round(riskV2.overall), locale)
            }
            to={band.scanned ? vulnerabilitiesTab : undefined}
          />
        ) : (
          <SummaryMetricRow
            label={t("governance.risk")}
            value={
              band.scanned
                ? formatNumber(Math.round(band.risk_score), locale)
                : t("governance.never_scanned")
            }
            source={t("governance.risk_source")}
            to={band.scanned ? vulnerabilitiesTab : undefined}
            data-testid="governance-risk"
          />
        )}
        {/* An unscanned project has no critical count to trend; a 0 here
            would read as a clean one. */}
        {band.scanned ? (
        <SummaryMetricRow
          label={t("governance.trend")}
          value={formatNumber(latest, locale)}
          delta={trendDelta}
          sparkline={band.trend.map((point) => point.critical)}
          source={
            band.trend.length < 2
              ? t("governance.trend_needs_history")
              : t("governance.trend_source", { scans: band.trend.length })
          }
          to={`${vulnerabilitiesTab}&severity=critical`}
          data-testid="governance-trend"
        />
        ) : null}
      </SummaryBox>

      {riskV2 ? <RiskByCheck risk={riskV2} /> : null}
    </>
  );
}
