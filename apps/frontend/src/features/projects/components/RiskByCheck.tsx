// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `risk_v2` on the Overview tab (stage 3, unit 3-12): one row per check with
 * its 0 to 100 score, or the reason there is none. The v2 overall score is the
 * highest axis, so the number in the Risk box above appears again in that
 * axis's row, in normal text; no separate overall row is drawn.
 */
import { QuestionIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { SummaryBox } from "@/components/primer/SummaryBox";
import type { RiskV2 } from "@/features/risk/riskVocabulary";
import { formatNumber, resolveLocale } from "@/lib/format";

export function RiskByCheck({ risk }: { risk: RiskV2 }) {
  const { t, i18n } = useTranslation("project_detail");
  const locale = resolveLocale(i18n);
  return (
    <SummaryBox
      title={t("risk_v2.title")}
      className="md:col-span-2"
      source={t("risk_v2.source")}
      limit={t("risk_v2.limit")}
      data-testid="risk-by-check"
    >
      {risk.axes.map((row) => (
        <li
          key={row.axis}
          className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2 text-sm"
          data-testid="risk-axis"
          data-axis={row.axis}
          data-state={row.state}
          data-reason={row.reason ?? undefined}
        >
          <span className="min-w-0 flex-1">{t(`risk_v2.axis.${row.axis}`)}</span>
          <span className="inline-flex items-center gap-2">
            {row.state === "stale" ? (
              <span className="text-xs text-muted-foreground" data-testid="risk-axis-stale">
                {t("risk_v2.stale")}
              </span>
            ) : null}
            {row.score === null ? (
              <span className="inline-flex items-center gap-1 text-muted-foreground">
                <QuestionIcon size={12} aria-hidden />
                <span data-testid="risk-axis-reason">
                  {t(`risk_v2.reason.${row.reason ?? "never"}`)}
                </span>
              </span>
            ) : (
              <span className="font-semibold tabular-nums" data-testid="risk-axis-score">
                {formatNumber(Math.round(row.score), locale)}
              </span>
            )}
          </span>
        </li>
      ))}
    </SummaryBox>
  );
}
