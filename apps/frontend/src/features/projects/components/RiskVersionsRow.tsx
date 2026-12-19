// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The v1 and v2 overall scores side by side, one row of the Risk box, for the
 * period both are shown (stage 3, D3-15). v1 stays what releases and reports
 * use; v2 is the current view.
 */
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

export function RiskVersionsRow({
  v1,
  v2,
  to,
}: {
  /** Formatted score, or the sentence that there is none. */
  v1: string;
  v2: string;
  /** Where the v1 score is explained; none for a project never scanned. */
  to?: string;
}) {
  const { t } = useTranslation("project_detail");
  const cell = (label: string, value: string, source: string, testId: string) => (
    <span className="block" data-testid={testId}>
      <span className="block">{label}</span>
      <span className="block font-semibold tabular-nums" data-testid={`${testId}-value`}>
        {value}
      </span>
      <span className="block text-xs text-muted-foreground">{source}</span>
    </span>
  );
  const v1Cell = cell(t("risk_v2.v1"), v1, t("risk_v2.v1_source"), "risk-v1");
  return (
    <li className="grid grid-cols-2 gap-3 px-4 py-2 text-sm" data-testid="risk-versions">
      {to ? (
        <Link
          to={to}
          className="hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          data-testid="risk-v1-link"
        >
          {v1Cell}
        </Link>
      ) : (
        v1Cell
      )}
      {cell(t("risk_v2.v2"), v2, t("risk_v2.v2_source"), "risk-v2")}
    </li>
  );
}
