// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Fragment, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Skeleton } from "@/components/primer/Skeleton";
import { useProjectGovernance } from "@/features/projects/api/governance";
import { GateReleasedCount } from "@/features/projects/components/GateReleasedCount";
import { useRiskV2Enabled } from "@/features/risk/useRiskV2Enabled";
import { formatNumber, resolveLocale } from "@/lib/format";
import { cn } from "@/lib/utils";

/**
 * The project header's meta line (design-system principle 11): the build
 * gate, the risk score and the approvals waiting, as plain text separated by
 * middle dots, above every tab.
 *
 * It replaces the governance band of five tiles. The detail (gate reasons,
 * KEV deadlines, the critical trend) lives once, on the Overview tab; this
 * line keeps only the standing facts a reader needs while working inside any
 * tab. Nothing is filled with a colour: a blocked gate is the word
 * "Blocked" in the danger colour, never a red panel (principle 7).
 *
 * It describes the live project, so the page hides it while a historical
 * snapshot is pinned. A line that fails to load says so rather than reading
 * as a passing gate.
 */
export interface ProjectHeaderMetaProps {
  projectId: string | null;
}

function Item({ label, children, testId }: { label: string; children: ReactNode; testId: string }) {
  return (
    <span className="inline-flex items-baseline gap-1" data-testid={testId}>
      <span>{label}</span>
      {children}
    </span>
  );
}

export function ProjectHeaderMeta({ projectId }: ProjectHeaderMetaProps) {
  const { t, i18n } = useTranslation("project_detail");
  const locale = resolveLocale(i18n);
  const query = useProjectGovernance(projectId);
  const riskV2Enabled = useRiskV2Enabled();

  if (query.isPending) {
    return <Skeleton className="h-4 w-64" data-testid="project-header-meta-loading" />;
  }
  if (query.isError) {
    return (
      <p className="text-xs text-muted-foreground" data-testid="project-header-meta-error">
        {t("governance.error")}
      </p>
    );
  }

  const band = query.data;
  const gate = band.gate.status;
  const items: ReactNode[] = [
    <Item key="gate" label={t("governance.gate")} testId="project-header-gate">
      <span
        className={cn(gate === "fail" && "font-semibold text-status-danger-foreground")}
        data-status={gate ?? "none"}
      >
        {gate === null ? t("governance.gate_unknown") : t(`governance.gate_${gate}`)}
      </span>
      <GateReleasedCount
        count={band.gate.released_by_exception}
        testId="project-header-gate-released"
      />
    </Item>,
    <Item key="risk" label={t("governance.risk")} testId="project-header-risk">
      {band.scanned ? (
        <span className="tabular-nums" data-testid="project-header-risk-value">
          {formatNumber(Math.round(band.risk_score), locale)}
        </span>
      ) : (
        <span>{t("governance.never_scanned")}</span>
      )}
    </Item>,
    <Item key="approvals" label={t("governance.approvals")} testId="project-header-approvals">
      {/* The count opens this project's approvals, the rows it counts. A
          zero is plain text. */}
      {band.pending_approvals > 0 ? (
        <Link
          to={`/approvals?project=${band.project_id}`}
          className="tabular-nums text-foreground hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
          data-testid="project-header-approvals-link"
        >
          {formatNumber(band.pending_approvals, locale)}
        </Link>
      ) : (
        <span className="tabular-nums">{formatNumber(0, locale)}</span>
      )}
    </Item>,
  ];

  if (riskV2Enabled && band.risk_v2) {
    items.splice(
      2,
      0,
      <Item key="unknown-axes" label={t("risk_v2.unknown_axes")} testId="project-header-unknown-axes">
        <span className="tabular-nums">{formatNumber(band.risk_v2.unknown_axes, locale)}</span>
      </Item>,
    );
  }

  return (
    <div
      className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground"
      data-testid="project-header-meta"
      data-scanned={band.scanned ? "true" : "false"}
    >
      {items.map((item, i) => (
        <Fragment key={i}>
          {i > 0 ? <span aria-hidden="true">·</span> : null}
          {item}
        </Fragment>
      ))}
    </div>
  );
}
