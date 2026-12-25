// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The most urgent open findings of the linked projects, ordered by the tier
 * each has for this service.
 */
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Notice } from "@/components/primer/Notice";
import { SeverityLabel } from "@/components/primer/SeverityLabel";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import { FINDING_PARAM } from "@/features/projects/devsecops/findingsApi";

import { TOP_FINDINGS_LIMIT, useServiceFindings, type LinkedProject } from "./api";
import { TierLabel } from "./labels";
import { topFindings } from "./priority";

export function TopFindings({
  serviceId,
  projects,
}: {
  serviceId: string;
  projects: LinkedProject[];
}) {
  const { t } = useTranslation("services");
  const { t: tc } = useTranslation("devsecops");
  const features = useDeploymentFeatures();
  const available = !!features.security_finding_states && !!features.finding_priority;
  const results = useServiceFindings(serviceId, projects, available);

  // ServicesGate has the `/v1/about` answer before this renders, so the
  // "unavailable" note never shows for a switch that is only loading.
  if (!available) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="service-findings-unavailable">
        {t("findings.unavailable")}
      </p>
    );
  }
  if (results.some((r) => r.isPending)) {
    return (
      <div className="space-y-2" aria-busy="true" data-testid="service-findings-loading">
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-8 w-full" />
      </div>
    );
  }
  const lists = results.flatMap((r) => (r.data ? [r.data] : []));
  const failed = results.some((r) => r.isError);
  const partial = lists.some((l) => l.partial);
  const rows = topFindings(lists, TOP_FINDINGS_LIMIT);

  return (
    <div className="space-y-2">
      {failed ? (
        <Notice tone="error" data-testid="service-findings-error">
          {t("findings.load_failed")}
        </Notice>
      ) : null}
      {partial ? (
        <Notice tone="warning" data-testid="service-findings-partial">
          {t("findings.partial")}
        </Notice>
      ) : null}
      {rows.length === 0 ? (
        failed ? null : (
          <p className="text-sm text-muted-foreground" data-testid="service-findings-empty">
            {t("findings.empty")}
          </p>
        )
      ) : (
        <TableFrame data-testid="service-findings">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b text-left text-xs text-muted-foreground">
                <th scope="col" className="px-3 py-2 font-semibold">{t("findings.tier")}</th>
                <th scope="col" className="px-3 py-2 font-semibold">{t("findings.severity")}</th>
                <th scope="col" className="px-3 py-2 font-semibold">{t("findings.finding")}</th>
                <th scope="col" className="px-3 py-2 font-semibold">{t("findings.check")}</th>
                <th scope="col" className="px-3 py-2 font-semibold">{t("field.project")}</th>
                <th scope="col" className="px-3 py-2 font-semibold">{t("findings.reasons")}</th>
              </tr>
            </thead>
            <tbody>
              {rows.map(({ item, projectId, projectName, tier, reasons }) => (
                <tr
                  key={item.id}
                  className="h-10 border-b last:border-b-0 hover:bg-muted/50"
                  data-testid="service-finding-row"
                  data-finding-id={item.id}
                  data-tier={tier}
                >
                  <td className="px-3 py-1"><TierLabel tier={tier} /></td>
                  <td className="px-3 py-1">
                    <SeverityLabel severity={item.severity} plain />
                  </td>
                  <td className="max-w-xs px-3 py-1">
                    <Link
                      to={`/projects/${projectId}?tab=devsecops&view=findings&${FINDING_PARAM}=${item.id}`}
                      className="block truncate font-mono text-xs text-brand hover:underline"
                      title={item.vulnerability_ref ?? item.rule_id}
                    >
                      {item.vulnerability_ref ?? item.rule_id}
                    </Link>
                  </td>
                  <td className="px-3 py-1">{tc(`check.${item.check_type}`)}</td>
                  <td className="px-3 py-1">{projectName}</td>
                  <td className="px-3 py-1 text-xs text-muted-foreground">
                    {reasons.map((code) => t(`reason.${code}`)).join(", ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </TableFrame>
      )}
    </div>
  );
}
