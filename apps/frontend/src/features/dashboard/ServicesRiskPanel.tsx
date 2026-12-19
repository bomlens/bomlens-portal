// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The dashboard's per-service view (stage 3, unit 3-12): the services the
 * caller can see and, for each, the highest v2 risk score of its linked
 * projects. A score of a project is its `risk_v2.overall`, read from the
 * governance endpoint; a service whose projects are not all known says so
 * instead of looking clean.
 *
 * Shown only while both `SERVICES_ENABLED` and `RISK_V2_ENABLED` are on
 * (`features.services`, `features.risk_v2`). The number of requests is bounded
 * by the two limits below, which the box states.
 */
import { ServerIcon } from "@primer/octicons-react";
import { useQueries } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { Button } from "@/components/primer/Button";
import { Skeleton } from "@/components/primer/Skeleton";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import {
  GOVERNANCE_QUERY_KEY,
  getProjectGovernance,
} from "@/features/projects/api/governance";
import { useRiskV2Enabled } from "@/features/risk/useRiskV2Enabled";
import {
  useServiceDetails,
  useServices,
  type Service,
  type ServiceDetail,
} from "@/features/services/api";
import { formatNumber, resolveLocale } from "@/lib/format";

import { summarizeServiceRisk, type ServiceRiskSummary } from "./serviceRisk";

export const SERVICE_ROW_LIMIT = 8;
export const SERVICE_PROJECT_LIMIT = 10;

export function ServicesRiskPanel() {
  const services = useDeploymentFeatures().services === true;
  const riskV2 = useRiskV2Enabled();
  return services && riskV2 ? <ServicesRiskBox /> : null;
}

function ServicesRiskBox() {
  const { t, i18n } = useTranslation("dashboard");
  const locale = resolveLocale(i18n);
  const list = useServices(1);
  const shown: Service[] = list.data?.items.slice(0, SERVICE_ROW_LIMIT) ?? [];
  const details = useServiceDetails(shown.map((s) => s.id));
  const projectIds = [
    ...new Set(
      details.flatMap((d) =>
        (d.data?.projects ?? []).slice(0, SERVICE_PROJECT_LIMIT).map((p) => p.id),
      ),
    ),
  ];
  const bands = useQueries({
    queries: projectIds.map((id) => ({
      queryKey: [...GOVERNANCE_QUERY_KEY, id],
      queryFn: () => getProjectGovernance(id),
      staleTime: 60_000,
    })),
  });
  const bandById = new Map(projectIds.map((id, index) => [id, bands[index]]));

  function summaryOf(detail: ServiceDetail): ServiceRiskSummary | null {
    const reads = detail.projects.slice(0, SERVICE_PROJECT_LIMIT).map((p) => bandById.get(p.id));
    if (reads.some((r) => !r || r.isPending)) return null;
    return summarizeServiceRisk(
      reads.map((r) => (r?.isError ? null : (r?.data?.risk_v2 ?? null))),
      detail.projects.length,
    );
  }

  return (
    <SummaryBox
      title={t("services_risk.title")}
      end={
        <Link
          to="/services"
          className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
          data-testid="dashboard-services-view-all"
        >
          {t("services_risk.view_all")}
        </Link>
      }
      layout="flush"
      source={t("services_risk.source")}
      limit={t("services_risk.limit", {
        services: SERVICE_ROW_LIMIT,
        projects: SERVICE_PROJECT_LIMIT,
      })}
      data-testid="dashboard-services"
    >
      {list.isPending ? (
        <div className="space-y-2 px-4 py-4" aria-busy="true" data-testid="dashboard-services-loading">
          <Skeleton className="h-8 w-full" />
          <Skeleton className="h-8 w-full" />
        </div>
      ) : list.isError ? (
        <div className="flex flex-wrap items-center gap-2 px-4 py-3 text-sm" data-testid="dashboard-services-error">
          <span className="text-muted-foreground">{t("services_risk.load_failed")}</span>
          <Button type="button" size="sm" variant="outline" onClick={() => void list.refetch()}>
            {t("services_risk.retry")}
          </Button>
        </div>
      ) : shown.length === 0 ? (
        <EmptyState
          data-testid="dashboard-services-empty"
          icon={<ServerIcon />}
          title={t("services_risk.empty")}
        />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm" data-testid="dashboard-services-table">
            <thead>
              <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                <th scope="col" className="px-4 py-2">{t("services_risk.column.service")}</th>
                <th scope="col" className="px-3 py-2 text-right">{t("services_risk.column.risk")}</th>
                <th scope="col" className="px-3 py-2 text-right">{t("services_risk.column.projects")}</th>
                <th scope="col" className="px-3 py-2">{t("services_risk.column.note")}</th>
              </tr>
            </thead>
            <tbody>
              {shown.map((service, index) => {
                const detail = details[index];
                const summary = detail?.data ? summaryOf(detail.data) : null;
                const loading = !detail || detail.isPending || (!!detail.data && !summary);
                const note = detail?.isError ? "failed" : summary?.note;
                return (
                  <tr
                    key={service.id}
                    className="h-10 border-b last:border-b-0 hover:bg-muted/50"
                    data-testid="dashboard-service-row"
                    data-service-id={service.id}
                    data-note={loading ? undefined : note}
                  >
                    <td className="px-4">
                      <Link
                        to={`/services/${service.id}`}
                        className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2"
                        data-testid="dashboard-service-link"
                      >
                        {service.name}
                      </Link>
                    </td>
                    <td className="px-3 text-right tabular-nums" data-testid="dashboard-service-risk">
                      {loading ? (
                        <Skeleton className="ml-auto h-4 w-8" />
                      ) : summary?.score == null ? (
                        <span className="text-muted-foreground">{t("services_risk.unknown")}</span>
                      ) : (
                        formatNumber(Math.round(summary.score), locale)
                      )}
                    </td>
                    <td className="px-3 text-right tabular-nums">
                      {formatNumber(service.linked_project_count, locale)}
                    </td>
                    <td className="px-3 text-xs text-muted-foreground">
                      {!loading && note ? t(`services_risk.note.${note}`) : null}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </SummaryBox>
  );
}
