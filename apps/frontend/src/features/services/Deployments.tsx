// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Reported deployments of a service (unit 3-14): the current record of each
 * linked project and environment, newest first. Every value is shown as it
 * was reported, by a person or by CI; the portal does not check it, and the
 * section says so.
 */
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";

import { useServiceDeployments, type DeploymentRecord } from "./api";
import { Pager } from "./Pager";

function Version({ record }: { record: DeploymentRecord }) {
  const { t } = useTranslation("services");
  const parts: string[] = [];
  if (record.release_label) parts.push(t("deployments.release", { label: record.release_label }));
  if (record.scan_id) parts.push(t("deployments.scan", { id: record.scan_id.slice(0, 8) }));
  return (
    <span className="flex flex-wrap items-center gap-2">
      <span>{parts.join(", ")}</span>
      {record.resolved_scan_ids.length === 0 ? (
        <StatusPill tone="neutral" data-testid="service-deployment-unresolved">
          {t("deployments.unresolved")}
        </StatusPill>
      ) : null}
    </span>
  );
}

function Reporter({ record }: { record: DeploymentRecord }) {
  const { t } = useTranslation("services");
  if (record.source === "ci") {
    return (
      <>
        {record.reported_by_api_key_prefix
          ? t("deployments.by_key", { prefix: record.reported_by_api_key_prefix })
          : t("deployments.by_ci")}
      </>
    );
  }
  return <>{t("deployments.by_person")}</>;
}

export function Deployments({ serviceId }: { serviceId: string }) {
  const { t } = useTranslation("services");
  const [page, setPage] = useState(1);
  const query = useServiceDeployments(serviceId, page, true);
  const items = query.data?.items ?? [];

  if (query.isPending) return <Skeleton className="h-16 w-full" />;
  if (query.isError) {
    return (
      <Notice tone="error" data-testid="service-deployments-error">
        {t("deployments.load_failed")}
      </Notice>
    );
  }
  return (
    <div className="space-y-2">
      <p className="text-xs text-muted-foreground" data-testid="service-deployments-reported">
        {t("deployments.reported_note")}
      </p>
      {items.length === 0 ? (
        <p className="text-sm text-muted-foreground" data-testid="service-deployments-empty">
          {t("deployments.empty")}
        </p>
      ) : (
        <>
          <TableFrame data-testid="service-deployments">
            <table className="w-full text-sm">
              <thead>
                <tr className="border-b text-left text-xs text-muted-foreground">
                  <th scope="col" className="px-3 py-2 font-semibold">{t("deployments.project")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("field.environment")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("deployments.version")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("deployments.reporter")}</th>
                  <th scope="col" className="px-3 py-2 font-semibold">{t("deployments.when")}</th>
                </tr>
              </thead>
              <tbody>
                {items.map((record) => (
                  <tr
                    key={record.id}
                    className="h-10 border-b last:border-b-0"
                    data-testid="service-deployment-row"
                    data-environment={record.environment}
                    data-source={record.source}
                  >
                    <td className="px-3 py-1">
                      <Link
                        to={`/projects/${record.project_id}`}
                        className="text-brand hover:underline"
                      >
                        {record.project_name}
                      </Link>
                    </td>
                    <td className="px-3 py-1">{t(`environment.${record.environment}`)}</td>
                    <td className="px-3 py-1">
                      <Version record={record} />
                    </td>
                    <td className="px-3 py-1">
                      <Reporter record={record} />
                    </td>
                    <td className="px-3 py-1">
                      <RelativeTime value={record.reported_at} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </TableFrame>
          <Pager
            page={page}
            total={query.data?.total ?? 0}
            pageSize={query.data?.page_size ?? 20}
            onPage={setPage}
            testId="service-deployments-pagination"
          />
        </>
      )}
    </div>
  );
}
