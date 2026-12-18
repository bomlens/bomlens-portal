// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** `/services`: the services whose owner group the caller can reach. */
import { PlusIcon, ServerIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { Link, useNavigate } from "react-router-dom";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import { problemMessage } from "@/lib/problemMessage";
import { useAuthStore } from "@/stores/authStore";

import { SERVICES_PAGE_SIZE, useServices } from "./api";
import { Pager } from "./Pager";
import { adminGroupIds } from "./permissions";
import { ServiceFormDialog } from "./ServiceFormDialog";

export function ServicesPage() {
  const { t } = useTranslation("services");
  const navigate = useNavigate();
  const user = useAuthStore((s) => s.user);
  const [page, setPage] = useState(1);
  const [creating, setCreating] = useState(false);
  const query = useServices(page);
  const canCreate = !!user && (user.isSuperuser || adminGroupIds(user).size > 0);
  const createButton = canCreate ? (
    <Button
      type="button"
      size="sm"
      onClick={() => setCreating(true)}
      data-testid="services-create"
    >
      <PlusIcon size={16} />
      {t("list.create")}
    </Button>
  ) : null;
  const data = query.data;

  return (
    <div className="flex h-full flex-col" data-testid="services-page">
      <PageHeader
        title={t("list.title")}
        description={t("list.subtitle")}
        meta={data ? <span>{t("list.total", { count: data.total })}</span> : null}
        actions={createButton}
      />
      <div className="flex-1 space-y-4 overflow-y-auto p-4 sm:p-6">
        {query.isPending ? (
          <div className="space-y-2" aria-busy="true" data-testid="services-loading">
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
            <Skeleton className="h-10 w-full" />
          </div>
        ) : null}
        {query.isError ? (
          <Notice tone="error" data-testid="services-error">
            <span>{problemMessage(query.error, t, { action: "services:list.load_failed" })}</span>{" "}
            <Button type="button" size="sm" variant="outline" onClick={() => void query.refetch()}>
              {t("retry")}
            </Button>
          </Notice>
        ) : null}
        {data && data.total === 0 ? (
          <EmptyState
            icon={<ServerIcon size={24} />}
            title={t("list.empty_title")}
            description={t(canCreate ? "list.empty_description" : "list.empty_read_only")}
            data-testid="services-empty"
          />
        ) : null}
        {data && data.total > 0 ? (
          <>
            <TableFrame data-testid="services-table">
              <table className="w-full text-sm">
                <thead>
                  <tr className="border-b text-left text-xs text-muted-foreground">
                    <th scope="col" className="px-3 py-2 font-semibold">{t("field.name")}</th>
                    <th scope="col" className="px-3 py-2 font-semibold">{t("field.owner_group")}</th>
                    <th scope="col" className="px-3 py-2 font-semibold">{t("field.owner_team")}</th>
                    <th scope="col" className="px-3 py-2 font-semibold">{t("field.exposure")}</th>
                    <th scope="col" className="px-3 py-2 font-semibold">{t("field.environment")}</th>
                    <th scope="col" className="px-3 py-2 text-right font-semibold">
                      {t("field.projects")}
                    </th>
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((service) => (
                    <tr
                      key={service.id}
                      className="h-10 border-b last:border-b-0 hover:bg-muted/50"
                      data-testid="services-row"
                      data-service-id={service.id}
                    >
                      <td className="px-3 py-1">
                        <Link
                          to={`/services/${service.id}`}
                          className="font-semibold text-brand hover:underline"
                        >
                          {service.name}
                        </Link>
                      </td>
                      <td className="px-3 py-1">{service.owner_group_name}</td>
                      <td className="px-3 py-1">{service.owner_team ?? "-"}</td>
                      <td className="px-3 py-1">{t(`exposure.${service.exposure}`)}</td>
                      <td className="px-3 py-1">{t(`environment.${service.environment}`)}</td>
                      <td className="px-3 py-1 text-right tabular-nums">
                        {service.linked_project_count}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableFrame>
            <Pager
              page={page}
              total={data.total}
              pageSize={SERVICES_PAGE_SIZE}
              onPage={setPage}
              testId="services-pagination"
            />
          </>
        ) : null}
      </div>
      {creating ? (
        <ServiceFormDialog
          service={null}
          onClose={() => setCreating(false)}
          onSaved={(saved) => navigate(`/services/${saved.id}`)}
        />
      ) : null}
    </div>
  );
}
