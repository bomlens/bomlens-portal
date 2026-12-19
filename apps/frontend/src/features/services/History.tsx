// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Exposure and environment changes, newest first. The server names who made a
 * change only to a Team Admin of the owner group; the column is drawn only
 * when at least one entry carries it.
 */
import { ArrowDownIcon } from "@primer/octicons-react";
import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";
import { getGroupMembers } from "@/features/groups/api/groupsApi";

import { useServiceHistory, type ServiceHistoryEntry } from "./api";
import { Pager } from "./Pager";

function Change({
  attribute,
  value,
  previous,
}: {
  attribute: "exposure" | "environment";
  value: string | null;
  previous: string | null;
}) {
  const { t } = useTranslation("services");
  if (value === null) return <span className="text-muted-foreground">-</span>;
  if (previous === null) return <>{t(`${attribute}.${value}`)}</>;
  return (
    <>
      {t("history.changed", {
        from: t(`${attribute}.${previous}`),
        to: t(`${attribute}.${value}`),
      })}
    </>
  );
}

export function History({
  serviceId,
  ownerGroupId,
}: {
  serviceId: string;
  ownerGroupId: string;
}) {
  const { t } = useTranslation("services");
  const [page, setPage] = useState(1);
  const query = useServiceHistory(serviceId, page);
  const items = query.data?.items ?? [];
  const showActor = items.some((e) => e.actor_user_id !== null);
  // Names for the actors, from the owner group's members.
  const members = useQuery({
    queryKey: ["groups", "members", ownerGroupId],
    queryFn: () => getGroupMembers(ownerGroupId),
    enabled: showActor,
    retry: false,
  });
  const names = new Map(
    [...(members.data?.direct ?? []), ...(members.data?.inherited ?? [])].map((m) => [
      m.user_id,
      m.full_name || m.email,
    ]),
  );
  const actor = (entry: ServiceHistoryEntry) =>
    entry.actor_user_id === null
      ? "-"
      : (names.get(entry.actor_user_id) ?? entry.actor_user_id.slice(0, 8));

  if (query.isPending) return <Skeleton className="h-16 w-full" />;
  if (query.isError) {
    return <Notice tone="error" data-testid="service-history-error">{t("history.load_failed")}</Notice>;
  }
  if (items.length === 0) {
    return (
      <p className="text-sm text-muted-foreground" data-testid="service-history-empty">
        {t("history.empty")}
      </p>
    );
  }
  return (
    <div>
      <TableFrame data-testid="service-history">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b text-left text-xs text-muted-foreground">
              <th scope="col" className="px-3 py-2 font-semibold">{t("history.when")}</th>
              <th scope="col" className="px-3 py-2 font-semibold">{t("field.exposure")}</th>
              <th scope="col" className="px-3 py-2 font-semibold">{t("field.environment")}</th>
              <th scope="col" className="px-3 py-2 font-semibold">{t("history.effect")}</th>
              {showActor ? (
                <th scope="col" className="px-3 py-2 font-semibold">{t("history.who")}</th>
              ) : null}
            </tr>
          </thead>
          <tbody>
            {items.map((entry, index) => (
              <tr
                key={`${entry.at}-${index}`}
                className="h-10 border-b last:border-b-0"
                data-testid="service-history-row"
                data-action={entry.action}
                data-lowered={entry.lowered}
              >
                <td className="px-3 py-1"><RelativeTime value={entry.at} /></td>
                <td className="px-3 py-1">
                  <Change
                    attribute="exposure"
                    value={entry.exposure}
                    previous={entry.previous_exposure}
                  />
                </td>
                <td className="px-3 py-1">
                  <Change
                    attribute="environment"
                    value={entry.environment}
                    previous={entry.previous_environment}
                  />
                </td>
                <td className="px-3 py-1">
                  {entry.lowered ? (
                    <StatusPill tone="warning" icon={ArrowDownIcon}>
                      {t("history.lowered")}
                    </StatusPill>
                  ) : entry.action === "create" ? (
                    t("history.created")
                  ) : (
                    "-"
                  )}
                </td>
                {showActor ? (
                  <td className="px-3 py-1" data-testid="service-history-actor">
                    {actor(entry)}
                  </td>
                ) : null}
              </tr>
            ))}
          </tbody>
        </table>
      </TableFrame>
      <Pager
        page={page}
        total={query.data?.total ?? 0}
        pageSize={query.data?.page_size ?? 50}
        onPage={setPage}
        testId="service-history-pagination"
      />
    </div>
  );
}
