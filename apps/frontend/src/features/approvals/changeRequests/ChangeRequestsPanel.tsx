// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The change requests tab of `/approvals`: the pending requests, one row each,
 * opening the drawer with the before and after of the change.
 *
 * Who may decide is the server's answer. Approve and reject are offered to a
 * reader who administers a group (organization-wide requests: a super admin),
 * including the requester, whose own approval the server refuses with its
 * reason on screen.
 */
import { GitPullRequestIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { EmptyState } from "@/components/EmptyState";
import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Skeleton } from "@/components/primer/Skeleton";
import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";
import { TableFrame } from "@/components/primer/TableFrame";
import { problemMessage } from "@/lib/problemMessage";
import type { ChangeRequest } from "@/lib/changeRequestsApi";

import {
  shortId,
  useBaseRevisionState,
  useRequesterName,
  useTargetName,
  usePendingChangeRequests,
  type BaseRevisionState,
} from "./useChangeRequests";

const REVISION_TONE: Record<BaseRevisionState, StatusPillTone> = {
  current: "success",
  outdated: "warning",
  unknown: "neutral",
};

export function TargetName({ request }: { request: ChangeRequest }) {
  const { t } = useTranslation("approvals");
  const name = useTargetName(request);
  if (name === null) return <Skeleton className="h-4 w-24" />;
  const check =
    request.target_kind === "check_policy" ||
    request.target_kind === "not_applicable" ||
    request.target_kind === "baseline_key"
      ? String(request.payload.check_type ?? request.target_key)
      : null;
  const scope = name === "" ? t("changes.organization") : name;
  return (
    <span>
      {scope}
      {check ? ` · ${t(`devsecops:check.${check}`, { defaultValue: check })}` : null}
    </span>
  );
}

export function RequesterName({ request }: { request: ChangeRequest }) {
  const { t } = useTranslation("approvals");
  const who = useRequesterName(request);
  if (who.kind === "you") return <span>{t("changes.you")}</span>;
  if (who.kind === "name") return <span>{who.name}</span>;
  return (
    <span className="text-muted-foreground">
      {who.id === null
        ? t("changes.removed_account")
        : t("changes.other_user", { id: shortId(who.id) })}
    </span>
  );
}

export function RevisionPill({ request }: { request: ChangeRequest }) {
  const { t } = useTranslation("approvals");
  const state = useBaseRevisionState(request);
  return (
    <StatusPill tone={REVISION_TONE[state]} data-revision={state}>
      {t(`changes.revision.${state}`)}
    </StatusPill>
  );
}

export function ChangeRequestsPanel({
  onOpen,
}: {
  onOpen: (id: string) => void;
}) {
  const { t, i18n } = useTranslation("approvals");
  const query = usePendingChangeRequests(true);

  if (query.isLoading) {
    return (
      <div className="space-y-2 px-6 py-4" aria-busy="true" data-testid="change-requests-loading">
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-8 w-full" />
        <Skeleton className="h-8 w-full" />
      </div>
    );
  }
  if (query.isError) {
    return (
      <div className="px-6 py-4">
        <Alert variant="destructive" data-testid="change-requests-error">
          <AlertDescription>
            {problemMessage(query.error, t, { action: "changes.failed.load" })}
          </AlertDescription>
        </Alert>
      </div>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) {
    return (
      <EmptyState
        data-testid="change-requests-empty"
        icon={<GitPullRequestIcon />}
        title={t("changes.empty_title")}
        description={t("changes.empty_description")}
      />
    );
  }
  return (
    <section className="space-y-3 px-6 py-4" data-testid="change-requests-panel">
      <p className="text-xs text-muted-foreground">{t("changes.description")}</p>
      <TableFrame className="isolate">
        <table className="w-full min-w-[46rem] text-sm" data-testid="change-requests-table">
          <thead>
            <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
              {(["kind", "target", "requester", "created", "expires", "base"] as const).map(
                (column) => (
                  <th key={column} className="px-3 py-2">
                    {t(`changes.column.${column}`)}
                  </th>
                ),
              )}
            </tr>
          </thead>
          <tbody>
            {items.map((item) => (
              <tr
                key={item.id}
                data-testid="change-request-row"
                data-change-id={item.id}
                data-kind={item.target_kind}
                className="cursor-pointer border-b last:border-b-0 hover:bg-muted/50 focus-within:bg-muted/50"
                style={{ height: "var(--table-row)" }}
                onClick={() => onOpen(item.id)}
              >
                <td className="px-3">
                  <button
                    type="button"
                    className="text-left font-semibold text-brand underline"
                    data-testid="change-request-open"
                    onClick={(e) => {
                      e.stopPropagation();
                      onOpen(item.id);
                    }}
                  >
                    {t(`changes.kind.${item.target_kind}`, {
                      defaultValue: item.target_kind,
                    })}
                  </button>
                </td>
                <td className="px-3">
                  <TargetName request={item} />
                </td>
                <td className="px-3">
                  <RequesterName request={item} />
                </td>
                <td className="px-3 text-xs text-muted-foreground">
                  <RelativeTime value={item.created_at} locale={i18n.resolvedLanguage} />
                </td>
                <td className="px-3 text-xs text-muted-foreground">
                  <RelativeTime value={item.expires_at} display="absolute" />
                </td>
                <td className="px-3">
                  <RevisionPill request={item} />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </TableFrame>
    </section>
  );
}
