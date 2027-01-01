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
import { QueuePager } from "@/features/approvals/QueuePager";
import { useLastPageAtMost, useQueuePage } from "@/features/approvals/useQueuePage";
import { problemMessage } from "@/lib/problemMessage";
import type { ChangeRequest } from "@/lib/changeRequestsApi";
import { useAuthStore } from "@/stores/authStore";

import { kindKey } from "./changeRows";
import {
  shortId,
  useBaseRevisionState,
  useDecidingChangeRequest,
  usePendingChangeRequests,
  type BaseRevisionState,
} from "./useChangeRequests";

/** The tab's counter reads the same page, so the two are one request. */
export const CHANGES_PAGE_PARAM = "changes_page";

const REVISION_TONE: Record<BaseRevisionState, StatusPillTone> = {
  current: "success",
  outdated: "warning",
  unknown: "neutral",
};

const SERVICE_KINDS: readonly string[] = ["service_attribute", "service_link"];
const PROJECT_KINDS: readonly string[] = ["not_applicable", "baseline_key", "source_match"];

/**
 * What the request is about: the group, project or service by name, a short id
 * where the reader may not see the name, and "" for the organization.
 */
function targetName(request: ChangeRequest): string {
  const { target_kind: kind } = request;
  const ofGroup = !SERVICE_KINDS.includes(kind) && !PROJECT_KINDS.includes(kind);
  if (kind === "org_setting" || (ofGroup && request.group_id === null)) return "";
  const name = request.target_name ?? shortId(request.target_id);
  const projectId = request.payload.project_id;
  if (kind !== "service_link" || typeof projectId !== "string") return name;
  return `${name} / ${request.target_project_name ?? shortId(projectId)}`;
}

export function TargetName({ request }: { request: ChangeRequest }) {
  const { t } = useTranslation("approvals");
  const name = targetName(request);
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
  const me = useAuthStore((s) => s.user?.id ?? null);
  const id = request.requested_by_user_id;
  if (id !== null && id === me) return <span>{t("changes.you")}</span>;
  if (request.requested_by_name) return <span>{request.requested_by_name}</span>;
  return (
    <span className="text-muted-foreground">
      {id === null
        ? t("changes.removed_account")
        : t("changes.other_user", { id: shortId(id) })}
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
  const { page, setPage } = useQueuePage(CHANGES_PAGE_PARAM);
  const query = usePendingChangeRequests(true, page);
  const deciding = useDecidingChangeRequest();
  useLastPageAtMost(page, setPage, query);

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
  const total = query.data?.total ?? 0;
  // A page past the end has no rows either, but the list is not empty.
  if (total === 0) {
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
        <table
          className="w-full min-w-[46rem] text-sm"
          data-testid="change-requests-table"
          aria-busy={query.isPlaceholderData}
        >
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
                    {t(`changes.kind.${kindKey(item)}`, {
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
      <QueuePager
        page={page}
        total={total}
        onPage={setPage}
        busy={deciding || (query.isFetching && !query.isPlaceholderData)}
        label={t("changes.pagination_label")}
        testId="change-requests-pagination"
      />
    </section>
  );
}
