// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useMemo, useState } from "react";
import { useTranslation } from "react-i18next";

import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { MultiSelect } from "@/components/primer/multi-select";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";

import { EXCEPTION_STATUS_TONE, exceptionSubject } from "./exceptionLabels";
import { ExceptionRequestForm } from "./ExceptionRequestForm";
import {
  EXCEPTION_STATUSES,
  inForce,
  type ExceptionScope,
  type ExceptionStatus,
} from "./exceptionRules";
import {
  DEFAULT_EXCEPTION_STATUSES,
  useExceptions,
  type ExceptionOwner,
} from "./exceptionsApi";
import { findingErrorMessage } from "./findingErrors";

/**
 * Exceptions of a project (its own and the group rules that reach it) or of
 * a group (its rules and those of the groups above it), with a status
 * filter and keyset paging (unit 2a-14c). Rows open the exception drawer.
 *
 * A Group Admin asks for a rule exception here; one finding's exception is
 * asked for from the finding's drawer.
 */
export function ExceptionsList({
  owner,
  groupId,
  currentUserId,
  canRequest,
  newScopes,
  onOpen,
}: {
  owner: ExceptionOwner;
  /** The group whose Group Admins decide (the approver choices). */
  groupId: string | null;
  currentUserId: string | null;
  /** A Group Admin, outside the read-only demo: asks for rule exceptions. */
  canRequest: boolean;
  newScopes: readonly ExceptionScope[];
  onOpen: (exceptionId: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const [statuses, setStatuses] = useState<ExceptionStatus[]>(
    DEFAULT_EXCEPTION_STATUSES,
  );
  const [requesting, setRequesting] = useState(false);
  const query = useExceptions(owner, statuses);
  const items = useMemo(
    () => query.data?.pages.flatMap((page) => page.items) ?? [],
    [query.data],
  );

  return (
    <div className="space-y-3">
      <div
        className="flex flex-wrap items-end justify-between gap-3"
        role="group"
        aria-label={t("findings.exceptions.filters")}
      >
        <div className="space-y-1">
          <span
            className="block text-xs font-semibold text-muted-foreground"
            aria-hidden
          >
            {t("findings.exceptions.status_filter")}
          </span>
          <MultiSelect
            label={t("findings.exceptions.status_filter")}
            testId="exceptions-filter-status"
            options={EXCEPTION_STATUSES.map((value) => ({
              value,
              label: t(`findings.exceptions.status.${value}`),
            }))}
            selected={statuses}
            onChange={(next) => setStatuses(next as ExceptionStatus[])}
          />
        </div>
        {canRequest && !requesting ? (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => setRequesting(true)}
            data-testid="exceptions-new"
          >
            {t("findings.exceptions.new")}
          </Button>
        ) : null}
      </div>
      {!canRequest ? (
        <p className="text-xs text-muted-foreground" data-testid="exceptions-read-only">
          {t("findings.exceptions.read_only")}
        </p>
      ) : null}
      {requesting ? (
        <ExceptionRequestForm
          owner={owner}
          groupId={groupId}
          currentUserId={currentUserId}
          scopes={newScopes}
          onClose={() => setRequesting(false)}
        />
      ) : null}

      {query.isLoading ? (
        <div className="space-y-2" aria-busy="true" data-testid="exceptions-loading">
          <Skeleton className="h-10 w-full" />
          <Skeleton className="h-10 w-full" />
        </div>
      ) : query.isError ? (
        <Notice tone="error" data-testid="exceptions-error">
          {findingErrorMessage(query.error, t, "findings.exceptions.failed.load")}
        </Notice>
      ) : items.length === 0 ? (
        <p
          className="rounded-md border bg-card p-4 text-sm text-muted-foreground"
          data-testid="exceptions-empty"
        >
          {t("findings.exceptions.empty")}
        </p>
      ) : (
        <div className="overflow-x-auto rounded-md border bg-card">
          <table className="w-full min-w-[720px] text-sm" data-testid="exceptions-list">
            <caption className="sr-only">{t("findings.exceptions.table.caption")}</caption>
            <thead>
              <tr className="border-b bg-muted/30 text-left text-xs font-semibold text-muted-foreground">
                <th scope="col" className="px-3 py-2">
                  {t("findings.exceptions.table.subject")}
                </th>
                <th scope="col" className="px-3 py-2">
                  {t("findings.exceptions.table.scope")}
                </th>
                <th scope="col" className="px-3 py-2">
                  {t("findings.exceptions.table.status")}
                </th>
                <th scope="col" className="px-3 py-2">
                  {t("findings.exceptions.table.expires")}
                </th>
                <th scope="col" className="px-3 py-2 text-right">
                  {t("findings.exceptions.table.covered")}
                </th>
              </tr>
            </thead>
            <tbody>
              {items.map((exception) => {
                const subject = exceptionSubject(exception, t);
                return (
                  <tr
                    key={exception.id}
                    className="border-b last:border-0"
                    style={{ height: "var(--table-row)" }}
                    data-testid="exception-row"
                    data-exception-id={exception.id}
                    data-status={exception.status}
                    data-scope={exception.scope_kind}
                    data-inherited={String(exception.inherited)}
                  >
                    <td className="max-w-[24rem] truncate px-3">
                      <button
                        type="button"
                        onClick={() => onOpen(exception.id)}
                        title={subject}
                        aria-label={t("findings.exceptions.table.open", { subject })}
                        className="max-w-full truncate rounded-sm text-left font-mono text-xs hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-1"
                        data-testid="exception-row-open"
                      >
                        {subject}
                      </button>
                    </td>
                    <td className="px-3 text-xs">
                      {t(`findings.exceptions.scope.${exception.scope_kind}`)}
                      {exception.check_type ? ` · ${t(`check.${exception.check_type}`)}` : ""}
                      {exception.inherited ? (
                        <Badge variant="outline" className="ml-2">
                          {t("findings.exceptions.inherited")}
                        </Badge>
                      ) : null}
                    </td>
                    <td className="px-3">
                      <Badge tone={EXCEPTION_STATUS_TONE[exception.status]}>
                        {t(`findings.exceptions.status.${exception.status}`)}
                      </Badge>
                      {exception.status === "approved" && !inForce(exception) ? (
                        <span className="ml-2 text-xs text-muted-foreground">
                          {t("findings.exceptions.not_in_force")}
                        </span>
                      ) : null}
                    </td>
                    <td className="px-3 text-xs tabular-nums">{exception.expires_on}</td>
                    <td className="px-3 text-right text-xs tabular-nums">
                      {exception.covered_finding_count}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {query.hasNextPage ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={query.isFetchingNextPage}
          onClick={() => void query.fetchNextPage()}
          data-testid="exceptions-load-more"
        >
          {t("findings.exceptions.load_more")}
        </Button>
      ) : null}
    </div>
  );
}
