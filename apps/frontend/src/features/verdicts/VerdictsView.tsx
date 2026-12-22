// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The verdict history of a project, on its DevSecOps tab: the verdict in
 * force per commit and status name, newest first (`?view=verdicts`).
 */
import { GitCommitIcon } from "@primer/octicons-react";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { EmptyState } from "@/components/EmptyState";
import { ListPagination } from "@/components/primer/ListPagination";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { LoadError } from "@/features/devsecops/LoadError";

import { useGateVerdicts } from "./verdictsApi";
import { VerdictTable } from "./VerdictTable";

const PAGE_SIZE = 25;

export function VerdictsView({
  projectId,
  available,
}: {
  projectId: string;
  /** `/v1/about` `gate_verdicts`; undefined while it is loading. */
  available: boolean | undefined;
}) {
  const { t } = useTranslation("devsecops");
  const [page, setPage] = useState(1);
  const query = useGateVerdicts(
    projectId,
    { page, page_size: PAGE_SIZE, heads_only: true },
    available === true,
  );

  if (available === false) {
    return <Notice data-testid="verdicts-unavailable">{t("verdicts.unavailable")}</Notice>;
  }
  if (query.isError) {
    return (
      <LoadError
        error={query.error}
        action="load_failed"
        onRetry={() => void query.refetch()}
        testId="verdicts-error"
      />
    );
  }
  if (!query.data) {
    return (
      <div className="space-y-2" aria-busy="true" data-testid="verdicts-loading">
        <Skeleton className="h-10 w-full" />
        <Skeleton className="h-40 w-full" />
      </div>
    );
  }
  if (query.data.total === 0) {
    return (
      <EmptyState
        data-testid="verdicts-empty"
        icon={<GitCommitIcon />}
        title={t("verdicts.empty.title")}
        description={t("verdicts.empty.text")}
      />
    );
  }
  const totalPages = Math.max(1, Math.ceil(query.data.total / PAGE_SIZE));
  return (
    <div>
      <VerdictTable items={query.data.items} testId="verdicts-table" />
      {totalPages > 1 ? (
        <ListPagination
          page={page}
          totalPages={totalPages}
          summary={t("verdicts.page", { page, total: totalPages })}
          onPrevious={() => setPage((p) => Math.max(1, p - 1))}
          onNext={() => setPage((p) => p + 1)}
          previousLabel={t("verdicts.previous")}
          nextLabel={t("verdicts.next")}
          data-testid="verdicts-pagination"
          nextTestId="verdicts-next"
          previousTestId="verdicts-previous"
        />
      ) : null}
    </div>
  );
}
