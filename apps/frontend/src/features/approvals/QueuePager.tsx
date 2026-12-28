// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { ListPagination } from "@/components/primer/ListPagination";

import { queuePages } from "./useQueuePage";

/**
 * Previous and next of a queue; nothing when it fits on one page.
 *
 * `busy` while a decision is being made or the page is being read again after
 * it: the rows behind move up by one, so a reader who left now would never see
 * the one that moved onto the page they left.
 */
export function QueuePager({
  page,
  total,
  onPage,
  busy,
  label,
  testId,
}: {
  page: number;
  total: number;
  onPage: (page: number) => void;
  busy: boolean;
  label: string;
  testId: string;
}) {
  const { t } = useTranslation("approvals");
  const totalPages = queuePages(total);
  if (totalPages <= 1) return null;
  return (
    <ListPagination
      page={page}
      totalPages={totalPages}
      summary={t("approvals.pagination.summary", { page, total: totalPages })}
      onPrevious={() => onPage(page - 1)}
      onNext={() => onPage(page + 1)}
      previousLabel={t("approvals.action.previous")}
      nextLabel={t("approvals.action.next")}
      busy={busy}
      label={label}
      data-testid={testId}
      summaryTestId={`${testId}-label`}
      previousTestId={`${testId}-prev`}
      nextTestId={`${testId}-next`}
    />
  );
}
