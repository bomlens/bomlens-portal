// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";

import { ListPagination } from "@/components/primer/ListPagination";

export function Pager({
  page,
  total,
  pageSize,
  onPage,
  testId,
}: {
  page: number;
  total: number;
  pageSize: number;
  onPage: (page: number) => void;
  testId: string;
}) {
  const { t } = useTranslation("services");
  const totalPages = Math.max(1, Math.ceil(total / pageSize));
  if (totalPages <= 1) return null;
  return (
    <ListPagination
      page={page}
      totalPages={totalPages}
      summary={t("pager.summary", { page, pages: totalPages })}
      previousLabel={t("pager.previous")}
      nextLabel={t("pager.next")}
      onPrevious={() => onPage(page - 1)}
      onNext={() => onPage(page + 1)}
      data-testid={testId}
    />
  );
}
