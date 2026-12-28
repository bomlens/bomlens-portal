// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The page of a queue whose rows leave it when they are decided, in the URL.
 *
 * The approvals page holds more than one paged list, so each has its own
 * parameter. A value that is no page number is the first page; one past the
 * end moves to the last page once the server has said how many rows there are,
 * which is also what happens after the last row of the last page is decided.
 */
import { useCallback, useEffect } from "react";
import { useSearchParams } from "react-router-dom";

export const QUEUE_PAGE_SIZE = 25;

/** The highest page the API takes (`PAGE_MAX`); above it the answer is 422. */
const PAGE_LIMIT = 1_000_000;

export function parseQueuePage(value: string | null): number {
  if (value === null || !/^\d+$/.test(value)) return 1;
  return Math.min(Math.max(1, Number(value)), PAGE_LIMIT);
}

export function queuePages(total: number): number {
  return Math.max(1, Math.ceil(total / QUEUE_PAGE_SIZE));
}

export function useQueuePage(param: string) {
  const [searchParams, setSearchParams] = useSearchParams();
  const page = parseQueuePage(searchParams.get(param));
  const setPage = useCallback(
    (next: number, replace = false) => {
      setSearchParams(
        (prev) => {
          const out = new URLSearchParams(prev);
          if (next <= 1) out.delete(param);
          else out.set(param, String(next));
          return out;
        },
        { replace },
      );
    },
    [param, setSearchParams],
  );
  return { page, setPage };
}

/** Move to the last page when `page` is past it. */
export function useLastPageAtMost(
  page: number,
  setPage: (next: number, replace?: boolean) => void,
  query: { data?: { total: number }; isPlaceholderData: boolean },
): void {
  // The rows of the page before, shown while this one loads, say nothing
  // about this one.
  const total = query.isPlaceholderData ? undefined : query.data?.total;
  const last = total === undefined ? null : queuePages(total);
  useEffect(() => {
    if (last !== null && page > last) setPage(last, true);
  }, [last, page, setPage]);
}
