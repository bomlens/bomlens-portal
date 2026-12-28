// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useEffect, useRef } from "react";

/**
 * How many pages to show in a pager whose list turns into a skeleton while
 * another page loads: the last count this list gave, so the pager stays on
 * screen and keeps the keyboard focus.
 *
 * `list` names the list by its filters. The count of another list is not used,
 * and a failed load forgets it: an error never stands next to an old count.
 */
export function usePagesWhileLoading(
  query: { isLoading: boolean; isSuccess: boolean },
  totalPages: number,
  list: string,
): number {
  const known = useRef<{ list: string; pages: number } | null>(null);
  const { isLoading, isSuccess } = query;
  useEffect(() => {
    if (isSuccess) known.current = { list, pages: totalPages };
    else if (!isLoading) known.current = null;
  }, [isLoading, isSuccess, list, totalPages]);
  return isLoading && known.current?.list === list ? known.current.pages : totalPages;
}
