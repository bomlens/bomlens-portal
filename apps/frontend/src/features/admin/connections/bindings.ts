// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Edit-state helpers for a connection's group bindings. */
import { useQueries } from "@tanstack/react-query";

import { getGroup } from "@/features/groups/api/groupsApi";

import { parseNamespaces, type Binding } from "./api";

/** A row being edited: the namespaces stay free text until saved. */
export interface BindingDraft {
  group_id: string;
  name: string;
  namespaces: string;
}

export function toBindings(drafts: BindingDraft[]): Binding[] {
  return drafts.map((draft) => ({
    group_id: draft.group_id,
    allowed_namespaces: parseNamespaces(draft.namespaces),
  }));
}

export function toDrafts(bindings: Binding[]): BindingDraft[] {
  return bindings.map((binding) => ({
    group_id: binding.group_id,
    name: "",
    namespaces: binding.allowed_namespaces.join("\n"),
  }));
}

/** Names for the given group ids, one request per group (no listing cap). */
export function useGroupNames(ids: string[]): Map<string, string> {
  const results = useQueries({
    queries: ids.map((id) => ({
      queryKey: ["groups", "detail", id],
      queryFn: () => getGroup(id),
      staleTime: 60_000,
    })),
  });
  const names = new Map<string, string>();
  results.forEach((result, index) => {
    if (result.data) names.set(ids[index], result.data.name);
  });
  return names;
}
