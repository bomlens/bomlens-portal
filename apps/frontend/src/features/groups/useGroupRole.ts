// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The reader's role on one group as the server resolves it: a direct
 * membership first, else the one the cascade gives from an ancestor. The
 * signed-in user's memberships list only direct ones.
 */
import { useQuery } from "@tanstack/react-query";

import { getGroupMembers } from "@/features/groups/api/groupsApi";
import { useAuthStore } from "@/stores/authStore";

/** Null while loading, without access, or with no role there. */
export function useGroupRole(groupId: string | null): string | null {
  const me = useAuthStore((s) => s.user?.id ?? null);
  const members = useQuery({
    queryKey: ["group-members", groupId],
    enabled: groupId !== null && me !== null,
    retry: false,
    staleTime: 60_000,
    queryFn: () => getGroupMembers(groupId as string),
  });
  const found =
    members.data?.direct.find((member) => member.user_id === me) ??
    members.data?.inherited.find((member) => member.user_id === me);
  return found?.role ?? null;
}
