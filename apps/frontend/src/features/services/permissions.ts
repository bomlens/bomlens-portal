// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Who is offered the service write controls: a super admin, or a user whose
 * role at the owner group is Team Admin (with the group cascade, the role of
 * the nearest group above they are a direct member of). The
 * server decides every write; this only keeps the screen read-only for
 * everyone else.
 */
import type { AuthUser } from "@/stores/authStore";

export function adminGroupIds(user: AuthUser | null | undefined): Set<string> {
  return new Set(
    (user?.teams ?? []).filter((t) => t.role === "group_admin").map((t) => t.id),
  );
}

/**
 * The server's `effective_role_at`: from the owner group upwards, the first
 * group the user is a direct member of decides. A developer membership on the
 * owner group therefore hides an admin membership further up.
 *
 * `ancestorIds` is root first, as `GET /v1/groups/{id}` returns it; pass none
 * when the group cascade is off.
 */
export function canManageService(
  user: AuthUser | null | undefined,
  ownerGroupId: string,
  ancestorIds: readonly string[],
): boolean {
  if (!user) return false;
  if (user.isSuperuser) return true;
  for (const groupId of [ownerGroupId, ...[...ancestorIds].reverse()]) {
    const role = directRole(user, groupId);
    if (role) return role === "group_admin" || role === "super_admin";
  }
  return false;
}

export function directRole(user: AuthUser, groupId: string): string | undefined {
  return user.teams?.find((t) => t.id === groupId)?.role;
}
