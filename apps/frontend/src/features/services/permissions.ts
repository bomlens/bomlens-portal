// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Who is offered the service write controls: a super admin, or a Team Admin
 * of the owner group (with the group cascade, of a group above it). The
 * server decides every write; this only keeps the screen read-only for
 * everyone else.
 */
import type { AuthUser } from "@/stores/authStore";

export function adminGroupIds(user: AuthUser | null | undefined): Set<string> {
  return new Set(
    (user?.teams ?? []).filter((t) => t.role === "group_admin").map((t) => t.id),
  );
}

export function canManageService(
  user: AuthUser | null | undefined,
  ownerGroupId: string,
  ancestorIds: readonly string[],
): boolean {
  if (!user) return false;
  if (user.isSuperuser) return true;
  const admin = adminGroupIds(user);
  return admin.has(ownerGroupId) || ancestorIds.some((id) => admin.has(id));
}
