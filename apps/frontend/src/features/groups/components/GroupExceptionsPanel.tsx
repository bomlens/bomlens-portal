// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import type { GroupDetail } from "@/features/groups/api/groupsApi";
import { ExceptionDrawer } from "@/features/projects/devsecops/ExceptionDrawer";
import { EXCEPTION_PARAM } from "@/features/projects/devsecops/exceptionsApi";
import { ExceptionsList } from "@/features/projects/devsecops/ExceptionsList";
import { useDemoMode } from "@/hooks/useDemoMode";
import { usePermissions } from "@/hooks/usePermissions";
import { roleAtLeast } from "@/lib/roles";
import { useAuthStore } from "@/stores/authStore";

const GROUP_SCOPES = ["group_rule"] as const;

/**
 * Rule exceptions of a group and of the groups above it (stage 2a, unit
 * 2a-14c), on the group page. A Group Admin of the group asks for a rule
 * exception of the group; another Group Admin decides it in Approvals. The
 * open exception is kept in `?exception=<id>`.
 *
 * Who counts as Group Admin here is read from the signed-in user's own
 * memberships of the group and its ancestors; the server decides again
 * (cascade off, a membership changed since sign-in).
 */
export function GroupExceptionsPanel({ group }: { group: GroupDetail }) {
  const { t } = useTranslation("devsecops");
  const [params, setParams] = useSearchParams();
  const { roleForTeam } = usePermissions();
  const { demoReadOnly } = useDemoMode();
  const currentUserId = useAuthStore((s) => s.user?.id ?? null);
  const roles = [group.id, ...group.ancestors.map((a) => a.id)].map(roleForTeam);
  const isAdmin = roles.some((role) => roleAtLeast(role, "group_admin"));
  const canWrite = !demoReadOnly && roles.some((role) => roleAtLeast(role, "developer"));
  const owner = { kind: "group", id: group.id } as const;
  const exceptionId = params.get(EXCEPTION_PARAM);

  function setOpen(id: string | null) {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (id) merged.set(EXCEPTION_PARAM, id);
        else merged.delete(EXCEPTION_PARAM);
        return merged;
      },
      { replace: false },
    );
  }

  return (
    <div className="space-y-3 px-6 py-4" data-testid="group-exceptions">
      <p className="text-xs text-muted-foreground">
        {t("findings.exceptions.group_intro")}
      </p>
      <ExceptionsList
        owner={owner}
        groupId={group.id}
        currentUserId={currentUserId}
        canRequest={isAdmin && !demoReadOnly}
        newScopes={GROUP_SCOPES}
        onOpen={setOpen}
      />
      <ExceptionDrawer
        owner={owner}
        exceptionId={exceptionId}
        canManage={isAdmin}
        canWrite={canWrite}
        currentUserId={currentUserId}
        onClose={() => setOpen(null)}
      />
    </div>
  );
}
