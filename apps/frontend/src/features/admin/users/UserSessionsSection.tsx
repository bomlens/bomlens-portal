// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * UserSessionsSection: the sign-ins of one account that have not expired yet,
 * and the action that ends them all.
 *
 * The action does not depend on the list. An access token outlives a sign-out
 * for up to half an hour, so it is offered for an empty list and when the list
 * could not be read.
 *
 * On one's own account the page goes to the sign-in screen instead of
 * refetching: every request from here on would be refused.
 */
import "@/features/admin/adminLocale";

import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { Skeleton } from "@/components/primer/Skeleton";
import { Spinner } from "@/components/primer/Spinner";
import { TableFrame } from "@/components/primer/TableFrame";
import { useAdminUserSessions } from "@/features/admin/api/useAdminUser";
import { useRevokeUserSessions } from "@/features/admin/api/useAdminUserMutations";
import {
  adminErrorExtension,
  adminErrorMessageKey,
} from "@/features/admin/lib/adminErrorMessage";
import { useAuthStore } from "@/stores/authStore";

interface UserSessionsSectionProps {
  userId: string;
  notify: (text: string, tone: "success" | "error", key?: string) => void;
  /** Opens the drawer's own "Reset password" confirmation. */
  onResetPassword: () => void;
}

export function UserSessionsSection({
  userId,
  notify,
  onResetPassword,
}: UserSessionsSectionProps) {
  const { t } = useTranslation("admin");
  const navigate = useNavigate();
  const isSelf = useAuthStore((s) => s.user?.id === userId);
  const logout = useAuthStore((s) => s.logout);
  const sessions = useAdminUserSessions(userId);
  const revoke = useRevokeUserSessions();
  const [confirming, setConfirming] = useState(false);

  async function handleRevoke() {
    try {
      const result = await revoke.mutateAsync({ userId, isSelf });
      if (isSelf) {
        await logout();
        navigate("/login", { replace: true });
        return;
      }
      setConfirming(false);
      notify(
        t("admin.users.sessions.ended", {
          count: result.revoked,
          seconds: result.ends_within_seconds,
        }),
        "success",
        "sessions_revoked",
      );
    } catch (err) {
      notify(t(adminErrorMessageKey(err)), "error", adminErrorExtension(err));
    }
  }

  const list = sessions.data;
  return (
    <section
      className="space-y-2"
      aria-labelledby="admin-user-sessions-title"
      data-testid="admin-user-sessions"
      data-total={list?.total}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h3 id="admin-user-sessions-title" className="text-sm font-semibold">
          {t("admin.users.sessions.title")}
        </h3>
        <Button
          size="sm"
          variant="outline"
          onClick={() => setConfirming(true)}
          data-testid="admin-user-sessions-revoke"
        >
          {t("admin.users.sessions.revoke")}
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        {t("admin.users.sessions.description")}
      </p>

      {sessions.isPending ? (
        <Skeleton className="h-10 w-full" data-testid="admin-user-sessions-loading" />
      ) : null}

      {sessions.isError ? (
        <div
          role="alert"
          className="flex flex-wrap items-center gap-2 text-xs text-destructive"
          data-testid="admin-user-sessions-error"
        >
          <span>{t("admin.users.sessions.load_failed")}</span>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => void sessions.refetch()}
            data-testid="admin-user-sessions-retry"
          >
            {t("admin.users.sessions.retry")}
          </Button>
        </div>
      ) : null}

      {list && !sessions.isError ? (
        <>
          {list.items.length === 0 ? (
            <p
              className="text-xs text-muted-foreground"
              data-testid="admin-user-sessions-empty"
            >
              {t("admin.users.sessions.empty")}
            </p>
          ) : (
            <TableFrame maxHeight="15rem">
              <table className="w-full text-xs">
                <thead>
                  <tr className="border-b text-left font-semibold text-muted-foreground">
                    <th scope="col" className="px-3 py-2">
                      {t("admin.users.sessions.column.started")}
                    </th>
                    <th scope="col" className="px-3 py-2">
                      {t("admin.users.sessions.column.renewed")}
                    </th>
                    <th scope="col" className="px-3 py-2">
                      {t("admin.users.sessions.column.expires")}
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {/* The answer carries nothing that identifies a session. */}
                  {list.items.map((session, index) => (
                    <tr key={index} data-testid="admin-user-session-row">
                      <td className="px-3 py-2">
                        {session.started_at ? (
                          <RelativeTime
                            value={session.started_at}
                            display="absolute"
                          />
                        ) : (
                          <span
                            className="text-muted-foreground"
                            data-testid="admin-user-session-start-unknown"
                          >
                            {t("admin.users.sessions.start_unknown")}
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2">
                        <RelativeTime
                          value={session.last_renewed_at}
                          display="absolute"
                        />
                      </td>
                      <td className="px-3 py-2">
                        <RelativeTime
                          value={session.expires_at}
                          display="absolute"
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </TableFrame>
          )}
          {list.truncated ? (
            <p
              className="text-xs text-muted-foreground"
              data-testid="admin-user-sessions-truncated"
            >
              {t("admin.users.sessions.truncated", {
                shown: list.items.length,
                total: list.total,
              })}
            </p>
          ) : null}
          {list.sessions_revoked_at ? (
            <p
              className="text-xs text-muted-foreground"
              data-testid="admin-user-sessions-last-ended"
            >
              {t("admin.users.sessions.last_ended")}{" "}
              <RelativeTime
                value={list.sessions_revoked_at}
                display="absolute"
              />
            </p>
          ) : null}
        </>
      ) : null}

      {confirming ? (
        <div
          className="flex flex-col gap-2 rounded-md border border-status-warning-border bg-status-warning-subtle px-3 py-2 text-sm text-status-warning-foreground"
          data-testid="admin-user-sessions-confirm"
        >
          <p>{t("admin.users.sessions.confirm.question")}</p>
          {isSelf ? (
            <p data-testid="admin-user-sessions-confirm-self">
              {t("admin.users.sessions.confirm.self")}
            </p>
          ) : null}
          <ul className="list-disc space-y-1 pl-5 text-xs">
            <li>{t("admin.users.sessions.confirm.password")}</li>
            <li>{t("admin.users.sessions.confirm.api_keys")}</li>
            <li>{t("admin.users.sessions.confirm.not_ended")}</li>
          </ul>
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                setConfirming(false);
                onResetPassword();
              }}
              data-testid="admin-user-sessions-reset-password"
            >
              {t("admin.users.action.reset_password")}
            </Button>
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setConfirming(false)}
              data-testid="admin-user-sessions-confirm-cancel"
            >
              {t("admin.actions.cancel")}
            </Button>
            <Button
              size="sm"
              variant="default"
              onClick={() => void handleRevoke()}
              disabled={revoke.isPending}
              data-testid="admin-user-sessions-confirm-ok"
            >
              {revoke.isPending ? <Spinner size="small" /> : null}
              {t("admin.users.sessions.revoke")}
            </Button>
          </div>
        </div>
      ) : null}
    </section>
  );
}
