// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Code host connections (unit 4-18). Super admin only (AdminLayout), and only
 * while the server reports `features.vcs_connections`; otherwise the same 404
 * as an unknown admin path.
 */
import { PlugIcon, PlusIcon } from "@primer/octicons-react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { useToast } from "@/components/primer/toast";
import { useAbout } from "@/features/about/api/useAbout";
import { AdminNotFound } from "@/features/admin/AdminNotFound";
import "@/features/admin/adminLocale";
import { problemMessage } from "@/lib/problemMessage";

import { connectionsKey, listConnections, type VcsConnection } from "./api";
import { AppCredentialsSection } from "./AppCredentialsSection";
import { useGroupNames } from "./bindings";
import {
  CreateConnectionDialog,
  DeleteConnectionDialog,
  EditConnectionDialog,
  RotateTokenDialog,
} from "./ConnectionDialogs";

type Open =
  | { kind: "create" }
  | { kind: "edit" | "rotate" | "delete"; connection: VcsConnection }
  | null;

function Connections() {
  const { t } = useTranslation("admin");
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [open, setOpen] = useState<Open>(null);
  const query = useQuery({ queryKey: connectionsKey, queryFn: listConnections });
  const items = query.data ?? [];
  const groupNames = useGroupNames([
    ...new Set(items.flatMap((c) => c.group_ids)),
  ]);

  function done(message: string, key: string) {
    setOpen(null);
    void queryClient.invalidateQueries({ queryKey: connectionsKey });
    toast(t(message), { tone: "success", key });
  }
  const close = () => setOpen(null);

  return (
    <div className="flex h-full flex-col overflow-y-auto" data-testid="admin-connections-page">
      <PageHeader
        title={t("admin.connections.title")}
        description={t("admin.connections.subtitle")}
        actions={
          <Button
            size="sm"
            onClick={() => setOpen({ kind: "create" })}
            data-testid="connections-new"
          >
            <PlusIcon size={16} />
            {t("admin.connections.action.create")}
          </Button>
        }
      />

      <div data-testid="connections-table" aria-busy={query.isLoading}>
        {query.isError ? (
          <div className="px-6 py-4">
            <Notice tone="error" data-testid="connections-error">
              {problemMessage(query.error, t, { action: "admin.connections.errors.load" })}
            </Notice>
          </div>
        ) : query.isSuccess && items.length === 0 ? (
          <EmptyState
            icon={<PlugIcon size={24} />}
            title={t("admin.connections.empty_title")}
            description={t("admin.connections.empty")}
            data-testid="connections-empty"
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead className="bg-card">
                <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                  <th className="px-6 py-2">{t("admin.connections.column.name")}</th>
                  <th className="px-3 py-2">{t("admin.connections.column.host")}</th>
                  <th className="px-3 py-2">{t("admin.connections.column.account")}</th>
                  <th className="px-3 py-2">{t("admin.connections.column.groups")}</th>
                  <th className="px-3 py-2">{t("admin.connections.column.created")}</th>
                  <th className="py-2 pl-3 pr-6">
                    <span className="sr-only">{t("admin.connections.column.actions")}</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {query.isLoading
                  ? Array.from({ length: 3 }).map((_, i) => (
                      <tr key={`skeleton-${i}`} className="border-b">
                        <td className="px-6 py-2" colSpan={6}>
                          <Skeleton className="h-5 w-full" />
                        </td>
                      </tr>
                    ))
                  : items.map((connection) => (
                      <tr
                        key={connection.id}
                        className="border-b align-top"
                        data-testid="connection-row"
                        data-connection-name={connection.name}
                      >
                        <td className="px-6 py-2 font-semibold">{connection.name}</td>
                        <td className="px-3 py-2">
                          <div>{t(`admin.connections.host.${connection.host_kind}`)}</div>
                          <div className="break-all font-mono text-xs text-muted-foreground">
                            {connection.base_url}
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          <div data-testid="connection-account">
                            {connection.token_username ?? connection.token_user_id}
                          </div>
                          <div className="text-xs text-muted-foreground">
                            {t("admin.connections.token_set")}{" "}
                            <RelativeTime value={connection.token_rotated_at} />
                          </div>
                        </td>
                        <td className="px-3 py-2">
                          {connection.bindings.length === 0 ? (
                            <span className="text-muted-foreground">
                              {t("admin.connections.no_groups")}
                            </span>
                          ) : (
                            <ul>
                              {connection.bindings.map((binding) => (
                                <li key={binding.group_id} data-testid="connection-group">
                                  {groupNames.get(binding.group_id) ?? binding.group_id}
                                  <span className="text-xs text-muted-foreground">
                                    {" "}
                                    {binding.allowed_namespaces.length > 0
                                      ? binding.allowed_namespaces.join(", ")
                                      : t("admin.connections.any_namespace")}
                                  </span>
                                </li>
                              ))}
                            </ul>
                          )}
                        </td>
                        <td className="px-3 py-2">
                          <RelativeTime value={connection.created_at} />
                        </td>
                        <td className="py-2 pl-3 pr-6">
                          <div className="flex justify-end gap-2 whitespace-nowrap">
                            {(["edit", "rotate", "delete"] as const).map((kind) => (
                              <Button
                                key={kind}
                                size="sm"
                                variant="outline"
                                onClick={() => setOpen({ kind, connection })}
                                data-testid={`connection-${kind}`}
                              >
                                {t(`admin.connections.action.${kind}`)}
                              </Button>
                            ))}
                          </div>
                        </td>
                      </tr>
                    ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <AppCredentialsSection />

      {open?.kind === "create" ? (
        <CreateConnectionDialog
          onClose={close}
          onDone={() => done("admin.connections.toast.created", "created")}
        />
      ) : null}
      {open?.kind === "edit" ? (
        <EditConnectionDialog
          connection={open.connection}
          onClose={close}
          onDone={() => done("admin.connections.toast.updated", "updated")}
        />
      ) : null}
      {open?.kind === "rotate" ? (
        <RotateTokenDialog
          connection={open.connection}
          onClose={close}
          onDone={() => done("admin.connections.toast.rotated", "rotated")}
        />
      ) : null}
      {open?.kind === "delete" ? (
        <DeleteConnectionDialog
          connection={open.connection}
          onClose={close}
          onDone={() => done("admin.connections.toast.deleted", "deleted")}
        />
      ) : null}
    </div>
  );
}

export function AdminConnectionsPage() {
  const about = useAbout();
  if (about.isPending) {
    return (
      <div className="space-y-4 p-6" aria-busy="true">
        <Skeleton className="h-10 w-64" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  }
  if (about.data?.features?.vcs_connections !== true) return <AdminNotFound />;
  return <Connections />;
}
