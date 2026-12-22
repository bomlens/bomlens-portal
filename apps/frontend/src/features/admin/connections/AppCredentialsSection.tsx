// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The "post commit statuses" switch of each live GitHub App credential (D4-7),
 * with the namespaces an account-wide installation may post to. Nothing is
 * written until Save, because turning it on lets the app write to repositories.
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { Switch } from "@/components/primer/switch";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import { problemMessage } from "@/lib/problemMessage";

import {
  appStatusesKey,
  listAppCommitStatuses,
  parseNamespaces,
  setAppCommitStatuses,
  type AppCommitStatus,
} from "./api";

function CredentialRow({ credential }: { credential: AppCommitStatus }) {
  const { t } = useTranslation("admin");
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [enabled, setEnabled] = useState(credential.post_commit_statuses);
  const [namespaces, setNamespaces] = useState(
    credential.commit_status_namespaces.join("\n"),
  );
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const label = credential.app_slug ?? credential.app_id;
  const id = `app-namespaces-${credential.credential_id}`;

  async function save() {
    setPending(true);
    setError(null);
    try {
      await setAppCommitStatuses(credential.credential_id, {
        enabled,
        namespaces: parseNamespaces(namespaces),
      });
      await queryClient.invalidateQueries({ queryKey: appStatusesKey });
      toast(t("admin.connections.app.saved"), { tone: "success", key: "app-saved" });
    } catch (err) {
      setError(problemMessage(err, t, { action: "admin.connections.errors.failed" }));
    } finally {
      setPending(false);
    }
  }

  return (
    <li
      className="space-y-2 border-b px-6 py-3 last:border-b-0"
      data-testid="app-credential-row"
      data-credential-id={credential.credential_id}
      data-enabled={credential.post_commit_statuses}
    >
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="min-w-0">
          <p className="truncate text-sm font-semibold">{label}</p>
          <p className="text-xs text-muted-foreground">
            {t("admin.connections.app.owner", { group: credential.group_name })}
          </p>
        </div>
        <label className="flex items-center gap-2 text-sm">
          <Switch
            checked={enabled}
            onCheckedChange={setEnabled}
            data-testid="app-credential-switch"
          />
          {t("admin.connections.app.post_statuses")}
        </label>
      </div>
      <div className="space-y-1">
        <Label htmlFor={id} className="text-xs">
          {t("admin.connections.app.namespaces")}
        </Label>
        <Textarea
          id={id}
          data-testid="app-credential-namespaces"
          value={namespaces}
          rows={2}
          onChange={(e) => setNamespaces(e.target.value)}
        />
      </div>
      {error ? (
        <Notice tone="error" data-testid="app-credential-error">
          {error}
        </Notice>
      ) : null}
      <div className="flex justify-end">
        <Button
          size="sm"
          variant="outline"
          disabled={pending}
          onClick={() => void save()}
          data-testid="app-credential-save"
        >
          {t("admin.connections.form.save")}
        </Button>
      </div>
    </li>
  );
}

export function AppCredentialsSection() {
  const { t } = useTranslation("admin");
  const query = useQuery({ queryKey: appStatusesKey, queryFn: listAppCommitStatuses });
  return (
    <section
      className="border-t"
      data-testid="app-credentials"
      aria-busy={query.isLoading}
    >
      <div className="px-6 pt-4">
        <h2 className="text-base font-semibold">{t("admin.connections.app.title")}</h2>
        <p className="text-sm text-muted-foreground">
          {t("admin.connections.app.subtitle")}
        </p>
      </div>
      {query.isLoading ? (
        <div className="space-y-2 px-6 py-3">
          <Skeleton className="h-16 w-full" />
        </div>
      ) : query.isError ? (
        <div className="px-6 py-3">
          <Notice tone="error">
            {problemMessage(query.error, t, { action: "admin.connections.errors.load" })}
          </Notice>
        </div>
      ) : query.data && query.data.length > 0 ? (
        <ul>
          {query.data.map((credential) => (
            <CredentialRow key={credential.credential_id} credential={credential} />
          ))}
        </ul>
      ) : (
        <p className="px-6 py-3 text-sm text-muted-foreground" data-testid="app-credentials-empty">
          {t("admin.connections.app.empty")}
        </p>
      )}
    </section>
  );
}
