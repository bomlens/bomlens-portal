// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What becomes of the stored Git token when the repository URL moves to another
 * server. The server refuses such a save without an answer (422,
 * `git_credential_required`), so the form asks before it is sent.
 */
import { useTranslation } from "react-i18next";

import { Checkbox } from "@/components/primer/Checkbox";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";

interface CredentialForNewServerProps {
  token: string;
  onTokenChange: (token: string) => void;
  remove: boolean;
  onRemoveChange: (remove: boolean) => void;
  /** The save was tried without an answer. */
  missing: boolean;
}

export function CredentialForNewServer({
  token,
  onTokenChange,
  remove,
  onRemoveChange,
  missing,
}: CredentialForNewServerProps) {
  const { t } = useTranslation("project_detail");
  return (
    <div
      className="space-y-3 rounded-md border border-border p-3"
      data-testid="settings-new-server"
    >
      <Notice tone="warning">{t("settings.git_credential.new_server")}</Notice>
      <div className="space-y-1.5">
        <Label htmlFor="settings-new-server-token">
          {t("settings.git_credential.new_server_token")}
        </Label>
        <Input
          id="settings-new-server-token"
          type="password"
          autoComplete="off"
          spellCheck={false}
          value={token}
          onChange={(event) => onTokenChange(event.target.value)}
          disabled={remove}
          aria-invalid={missing ? "true" : "false"}
          aria-describedby={missing ? "settings-new-server-error" : undefined}
          data-testid="settings-new-server-token"
        />
      </div>
      <label className="flex items-center gap-2 text-sm">
        <Checkbox
          checked={remove}
          onChange={(event) => onRemoveChange(event.target.checked)}
          data-testid="settings-new-server-remove"
        />
        {t("settings.git_credential.new_server_remove")}
      </label>
      {missing ? (
        <p
          id="settings-new-server-error"
          className="text-xs text-destructive"
          aria-live="polite"
          data-testid="settings-new-server-error"
        >
          {t("settings.errors.git_credential_required")}
        </p>
      ) : null}
    </div>
  );
}
