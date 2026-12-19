// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Create, edit, rotate and delete dialogs for a code host connection.
 *
 * A token lives only in the input's state. It is cleared as soon as the form
 * is submitted, whether or not the server takes it, and it never goes into a
 * React Query mutation or cache.
 */
import { Select } from "@primer/react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { problemMessage } from "@/lib/problemMessage";

import {
  createConnection,
  deleteConnection,
  rotateToken,
  updateConnection,
  type HostKind,
  type VcsConnection,
} from "./api";
import { toBindings, toDrafts, type BindingDraft } from "./bindings";
import { BindingsEditor } from "./BindingsEditor";

/** Runs one write, holding only the translated error text, never the error. */
function useWrite(onDone: () => void) {
  const { t } = useTranslation("admin");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  async function run(action: () => Promise<void>) {
    setPending(true);
    setError(null);
    try {
      await action();
      onDone();
    } catch (err) {
      setError(
        problemMessage(err, t, { action: "admin.connections.errors.failed" }),
      );
    } finally {
      setPending(false);
    }
  }
  return { pending, error, run };
}

function FormError({ message }: { message: string | null }) {
  if (!message) return null;
  return (
    <Notice tone="error" data-testid="connection-form-error">
      {message}
    </Notice>
  );
}

function TokenField({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (next: string) => void;
  label: string;
}) {
  const { t } = useTranslation("admin");
  return (
    <div className="space-y-1">
      <Label htmlFor="connection-token">{label}</Label>
      <Input
        id="connection-token"
        data-testid="connection-token"
        type="password"
        autoComplete="new-password"
        value={value}
        required
        maxLength={4096}
        onChange={(e) => onChange(e.target.value)}
      />
      <p className="text-xs text-muted-foreground">
        {t("admin.connections.form.token_help")}
      </p>
    </div>
  );
}

function Actions({
  onClose,
  submitLabel,
  disabled,
  variant,
}: {
  onClose: () => void;
  submitLabel: string;
  disabled: boolean;
  variant?: "destructive";
}) {
  const { t } = useTranslation("admin");
  return (
    <div className="flex justify-end gap-2">
      <Button type="button" variant="outline" onClick={onClose}>
        {t("admin.connections.form.cancel")}
      </Button>
      <Button
        type="submit"
        variant={variant}
        disabled={disabled}
        data-testid="connection-submit"
      >
        {submitLabel}
      </Button>
    </div>
  );
}

export function CreateConnectionDialog({
  onClose,
  onDone,
}: {
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation("admin");
  const [kind, setKind] = useState<HostKind>("gitlab");
  const [name, setName] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [token, setToken] = useState("");
  const [drafts, setDrafts] = useState<BindingDraft[]>([]);
  const write = useWrite(onDone);
  const ready = name.trim() !== "" && baseUrl.trim() !== "" && token !== "";

  function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready) return;
    const secret = token;
    setToken("");
    void write.run(() =>
      createConnection({
        host_kind: kind,
        name: name.trim(),
        base_url: baseUrl.trim(),
        token: secret,
        bindings: toBindings(drafts),
      }),
    );
  }

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("admin.connections.form.create_title")}
      testId="connection-create-dialog"
    >
      <form className="space-y-3" onSubmit={submit}>
        <div className="space-y-1">
          <Label htmlFor="connection-kind">{t("admin.connections.form.host_kind")}</Label>
          <Select
            id="connection-kind"
            data-testid="connection-kind"
            value={kind}
            onChange={(e) => setKind(e.target.value as HostKind)}
          >
            <Select.Option value="gitlab">{t("admin.connections.host.gitlab")}</Select.Option>
            <Select.Option value="github">{t("admin.connections.host.github")}</Select.Option>
          </Select>
        </div>
        <div className="space-y-1">
          <Label htmlFor="connection-name">{t("admin.connections.form.name")}</Label>
          <Input
            id="connection-name"
            data-testid="connection-name"
            value={name}
            required
            maxLength={255}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="connection-base-url">{t("admin.connections.form.base_url")}</Label>
          <Input
            id="connection-base-url"
            data-testid="connection-base-url"
            value={baseUrl}
            required
            maxLength={2048}
            placeholder="https://gitlab.example.com"
            onChange={(e) => setBaseUrl(e.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            {t("admin.connections.form.base_url_help")}
          </p>
        </div>
        <TokenField
          value={token}
          onChange={setToken}
          label={t("admin.connections.form.token")}
        />
        <BindingsEditor value={drafts} onChange={setDrafts} />
        <FormError message={write.error} />
        <Actions
          onClose={onClose}
          submitLabel={t("admin.connections.form.create")}
          disabled={!ready || write.pending}
        />
      </form>
    </PrimerDialog>
  );
}

export function EditConnectionDialog({
  connection,
  onClose,
  onDone,
}: {
  connection: VcsConnection;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation("admin");
  const [name, setName] = useState(connection.name);
  const [drafts, setDrafts] = useState(() => toDrafts(connection.bindings));
  const write = useWrite(onDone);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (name.trim() === "") return;
    void write.run(() =>
      updateConnection(connection.id, {
        name: name.trim(),
        bindings: toBindings(drafts),
      }),
    );
  }

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("admin.connections.form.edit_title")}
      testId="connection-edit-dialog"
    >
      <form className="space-y-3" onSubmit={submit}>
        <div className="space-y-1">
          <Label htmlFor="connection-name">{t("admin.connections.form.name")}</Label>
          <Input
            id="connection-name"
            data-testid="connection-name"
            value={name}
            required
            maxLength={255}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <p className="break-all text-xs text-muted-foreground">
          {connection.base_url} · {t("admin.connections.form.base_url_fixed")}
        </p>
        <BindingsEditor value={drafts} onChange={setDrafts} />
        <FormError message={write.error} />
        <Actions
          onClose={onClose}
          submitLabel={t("admin.connections.form.save")}
          disabled={name.trim() === "" || write.pending}
        />
      </form>
    </PrimerDialog>
  );
}

export function RotateTokenDialog({
  connection,
  onClose,
  onDone,
}: {
  connection: VcsConnection;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation("admin");
  const [token, setToken] = useState("");
  const write = useWrite(onDone);

  function submit(event: FormEvent) {
    event.preventDefault();
    if (token === "") return;
    const secret = token;
    setToken("");
    void write.run(() => rotateToken(connection.id, secret));
  }

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("admin.connections.rotate.title", { name: connection.name })}
      testId="connection-rotate-dialog"
    >
      <form className="space-y-3" onSubmit={submit}>
        <TokenField
          value={token}
          onChange={setToken}
          label={t("admin.connections.rotate.token")}
        />
        <FormError message={write.error} />
        <Actions
          onClose={onClose}
          submitLabel={t("admin.connections.rotate.submit")}
          disabled={token === "" || write.pending}
        />
      </form>
    </PrimerDialog>
  );
}

export function DeleteConnectionDialog({
  connection,
  onClose,
  onDone,
}: {
  connection: VcsConnection;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation("admin");
  const write = useWrite(onDone);
  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t("admin.connections.delete.title")}
      testId="connection-delete-dialog"
    >
      <form
        className="space-y-3"
        onSubmit={(event) => {
          event.preventDefault();
          void write.run(() => deleteConnection(connection.id));
        }}
      >
        <p className="text-sm">
          {t("admin.connections.delete.body", { name: connection.name })}
        </p>
        <FormError message={write.error} />
        <Actions
          onClose={onClose}
          submitLabel={t("admin.connections.delete.submit")}
          disabled={write.pending}
          variant="destructive"
        />
      </form>
    </PrimerDialog>
  );
}
