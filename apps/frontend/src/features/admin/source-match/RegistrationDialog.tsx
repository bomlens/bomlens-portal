// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Register the match service, or change its registration.
 *
 * The key lives only in the input's state. It is cleared as soon as the form is
 * submitted, whether or not the server takes it.
 */
import { Radio } from "@primer/react";
import { useState, type FormEvent } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { AgreeBox, WhatIsSent } from "@/features/source-match/WhatIsSent";
import { sourceMatchErrorMessage } from "@/features/source-match/sourceMatchError";

import { saveRegistration, type ApplyTo, type SourceMatchAdmin } from "./api";

/** The address as the server will store it; null while it is not one. */
function parsed(url: string): URL | null {
  try {
    const found = new URL(url.trim());
    return found.host ? found : null;
  } catch {
    return null;
  }
}

export function RegistrationDialog({
  current: now,
  onClose,
  onDone,
}: {
  current: SourceMatchAdmin;
  onClose: () => void;
  onDone: () => void;
}) {
  const { t } = useTranslation("admin");
  // What the person sees and agrees to is what was there when the window opened.
  // The page reads the settings again behind it; a save is refused then (412).
  const [current] = useState(now);
  const stored = current.registration;
  const kubernetes = current.uses_kubernetes_secret;
  const [url, setUrl] = useState(stored?.url ?? "");
  const [key, setKey] = useState("");
  const [withoutKey, setWithoutKey] = useState(false);
  // A refused save sent a key, which the form does not keep. Saving again without
  // saying so would leave the key out.
  const [keyLost, setKeyLost] = useState(false);
  const [secretName, setSecretName] = useState(stored?.secret_name ?? "");
  const [secretHasKey, setSecretHasKey] = useState(stored?.secret_has_key ?? false);
  const [applyTo, setApplyTo] = useState<ApplyTo | null>(stored?.apply_to ?? "selected");
  const [enabled, setEnabled] = useState(stored?.enabled ?? true);
  const [agreed, setAgreed] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const address = parsed(url);
  const host = address?.host ?? null;
  // The server compares what it makes of the address; this only says early
  // what a new one brings with it.
  const isNew = (origin: string | undefined) =>
    stored === null || origin !== parsed(stored.url)?.origin;
  const newAddress = isNew(address?.origin);
  const wider = stored !== null && stored.apply_to !== "all" && applyTo === "all";
  const mustAgree = newAddress || wider;
  const mustEnterKey =
    !kubernetes &&
    !withoutKey &&
    (keyLost || (stored !== null && newAddress && stored.has_api_key));
  const ready =
    url.trim() !== "" &&
    applyTo !== null &&
    (!mustAgree || agreed) &&
    (!mustEnterKey || key !== "") &&
    (!kubernetes || secretName.trim() !== "");

  function changeUrl(next: string) {
    const origin = parsed(next)?.origin;
    setUrl(next);
    if (origin === address?.origin) return;
    // Agreed to, and chosen, for the other address.
    setAgreed(false);
    if (stored !== null) setApplyTo(isNew(origin) ? null : stored.apply_to);
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!ready || pending || applyTo === null) return;
    const secret = key;
    setKey("");
    setPending(true);
    setError(null);
    try {
      await saveRegistration(
        {
          url: url.trim(),
          enabled,
          apply_to: applyTo,
          agreed,
          ...(kubernetes
            ? { secret_name: secretName.trim(), secret_has_key: secretHasKey }
            : withoutKey
              ? { api_key: null }
              : secret !== ""
                ? { api_key: secret }
                : {}),
        },
        current.etag,
      );
      onDone();
    } catch (err) {
      if (secret !== "") setKeyLost(true);
      setError(sourceMatchErrorMessage(err, t));
    } finally {
      setPending(false);
    }
  }

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={t(stored ? "admin.source_match.form.edit_title" : "admin.source_match.form.title")}
      width="large"
      testId="source-match-dialog"
    >
      <form className="space-y-4" onSubmit={(event) => void submit(event)}>
        <div className="space-y-1">
          <Label htmlFor="source-match-url">{t("admin.source_match.form.url")}</Label>
          <Input
            id="source-match-url"
            data-testid="source-match-url"
            value={url}
            required
            maxLength={1024}
            placeholder="https://match.example.com"
            onChange={(event) => changeUrl(event.target.value)}
          />
          <p className="text-xs text-muted-foreground">
            {t(
              kubernetes
                ? "admin.source_match.form.url_help_kubernetes"
                : "admin.source_match.form.url_help",
            )}
          </p>
        </div>

        {kubernetes ? (
          <>
            <div className="space-y-1">
              <Label htmlFor="source-match-secret">
                {t("admin.source_match.form.secret_name")}
              </Label>
              <Input
                id="source-match-secret"
                data-testid="source-match-secret"
                value={secretName}
                required
                maxLength={253}
                onChange={(event) => setSecretName(event.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                {t("admin.source_match.form.secret_help")}
              </p>
            </div>
            <Check
              id="source-match-secret-key"
              checked={secretHasKey}
              onChange={setSecretHasKey}
              label={t("admin.source_match.form.secret_has_key")}
            />
          </>
        ) : (
          <>
            <div className="space-y-1">
              <Label htmlFor="source-match-key">{t("admin.source_match.form.key")}</Label>
              <Input
                id="source-match-key"
                data-testid="source-match-key"
                type="password"
                autoComplete="new-password"
                value={key}
                disabled={withoutKey}
                maxLength={8192}
                onChange={(event) => setKey(event.target.value)}
              />
              <p className="text-xs text-muted-foreground" data-testid="source-match-key-help">
                {t(
                  mustEnterKey
                    ? keyLost
                      ? "admin.source_match.form.key_lost"
                      : "admin.source_match.form.key_again"
                    : stored?.has_api_key && !newAddress
                      ? "admin.source_match.form.key_keep"
                      : "admin.source_match.form.key_help",
                )}
              </p>
            </div>
            {stored?.has_api_key || keyLost ? (
              <Check
                id="source-match-without-key"
                checked={withoutKey}
                onChange={(next) => {
                  setWithoutKey(next);
                  setKey("");
                }}
                label={t(
                  stored?.has_api_key
                    ? "admin.source_match.form.without_key"
                    : "admin.source_match.form.save_without_key",
                )}
              />
            ) : null}
          </>
        )}

        <fieldset className="space-y-2">
          <legend className="text-sm font-semibold">
            {t("admin.source_match.form.apply_to")}
          </legend>
          {(["selected", "all"] as const).map((value) => (
            <div key={value} className="flex items-start gap-2">
              <Radio
                id={`source-match-apply-${value}`}
                name="source-match-apply"
                value={value}
                checked={applyTo === value}
                onChange={() => {
                  setApplyTo(value);
                  setAgreed(false);
                }}
                data-testid={`source-match-apply-${value}`}
              />
              <Label htmlFor={`source-match-apply-${value}`} className="font-normal">
                {t(`admin.source_match.form.apply_${value}`)}
              </Label>
            </div>
          ))}
          {applyTo === null ? (
            <p className="text-xs text-muted-foreground" data-testid="source-match-apply-again">
              {t("admin.source_match.form.apply_again")}
            </p>
          ) : null}
        </fieldset>

        <Check
          id="source-match-enabled"
          checked={enabled}
          onChange={setEnabled}
          label={t("admin.source_match.form.enabled")}
        />

        {mustAgree ? (
          <div className="space-y-3 rounded-md border p-3" data-testid="source-match-consent">
            <WhatIsSent host={host} />
            {applyTo ? (
              <p className="text-sm" data-testid="source-match-consent-projects">
                {t(`admin.source_match.form.consent_${applyTo}`)}
              </p>
            ) : null}
            <AgreeBox
              checked={agreed}
              onChange={setAgreed}
              label={t("admin.source_match.form.agree")}
            />
          </div>
        ) : null}

        {error ? (
          <Notice tone="error" data-testid="source-match-form-error">
            {error}
          </Notice>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t("admin.source_match.action.cancel")}
          </Button>
          <Button type="submit" disabled={!ready || pending} data-testid="source-match-submit">
            {t("admin.source_match.action.save")}
          </Button>
        </div>
      </form>
    </PrimerDialog>
  );
}

function Check({
  id,
  checked,
  onChange,
  label,
}: {
  id: string;
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
}) {
  return (
    <div className="flex items-start gap-2">
      <Checkbox
        id={id}
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        data-testid={id}
      />
      <Label htmlFor={id} className="font-normal">
        {label}
      </Label>
    </div>
  );
}
