// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * What a source match sends, and the box to agree to it. The same words where
 * the service is registered and where a project turns the match on.
 */
import { useId } from "react";
import { useTranslation } from "react-i18next";

import { Checkbox } from "@/components/primer/Checkbox";
import { Label } from "@/components/primer/Label";
import "@/features/source-match/sourceMatchLocale";

const SENT = ["paths", "hashes", "key"] as const;

export function WhatIsSent({ host }: { host: string | null }) {
  const { t } = useTranslation("source_match");
  return (
    <div className="space-y-1 text-sm" data-testid="source-match-sent">
      <p>
        {host ? t("sent.to_host", { host }) : t("sent.to_service")}
      </p>
      <ul className="ml-4 list-disc space-y-0.5">
        {SENT.map((item) => (
          <li key={item}>{t(`sent.${item}`)}</li>
        ))}
      </ul>
      <p>{t("sent.not_contents")}</p>
      <p>{t("sent.names_tell")}</p>
    </div>
  );
}

export function AgreeBox({
  checked,
  onChange,
  label,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  label: string;
}) {
  const id = useId();
  return (
    <div className="flex items-start gap-2">
      <Checkbox
        id={id}
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        data-testid="source-match-agree"
      />
      <Label htmlFor={id} className="font-normal">
        {label}
      </Label>
    </div>
  );
}
