// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Textarea } from "@/components/primer/Textarea";
import { WriteRequestedNotice } from "@/features/policies/WriteNotices";
import { problemMessage } from "@/lib/problemMessage";

/** A confirmation that needs a written reason: applicability and revocation. */
export function ReasonDialog({
  title,
  description,
  confirmLabel,
  submitting,
  error,
  requested = false,
  onClose,
  onConfirm,
}: {
  title: string;
  description: string;
  confirmLabel: string;
  submitting: boolean;
  error: unknown;
  /** The write opened a change request instead: stay open and say so. */
  requested?: boolean;
  onClose: () => void;
  onConfirm: (reason: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const [reason, setReason] = useState("");
  const id = useId();
  return (
    <PrimerDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={title}
      description={description}
      testId="devsecops-reason-dialog"
      footer={
        <>
          <Button type="button" variant="outline" onClick={onClose}>
            {t(requested ? "dialog.close" : "dialog.cancel")}
          </Button>
          <Button
            type="button"
            disabled={submitting || requested || reason.trim().length === 0}
            onClick={() => onConfirm(reason.trim())}
            data-testid="devsecops-reason-confirm"
          >
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="space-y-2">
        <label htmlFor={id} className="block text-sm font-medium">
          {t("dialog.reason")}
        </label>
        <Textarea
          id={id}
          value={reason}
          maxLength={500}
          rows={3}
          required
          onChange={(event) => setReason(event.target.value)}
          data-testid="devsecops-reason-input"
        />
        {requested ? (
          <WriteRequestedNotice testId="devsecops-write-requested" />
        ) : null}
        {error ? (
          <Notice tone="error">
            {problemMessage(error, t, { action: "dialog.failed" })}
          </Notice>
        ) : null}
      </div>
    </PrimerDialog>
  );
}
