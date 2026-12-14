// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { Textarea } from "@/components/primer/Textarea";

import { holdErrorKind, holdErrorMessage } from "./holdErrors";
import {
  HOLD_REASON_MIN,
  RETIRE_REASON_MAX,
  useRetireTargets,
  type ScanTargetRetirementResult,
} from "./holdsApi";
import type { CheckType } from "./vocabulary";

/**
 * Retire one scan target of a check now (Group Admin), instead of waiting for
 * the daily sweep. Nothing is resolved: the findings only this target still
 * reports are held (`unit_retired`) for another Group Admin, since the person
 * who retired the target does not release that hold. A new baseline run of the
 * target brings it back.
 */
export function RetireTargetForm({
  projectId,
  checkType,
  unitId,
  targetLabel,
  onCancel,
}: {
  projectId: string;
  checkType: CheckType;
  unitId: string;
  /** The tool family and scan target, as the screen shows them. */
  targetLabel: string;
  onCancel: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const retire = useRetireTargets(projectId, checkType);
  const [reason, setReason] = useState("");
  const [result, setResult] = useState<ScanTargetRetirementResult | null>(
    null,
  );
  const id = useId();
  const hintId = useId();
  const short = reason.trim().length < HOLD_REASON_MIN;

  if (result) {
    return (
      <Notice
        tone="success"
        data-testid="retire-result"
        data-held={result.findings_held}
      >
        <span className="block">
          {t("findings.retire.done", {
            target: targetLabel,
            count: result.findings_held,
          })}
        </span>
        <span className="block">{t("findings.retire.done_note")}</span>
        <Button type="button" size="sm" variant="link" onClick={onCancel}>
          {t("findings.retire.close")}
        </Button>
      </Notice>
    );
  }

  return (
    <form
      className="space-y-2 rounded-md border bg-card p-3"
      data-testid="retire-form"
      onSubmit={(event) => {
        event.preventDefault();
        if (short || retire.isPending) return;
        retire.mutate(
          { unit_ids: [unitId], reason: reason.trim() },
          { onSuccess: setResult },
        );
      }}
    >
      <p className="text-sm font-medium">
        {t("findings.retire.title", { target: targetLabel })}
      </p>
      <p className="text-xs text-muted-foreground">
        {t("findings.retire.explain")}
      </p>
      <label htmlFor={id} className="block text-xs font-medium">
        {t("findings.retire.reason")}
      </label>
      <Textarea
        id={id}
        rows={2}
        block
        value={reason}
        maxLength={RETIRE_REASON_MAX}
        aria-describedby={hintId}
        onChange={(event) => setReason(event.target.value)}
        data-testid="retire-reason"
      />
      <p id={hintId} className="text-xs text-muted-foreground">
        {t("findings.retire.reason_hint", { count: HOLD_REASON_MIN })}
      </p>
      <div aria-live="polite">
        {retire.isError ? (
          <Notice
            tone="error"
            data-testid="retire-error"
            data-error={holdErrorKind(retire.error, "retire")}
          >
            {holdErrorMessage(retire.error, t, "retire")}
          </Notice>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button
          type="submit"
          size="sm"
          variant="destructive"
          disabled={short || retire.isPending}
          data-testid="retire-submit"
        >
          {t("findings.retire.submit")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={onCancel}>
          {t("findings.retire.cancel")}
        </Button>
      </div>
    </form>
  );
}
