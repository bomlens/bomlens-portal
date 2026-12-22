// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/** Editing one scope's row for one gate. */
import { useState } from "react";
import { Select } from "@primer/react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import {
  CHECK_POLICY_FIELDS,
  type CheckPolicyScope,
  type CheckPolicyValues,
  type EffectiveCheckPolicy,
} from "@/lib/checkPoliciesApi";
import { writeRefusal } from "@/lib/policyWrite";
import { problemMessage } from "@/lib/problemMessage";

import { FIELD_VALUES, inheritedValue, loosenedFields } from "./checkPolicyModel";
import { useWriteCheckPolicy } from "./useCheckPolicies";
import { WriteRefusedNotice, WriteRequestedNotice } from "./WriteNotices";
import { valueLabel } from "./checkPolicyLabels";

export interface CheckPolicyEditTarget {
  scope: CheckPolicyScope;
  scopeId: string;
  /** Read out in the title: the group, or the organization. */
  scopeName: string;
  checkType: string;
  own: CheckPolicyValues | null;
  floor: EffectiveCheckPolicy;
}

export function CheckPolicyEditDialog({
  target,
  inherited,
  approvalOn,
  onClose,
}: {
  target: CheckPolicyEditTarget;
  /** The nearest ancestor group values; all null for the organization. */
  inherited: CheckPolicyValues;
  approvalOn: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation("policies");
  const { toast } = useToast();
  const write = useWriteCheckPolicy();
  const [values, setValues] = useState<CheckPolicyValues>(() => ({
    enforcement_mode: target.own?.enforcement_mode ?? null,
    block_severity: target.own?.block_severity ?? null,
    missing_run_mode: target.own?.missing_run_mode ?? null,
  }));
  const [justification, setJustification] = useState("");

  const judged = {
    scope: target.scope,
    checkType: target.checkType,
    own: target.own,
    inherited,
    floor: target.floor,
  };
  const loosened = loosenedFields({ ...judged, next: values });
  const changed = CHECK_POLICY_FIELDS.some(
    (field) => values[field] !== (target.own?.[field] ?? null),
  );
  const empty = CHECK_POLICY_FIELDS.every((field) => values[field] === null);
  const requested = write.data?.outcome === "requested";
  const refused = writeRefusal(write.error);
  const check = t(`devsecops:check.${target.checkType}`);

  // This dialog has no control for the priority threshold, and a write that
  // leaves a field out clears it: send the stored one back unchanged.
  const priority = target.own?.block_priority ?? null;
  const nextValues = priority === null ? values : { ...values, block_priority: priority };

  const save = () => {
    write.mutate(
      {
        scope: target.scope,
        scopeId: target.scopeId,
        checkType: target.checkType,
        values: empty && priority === null ? null : nextValues,
        justification: justification.trim() || undefined,
      },
      {
        onSuccess: (result) => {
          if (result.outcome === "requested") return;
          toast(t("checks.saved", { check }), { key: "check-policy-saved" });
          onClose();
        },
      },
    );
  };

  return (
    <PrimerDialog
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={t("checks.edit_title", { check, scope: target.scopeName })}
      testId="check-policy-dialog"
      footer={
        <>
          <Button type="button" size="sm" variant="outline" onClick={onClose}>
            {requested ? t("checks.close") : t("checks.cancel")}
          </Button>
          <Button
            type="button"
            size="sm"
            disabled={!changed || write.isPending || requested}
            onClick={save}
            data-testid="check-policy-save"
          >
            {t("checks.save")}
          </Button>
        </>
      }
    >
      <div className="space-y-3">
        {CHECK_POLICY_FIELDS.map((field) => (
          <div key={field} className="flex flex-col gap-1">
            <Label htmlFor={`check-policy-${field}`} className="text-xs">
              {t(`checks.field.${field}`)}
            </Label>
            <Select
              id={`check-policy-${field}`}
              block
              data-testid={`check-policy-${field}`}
              value={values[field] ?? ""}
              onChange={(e) =>
                setValues((v) => ({ ...v, [field]: e.target.value || null }))
              }
            >
              <option value="">
                {t("checks.inherit_option", {
                  value: valueLabel(field, inheritedValue(judged, field), t),
                })}
              </option>
              {FIELD_VALUES[field].map((value) => (
                <option key={value} value={value}>
                  {valueLabel(field, value, t)}
                </option>
              ))}
            </Select>
          </div>
        ))}
        {loosened.length > 0 ? (
          <Notice tone="warning" data-testid="check-policy-loosening">
            <span className="block">
              {t("checks.loosening", {
                fields: loosened.map((field) => t(`checks.field.${field}`)).join(", "),
              })}
            </span>
            {approvalOn ? <span className="block">{t("checks.loosening_approval")}</span> : null}
          </Notice>
        ) : null}
        {approvalOn ? (
          <div className="flex flex-col gap-1">
            <Label htmlFor="check-policy-justification" className="text-xs">
              {t("checks.justification")}
            </Label>
            <Textarea
              id="check-policy-justification"
              rows={2}
              block
              maxLength={2000}
              value={justification}
              onChange={(e) => setJustification(e.target.value)}
              data-testid="check-policy-justification"
            />
          </div>
        ) : null}
        {requested ? <WriteRequestedNotice testId="check-policy-requested" /> : null}
        {refused ? (
          <WriteRefusedNotice reason={refused} testId="check-policy-refused" />
        ) : write.isError ? (
          <Notice tone="error" data-testid="check-policy-error">
            {problemMessage(write.error, t, { action: "checks.save_failed" })}
          </Notice>
        ) : null}
      </div>
    </PrimerDialog>
  );
}
