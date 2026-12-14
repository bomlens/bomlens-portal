// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { Notice } from "@/components/primer/Notice";
import { Textarea } from "@/components/primer/Textarea";

import { findingErrorMessage } from "./findingErrors";
import {
  useBulkChangeFindings,
  type FindingBulkResponse,
  type SecurityFindingItem,
} from "./findingsApi";
import {
  BULK_MAX,
  bulkTargets,
  MIN_JUSTIFICATION_LENGTH,
  transitionNeeds,
  type FindingStatus,
} from "./findingsVocabulary";

/** Per-finding refusals of a batch that have their own sentence. */
const BULK_ERRORS: ReadonlySet<string> = new Set([
  "not_found",
  "forbidden",
  "no_status",
  "invalid_transition",
  "revocation_required",
  "justification_required",
  "secondary_source",
  "status_changed",
]);

/**
 * Change the status of the selected findings at once. Each finding is
 * answered on its own: the ones the workflow allows change together, and the
 * rest are listed with the reason. A target the gate policy gives to two
 * people is refused for the whole batch (409 `approval_required`); those are
 * asked for one finding at a time in the drawer.
 */
export function FindingsBulkBar({
  projectId,
  selected,
  onClear,
}: {
  projectId: string;
  selected: SecurityFindingItem[];
  onClear: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const bulk = useBulkChangeFindings(projectId);
  const [target, setTarget] = useState<FindingStatus | "">("");
  const [justification, setJustification] = useState("");
  const [revoked, setRevoked] = useState(false);
  const [result, setResult] = useState<{
    response: FindingBulkResponse;
    rules: Map<string, string>;
  } | null>(null);
  const targetId = useId();
  const reasonId = useId();
  const revokedId = useId();

  const anySecret = selected.some((f) => f.secret);
  const needs = target ? transitionNeeds(target, anySecret) : null;
  const tooMany = selected.length > BULK_MAX;
  const blocked =
    target === "" ||
    selected.length === 0 ||
    tooMany ||
    (needs?.justification === true &&
      justification.trim().length < MIN_JUSTIFICATION_LENGTH) ||
    (needs?.revocation === true && !revoked);

  function submit() {
    if (target === "" || blocked) return;
    // Kept with the answer: the selection is cleared once it arrives.
    const rules = new Map(selected.map((f) => [f.id, f.rule_id]));
    bulk.mutate(
      {
        finding_ids: selected.map((f) => f.id),
        target_status: target,
        justification: justification.trim() || undefined,
        revocation_confirmed: needs?.revocation ? true : undefined,
      },
      {
        onSuccess: (response) => {
          setResult({ response, rules });
          setJustification("");
          setRevoked(false);
          onClear();
        },
      },
    );
  }

  return (
    <div className="space-y-2" data-testid="findings-bulk">
      {selected.length > 0 ? (
        <div
          className="flex flex-wrap items-end gap-3 rounded-md border bg-card p-3"
          data-testid="findings-bulk-bar"
          data-selected={selected.length}
        >
          <span className="text-sm font-medium" aria-live="polite">
            {t("findings.bulk.selected", { count: selected.length })}
          </span>
          <div className="space-y-1">
            <label htmlFor={targetId} className="block text-xs font-medium">
              {t("findings.bulk.target")}
            </label>
            <Select
              id={targetId}
              size="small"
              value={target}
              onChange={(event) => {
                setTarget(event.target.value as FindingStatus | "");
                bulk.reset();
              }}
              data-testid="findings-bulk-target"
            >
              <Select.Option value="">
                {t("findings.bulk.choose")}
              </Select.Option>
              {bulkTargets().map((value) => (
                <Select.Option key={value} value={value}>
                  {t(`project_detail:vulnerabilities.status.${value}`)}
                </Select.Option>
              ))}
            </Select>
          </div>
          <div className="min-w-[16rem] flex-1 space-y-1">
            <label htmlFor={reasonId} className="block text-xs font-medium">
              {needs?.revocation
                ? t("findings.status_form.revocation_note")
                : t("findings.status_form.justification")}
            </label>
            <Textarea
              id={reasonId}
              rows={1}
              block
              value={justification}
              maxLength={4000}
              onChange={(event) => setJustification(event.target.value)}
              data-testid="findings-bulk-justification"
            />
          </div>
          {needs?.revocation ? (
            <div className="flex items-start gap-2">
              <Checkbox
                id={revokedId}
                checked={revoked}
                onChange={(event) => setRevoked(event.target.checked)}
                data-testid="findings-bulk-revoked"
              />
              <label htmlFor={revokedId} className="max-w-xs text-xs">
                {t("findings.bulk.revocation_confirm")}
              </label>
            </div>
          ) : null}
          <Button
            type="button"
            size="sm"
            disabled={blocked || bulk.isPending}
            onClick={submit}
            data-testid="findings-bulk-submit"
          >
            {t("findings.bulk.submit")}
          </Button>
          <Button type="button" size="sm" variant="ghost" onClick={onClear}>
            {t("findings.bulk.clear")}
          </Button>
          {tooMany ? (
            <p className="w-full text-xs text-status-danger-foreground">
              {t("findings.bulk.over_limit", { count: BULK_MAX })}
            </p>
          ) : needs?.justification ? (
            <p className="w-full text-xs text-muted-foreground">
              {t("findings.status_form.justification_required", {
                count: MIN_JUSTIFICATION_LENGTH,
              })}
              {needs.revocation
                ? ` ${t("findings.status_form.no_secret_value")}`
                : ""}
            </p>
          ) : null}
        </div>
      ) : null}
      {bulk.isError ? (
        <Notice tone="error" data-testid="findings-bulk-error">
          {findingErrorMessage(bulk.error, t, "findings.bulk.failed")}
        </Notice>
      ) : null}
      {result ? (
        <BulkResult
          response={result.response}
          rules={result.rules}
          onDismiss={() => setResult(null)}
        />
      ) : null}
    </div>
  );
}

function BulkResult({
  response: result,
  rules,
  onDismiss,
}: {
  response: FindingBulkResponse;
  rules: Map<string, string>;
  onDismiss: () => void;
}) {
  const { t } = useTranslation("devsecops");
  return (
    <Notice
      tone={result.failed > 0 ? "warning" : "success"}
      data-testid="findings-bulk-result"
      data-succeeded={result.succeeded}
      data-failed={result.failed}
    >
      <span className="block">
        {t("findings.bulk.result", {
          succeeded: result.succeeded,
          total: result.total,
          status: t(
            `project_detail:vulnerabilities.status.${result.target_status}`,
          ),
        })}
      </span>
      {result.failed > 0 ? (
        <ul className="mt-1 space-y-0.5 text-xs">
          {result.results
            .filter((row) => !row.success)
            .map((row) => (
              <li
                key={row.finding_id}
                data-testid="findings-bulk-refused"
                data-finding-id={row.finding_id}
                data-error={row.error ?? ""}
              >
                <span className="font-mono">
                  {rules.get(row.finding_id) ?? row.finding_id}
                </span>
                {": "}
                {t(
                  row.error && BULK_ERRORS.has(row.error)
                    ? `findings.bulk.error.${row.error}`
                    : "findings.bulk.error.other",
                )}
              </li>
            ))}
        </ul>
      ) : null}
      <Button type="button" size="sm" variant="link" onClick={onDismiss}>
        {t("findings.bulk.dismiss")}
      </Button>
    </Notice>
  );
}
