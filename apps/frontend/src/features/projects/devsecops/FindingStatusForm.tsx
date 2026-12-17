// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/primer/Button";
import { Checkbox } from "@/components/primer/Checkbox";
import { Notice } from "@/components/primer/Notice";
import { Textarea } from "@/components/primer/Textarea";
import { VulnerabilityStatusBadge } from "@/features/projects/components/VulnerabilityStatusBadge";

import { findingErrorMessage, findingErrorToken } from "./findingErrors";
import {
  useChangeFindingStatus,
  type SecurityFindingDetail,
  type StatusOutcome,
} from "./findingsApi";
import {
  allowedTargets,
  MIN_JUSTIFICATION_LENGTH,
  transitionNeeds,
  type FindingStatus,
} from "./findingsVocabulary";
import { changeStartsFrom } from "./findingVerdict";

/**
 * The status change of one finding, inside the drawer.
 *
 * The person picks a target the workflow allows from the current status, then
 * gives what that target needs: a reason for the analysis statuses, and for a
 * secret's `fixed` the confirmation that the credential was revoked and how.
 * The request carries `expected_status`, so a finding that an upload or
 * another person moved meanwhile is refused (409 `status_changed`) instead of
 * being overwritten.
 *
 * A status the gate policy gives to two people answers 202 with an approval
 * request; the finding does not change and the form says where the request
 * waits. Accepted risk is not offered here: it is an exception (unit 2a-14c).
 */
export function FindingStatusForm({
  projectId,
  finding,
  canWrite,
  onReload,
}: {
  projectId: string;
  finding: SecurityFindingDetail;
  canWrite: boolean;
  onReload: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const change = useChangeFindingStatus(projectId);
  const [target, setTarget] = useState<FindingStatus | null>(null);
  const [justification, setJustification] = useState("");
  const [revoked, setRevoked] = useState(false);
  const [outcome, setOutcome] = useState<StatusOutcome | null>(null);
  const reasonId = useId();
  const revokedId = useId();
  const hintId = useId();

  // A different finding, or this one after a change, starts a new form.
  useEffect(() => {
    setTarget(null);
    setJustification("");
    setRevoked(false);
    change.reset();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [finding.id, finding.status, finding.verdict_status]);

  useEffect(() => {
    setOutcome(null);
  }, [finding.id]);

  if (finding.secondary_source) {
    return (
      <Notice data-testid="finding-status-secondary">
        {t("findings.status_form.secondary")}
      </Notice>
    );
  }
  // On a cut-over package check the verdict exists without a lifecycle
  // status, so only a finding with neither is outside the workflow.
  const start = changeStartsFrom(finding);
  if (start === null) {
    return (
      <Notice data-testid="finding-status-none">
        {t(
          finding.pr_only
            ? "findings.status_form.none_pr_only"
            : "findings.status_form.none",
        )}
      </Notice>
    );
  }
  // On a cut-over package check a change sets the person's verdict and is
  // checked from it, not from the lifecycle (unit 2b-16, D2b-23).
  const current: FindingStatus = start;
  const targets = allowedTargets(finding.check_type, current);
  const needs = target ? transitionNeeds(target, finding.secret) : null;
  const reasonShort =
    needs?.justification === true &&
    justification.trim().length < MIN_JUSTIFICATION_LENGTH;
  const blocked =
    target === null || reasonShort || (needs?.revocation === true && !revoked);
  const errorToken = findingErrorToken(change.error);

  function submit() {
    if (target === null || blocked) return;
    change.mutate(
      {
        findingId: finding.id,
        status: target,
        expected_status: current,
        justification: justification.trim() || undefined,
        revocation_confirmed: needs?.revocation ? true : undefined,
      },
      { onSuccess: (result) => setOutcome(result) },
    );
  }

  return (
    <section className="space-y-3" data-testid="finding-status-form">
      <h3 className="text-sm font-semibold">
        {t("findings.status_form.title")}
      </h3>
      {finding.verdict_cut_over ? (
        <p
          className="text-xs text-muted-foreground"
          data-testid="finding-status-verdict-note"
        >
          {t("findings.status_form.verdict_note")}
        </p>
      ) : null}
      {outcome?.kind === "approval_requested" ? (
        <Notice tone="success" data-testid="finding-approval-requested">
          {t("findings.status_form.approval_requested", {
            status: t(
              `project_detail:vulnerabilities.status.${outcome.approval.target_status}`,
            ),
          })}{" "}
          <Link to="/approvals" className="underline">
            {t("findings.status_form.approval_link")}
          </Link>
        </Notice>
      ) : null}
      {!canWrite ? (
        <p
          className="text-xs text-muted-foreground"
          data-testid="finding-status-read-only"
        >
          {t("findings.status_form.read_only")}
        </p>
      ) : targets.length === 0 ? (
        <p className="text-xs text-muted-foreground">
          {t("findings.status_form.no_targets")}
        </p>
      ) : (
        <>
          <div
            className="flex flex-wrap gap-2"
            role="group"
            aria-label={t("findings.status_form.targets")}
          >
            {targets.map((value) => (
              <Button
                key={value}
                type="button"
                size="sm"
                variant={target === value ? "default" : "outline"}
                aria-pressed={target === value}
                onClick={() => {
                  setTarget(value);
                  change.reset();
                }}
                data-testid={`finding-transition-${value}`}
              >
                {t(`project_detail:vulnerabilities.status.${value}`)}
              </Button>
            ))}
          </div>
          {target ? (
            <div
              className="space-y-2"
              data-testid="finding-transition-form"
              data-target={target}
            >
              <p className="flex items-center gap-2 text-xs text-muted-foreground">
                <VulnerabilityStatusBadge status={current} />
                <span aria-hidden>→</span>
                <VulnerabilityStatusBadge status={target} />
              </p>
              <label htmlFor={reasonId} className="block text-sm font-medium">
                {needs?.revocation
                  ? t("findings.status_form.revocation_note")
                  : t("findings.status_form.justification")}
              </label>
              <Textarea
                id={reasonId}
                value={justification}
                rows={3}
                maxLength={4000}
                aria-describedby={hintId}
                aria-invalid={reasonShort && justification.length > 0}
                onChange={(event) => setJustification(event.target.value)}
                data-testid="finding-transition-justification"
              />
              <p
                id={hintId}
                className="text-xs text-muted-foreground"
                aria-live="polite"
              >
                {needs?.justification
                  ? t("findings.status_form.justification_required", {
                      count: MIN_JUSTIFICATION_LENGTH,
                    })
                  : t("findings.status_form.justification_optional")}
                {needs?.revocation
                  ? ` ${t("findings.status_form.no_secret_value")}`
                  : ""}
              </p>
              {needs?.revocation ? (
                <div className="flex items-start gap-2">
                  <Checkbox
                    id={revokedId}
                    checked={revoked}
                    onChange={(event) => setRevoked(event.target.checked)}
                    data-testid="finding-transition-revoked"
                  />
                  <label htmlFor={revokedId} className="text-sm">
                    {t("findings.status_form.revocation_confirm")}
                  </label>
                </div>
              ) : null}
              <div className="flex flex-wrap gap-2">
                <Button
                  type="button"
                  size="sm"
                  disabled={blocked || change.isPending}
                  onClick={submit}
                  data-testid="finding-transition-submit"
                >
                  {t("findings.status_form.submit")}
                </Button>
                <Button
                  type="button"
                  size="sm"
                  variant="ghost"
                  onClick={() => {
                    setTarget(null);
                    change.reset();
                  }}
                >
                  {t("dialog.cancel")}
                </Button>
              </div>
            </div>
          ) : null}
        </>
      )}
      {change.isError ? (
        <Notice
          tone="error"
          data-testid="finding-transition-error"
          data-error={errorToken ?? "other"}
        >
          {findingErrorMessage(change.error, t, "findings.status_form.failed")}
          {errorToken === "status_changed" ||
          errorToken === "invalid_transition" ? (
            <>
              {" "}
              <Button
                type="button"
                size="sm"
                variant="link"
                onClick={() => {
                  change.reset();
                  onReload();
                }}
                data-testid="finding-transition-reload"
              >
                {t("findings.drawer.reload")}
              </Button>
            </>
          ) : null}
        </Notice>
      ) : null}
    </section>
  );
}
