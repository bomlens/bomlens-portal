// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { Textarea } from "@/components/primer/Textarea";

import { exceptionErrorKind, exceptionErrorMessage } from "./exceptionErrors";
import { EXCEPTION_STATUS_TONE, exceptionSubject } from "./exceptionLabels";
import { inForce, REVOKE_REASON_MAX } from "./exceptionRules";
import {
  EXCEPTION_PARAM,
  useException,
  useRevokeException,
  type ExceptionOwner,
  type FindingException,
} from "./exceptionsApi";
import { findingErrorMessage } from "./findingErrors";

/**
 * One finding exception, in a drawer from the right (unit 2a-14c). The URL
 * carries `?exception=<id>`, so a reload or a link opens it again.
 *
 * An approved exception is revoked here, with a reason, by a Group Admin or
 * by the person who asked for it. A group rule read through a project
 * (`inherited`) is revoked on its group's page, where the drawer links.
 */
export function ExceptionDrawer({
  owner,
  exceptionId,
  canManage,
  canWrite,
  currentUserId,
  onOpenFinding,
  onClose,
}: {
  owner: ExceptionOwner;
  exceptionId: string | null;
  /** Group Admin of the exception's group, or super admin. */
  canManage: boolean;
  /** May write at all (not a viewer, not the read-only demo). */
  canWrite: boolean;
  currentUserId: string | null;
  /** Open the finding of a one-finding exception (project drawers only). */
  onOpenFinding?: (findingId: string) => void;
  onClose: () => void;
}) {
  const { t } = useTranslation("devsecops");
  const query = useException(owner, exceptionId);
  const exception = query.data;

  return (
    <PrimerDialog
      open={exceptionId != null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={
        exception
          ? t(`findings.exceptions.scope.${exception.scope_kind}`)
          : t("findings.exceptions.drawer.loading")
      }
      description={exception ? exceptionSubject(exception, t) : undefined}
      position="right"
      width="large"
      testId="exception-drawer"
    >
      <div className="flex flex-col gap-5" data-exception-id={exceptionId ?? ""}>
        {query.isLoading ? (
          <div className="flex flex-col gap-3" data-testid="exception-drawer-loading">
            <Skeleton className="h-6 w-1/3" />
            <Skeleton className="h-24 w-full" />
          </div>
        ) : null}
        {query.isError ? (
          <Notice tone="error" data-testid="exception-drawer-error">
            {findingErrorMessage(query.error, t, "findings.exceptions.drawer.load_failed")}
          </Notice>
        ) : null}
        {exception ? (
          <Detail
            owner={owner}
            exception={exception}
            canRevoke={
              canWrite &&
              exception.status === "approved" &&
              !exception.inherited &&
              (canManage ||
                (currentUserId !== null &&
                  exception.requested_by_user_id === currentUserId))
            }
            onOpenFinding={onOpenFinding}
          />
        ) : null}
      </div>
    </PrimerDialog>
  );
}

function Detail({
  owner,
  exception,
  canRevoke,
  onOpenFinding,
}: {
  owner: ExceptionOwner;
  exception: FindingException;
  canRevoke: boolean;
  onOpenFinding?: (findingId: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const applies = inForce(exception);
  const dt = "text-muted-foreground";
  return (
    <>
      <div className="flex flex-wrap items-center gap-2">
        <Badge
          tone={EXCEPTION_STATUS_TONE[exception.status]}
          data-testid="exception-drawer-status"
          data-status={exception.status}
          data-in-force={String(applies)}
        >
          {t(`findings.exceptions.status.${exception.status}`)}
        </Badge>
        <span className="text-xs text-muted-foreground">
          {applies
            ? t("findings.exceptions.in_force")
            : t("findings.exceptions.not_in_force")}
        </span>
        {exception.inherited ? (
          <Badge variant="outline">{t("findings.exceptions.inherited")}</Badge>
        ) : null}
      </div>

      {exception.inherited ? (
        <Notice data-testid="exception-inherited">
          <span className="block">{t("findings.exceptions.drawer.inherited")}</span>
          <Link
            to={`/groups/${exception.group_id}?dtab=exceptions&${EXCEPTION_PARAM}=${exception.id}`}
            className="text-sm text-brand underline"
            data-testid="exception-group-link"
          >
            {t("findings.exceptions.drawer.open_group")}
          </Link>
        </Notice>
      ) : null}
      {exception.status === "requested" ? (
        <Notice data-testid="exception-waiting">
          <span className="block">{t("findings.exceptions.drawer.waiting")}</span>
          <Link to="/approvals" className="text-sm text-brand underline">
            {t("findings.exceptions.drawer.open_approvals")}
          </Link>
        </Notice>
      ) : null}

      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1.5 text-sm">
        {exception.check_type ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.check")}</dt>
            <dd>{t(`check.${exception.check_type}`)}</dd>
          </>
        ) : null}
        {exception.rule_id ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.rule")}</dt>
            <dd className="break-all font-mono text-xs">{exception.rule_id}</dd>
          </>
        ) : null}
        {exception.path_pattern ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.path")}</dt>
            <dd className="break-all font-mono text-xs">{exception.path_pattern}</dd>
          </>
        ) : null}
        {exception.subject_ref ? (
          <>
            <dt className={dt} data-testid="exception-subject-ref-label">
              {t(
                exception.check_type === "sca" || exception.check_type === "container"
                  ? "findings.exceptions.drawer.advisory"
                  : "findings.exceptions.drawer.rule",
              )}
            </dt>
            <dd className="break-all font-mono text-xs" data-testid="exception-subject-ref">
              {exception.subject_ref}
            </dd>
          </>
        ) : null}
        {exception.subject_package_purl ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.package")}</dt>
            <dd className="break-all font-mono text-xs" data-testid="exception-subject-package">
              {exception.subject_package_purl}
            </dd>
          </>
        ) : null}
        {exception.subject_location ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.location")}</dt>
            <dd className="break-all font-mono text-xs">{exception.subject_location}</dd>
          </>
        ) : null}
        {exception.security_finding_id ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.finding")}</dt>
            <dd>
              {onOpenFinding ? (
                <Button
                  type="button"
                  size="sm"
                  variant="link"
                  onClick={() => onOpenFinding(exception.security_finding_id!)}
                  data-testid="exception-open-finding"
                >
                  {t("findings.exceptions.drawer.open_finding")}
                </Button>
              ) : (
                <span className="font-mono text-xs">{exception.security_finding_id}</span>
              )}
            </dd>
          </>
        ) : null}
        <dt className={dt}>{t("findings.exceptions.drawer.decision")}</dt>
        <dd>{t(`findings.exceptions.decision.${exception.decision_kind}`)}</dd>
        <dt className={dt}>{t("findings.exceptions.drawer.justification")}</dt>
        <dd className="break-words">{exception.justification}</dd>
        <dt className={dt}>{t("findings.exceptions.drawer.expires")}</dt>
        <dd className="tabular-nums" data-testid="exception-expires-on">
          {exception.expires_on}
        </dd>
        <dt className={dt}>{t("findings.exceptions.drawer.pauses_sla")}</dt>
        <dd data-testid="exception-pauses-sla-setting" data-value={String(exception.pauses_sla)}>
          {exception.pauses_sla
            ? t("findings.exceptions.drawer.pauses_sla_yes")
            : t("findings.exceptions.drawer.pauses_sla_no")}
        </dd>
        <dt className={dt}>{t("findings.exceptions.drawer.covered")}</dt>
        <dd data-testid="exception-covered" data-count={exception.covered_finding_count}>
          {t("findings.exceptions.drawer.covered_count", {
            count: exception.covered_finding_count,
          })}
          {exception.covered_finding_count === 0 ? (
            <span
              className="mt-1 block text-xs text-muted-foreground"
              data-testid="exception-covered-why"
              data-reason={exception.status}
            >
              {exception.status === "requested"
                ? t("findings.exceptions.drawer.covered_zero_requested")
                : exception.status === "approved"
                  ? t("findings.exceptions.drawer.covered_zero_approved")
                  : t("findings.exceptions.drawer.covered_zero_closed")}
            </span>
          ) : null}
        </dd>
        <dt className={dt}>{t("findings.exceptions.drawer.requested")}</dt>
        <dd>
          <RelativeTime value={exception.requested_at} display="absolute" />
        </dd>
        {exception.approved_at ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.approved")}</dt>
            <dd>
              <RelativeTime value={exception.approved_at} display="absolute" />
            </dd>
          </>
        ) : null}
        {exception.closed_at ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.closed")}</dt>
            <dd>
              <RelativeTime value={exception.closed_at} display="absolute" />
            </dd>
          </>
        ) : null}
        {exception.reject_reason ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.reject_reason")}</dt>
            <dd className="break-words">{exception.reject_reason}</dd>
          </>
        ) : null}
        {exception.revoke_reason ? (
          <>
            <dt className={dt}>{t("findings.exceptions.drawer.revoke_reason")}</dt>
            <dd className="break-words">{exception.revoke_reason}</dd>
          </>
        ) : null}
      </dl>

      {exception.pauses_sla && applies ? (
        <p className="text-xs" data-testid="exception-sla-paused">
          {t("findings.exceptions.drawer.sla_paused")}
        </p>
      ) : (
        <p className="text-xs text-muted-foreground">
          {t("findings.exceptions.drawer.sla_runs")}
        </p>
      )}

      {canRevoke ? <RevokeForm owner={owner} exceptionId={exception.id} /> : null}
    </>
  );
}

function RevokeForm({
  owner,
  exceptionId,
}: {
  owner: ExceptionOwner;
  exceptionId: string;
}) {
  const { t } = useTranslation("devsecops");
  const revoke = useRevokeException(owner);
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState("");
  const id = useId();
  const hintId = useId();

  if (!open) {
    return (
      <div>
        <Button
          type="button"
          size="sm"
          variant="outline"
          onClick={() => setOpen(true)}
          data-testid="exception-revoke"
        >
          {t("findings.exceptions.revoke.open")}
        </Button>
      </div>
    );
  }
  const empty = reason.trim().length === 0;
  return (
    <form
      className="space-y-2 rounded-md border bg-card p-3"
      data-testid="exception-revoke-form"
      onSubmit={(event) => {
        event.preventDefault();
        if (empty || revoke.isPending) return;
        revoke.mutate({ exceptionId, reason: reason.trim() });
      }}
    >
      <p className="text-sm font-semibold">{t("findings.exceptions.revoke.title")}</p>
      <p className="text-xs text-muted-foreground">
        {t("findings.exceptions.revoke.explain")}
      </p>
      <label htmlFor={id} className="block text-xs font-semibold">
        {t("findings.exceptions.revoke.reason")}
      </label>
      <Textarea
        id={id}
        rows={2}
        block
        required
        value={reason}
        maxLength={REVOKE_REASON_MAX}
        aria-describedby={hintId}
        onChange={(event) => setReason(event.target.value)}
        data-testid="exception-revoke-reason"
      />
      <p id={hintId} className="text-xs text-muted-foreground">
        {t("findings.exceptions.revoke.reason_hint")}
      </p>
      <div aria-live="polite">
        {revoke.isError ? (
          <Notice
            tone="error"
            data-testid="exception-revoke-error"
            data-error={exceptionErrorKind(revoke.error, "revoke")}
          >
            {exceptionErrorMessage(revoke.error, t, "revoke")}
          </Notice>
        ) : null}
      </div>
      <div className="flex flex-wrap gap-2">
        <Button
          type="submit"
          size="sm"
          variant="destructive"
          disabled={empty || revoke.isPending}
          data-testid="exception-revoke-submit"
        >
          {t("findings.exceptions.revoke.submit")}
        </Button>
        <Button type="button" size="sm" variant="ghost" onClick={() => setOpen(false)}>
          {t("findings.exceptions.revoke.cancel")}
        </Button>
      </div>
    </form>
  );
}
