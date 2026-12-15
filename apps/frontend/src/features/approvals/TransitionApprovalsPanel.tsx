// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Status changes waiting on somebody else's agreement.
 *
 * Sits above the component queue because both answer the same question: what
 * is waiting on me. It renders nothing at all when the queue is empty, since
 * most deployments never turn this on and an empty panel would read as a
 * feature that is broken rather than one nobody configured.
 *
 * Four kinds of request share it (unit 2a-14c): an SCA finding's status, a
 * security finding's status, the release of a hold and a finding exception.
 * The server lists the last three only while the findings workflow is on.
 * Each row says its kind; an exception row reads the exception for its scope
 * and says when the requester named the reader to decide.
 *
 * The requester's own rows stay visible but their buttons are disabled. Hiding
 * them would leave the person who asked wondering whether the request was
 * recorded; showing them greyed says the request is real and is waiting on
 * somebody else.
 */
import { useQuery } from "@tanstack/react-query";
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Badge } from "@/components/primer/badge";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import {
  useDecideTransition,
  usePendingTransitions,
} from "@/features/approvals/useTransitionApprovals";
import { exceptionSubject } from "@/features/projects/devsecops/exceptionLabels";
import { getExceptionFor } from "@/features/projects/devsecops/exceptionsApi";
import {
  ALL_VULNERABILITY_STATUSES,
  type VulnerabilityStatus,
} from "@/features/projects/lib/vulnerabilityTransitions";
import { problemMessage } from "@/lib/problemMessage";
import type { TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

import { refusalMessage } from "./approvalRefusalMessage";

function isFindingStatus(value: string): value is VulnerabilityStatus {
  return (ALL_VULNERABILITY_STATUSES as readonly string[]).includes(value);
}

/** Longest decision note the API takes (`MAX_TEXT_LEN`). */
const NOTE_MAX = 4000;

interface TransitionApprovalsPanelProps {
  /** The signed-in user, so their own requests render as waiting rather than actionable. */
  currentUserId: string | null;
}

export function TransitionApprovalsPanel({
  currentUserId,
}: TransitionApprovalsPanelProps) {
  const { t } = useTranslation("approvals");
  const query = usePendingTransitions();

  if (query.isLoading) {
    return <Skeleton className="h-24 w-full" data-testid="transition-approvals-loading" />;
  }
  if (query.isError) {
    // Unlike an empty queue, a failed load must show: rendering nothing here
    // would tell an approver nothing is waiting when the list never arrived.
    return (
      <Alert variant="destructive" data-testid="transition-approvals-error">
        <AlertDescription>
          {problemMessage(query.error, t, {
            action: "transitions.errors.load_failed",
          })}
        </AlertDescription>
      </Alert>
    );
  }
  const items = query.data?.items ?? [];
  if (items.length === 0) return null;

  return (
    <section className="space-y-3" data-testid="transition-approvals-panel">
      <div>
        <h2 className="text-sm font-semibold tracking-tight">
          {t("transitions.title")}{" "}
          <span className="font-normal tabular-nums text-muted-foreground">
            {t("transitions.count", { count: items.length })}
          </span>
        </h2>
        <p className="text-xs text-muted-foreground">
          {t("transitions.description")}
        </p>
      </div>

      <ul className="divide-y rounded-md border">
        {items.map((item) => (
          <ApprovalRow key={item.id} item={item} currentUserId={currentUserId} />
        ))}
      </ul>
    </section>
  );
}

function TargetBadge({ item }: { item: TransitionApprovalOut }) {
  const { t } = useTranslation("approvals");
  const testId = `transition-approval-status-${item.id}`;
  if (item.subject_kind === "hold" || item.subject_kind === "exception") {
    return (
      <Badge variant="outline" className="text-xs" data-testid={testId}>
        {t(`transitions.target.${item.subject_kind}`)}
      </Badge>
    );
  }
  return isFindingStatus(item.target_status) ? (
    <Badge variant="outline" className="text-xs" data-testid={testId}>
      {t(`transitions.status.${item.target_status}`)}
    </Badge>
  ) : (
    // A status this build does not know yet: show the stored value rather
    // than a raw i18n key.
    <Badge variant="outline" className="font-mono text-xs" data-testid={testId}>
      {item.target_status}
    </Badge>
  );
}

function ApprovalRow({
  item,
  currentUserId,
}: {
  item: TransitionApprovalOut;
  currentUserId: string | null;
}) {
  const { t } = useTranslation("approvals");
  const decide = useDecideTransition();
  const { toast } = useToast();
  const [note, setNote] = useState("");
  const noteId = useId();
  const isMine =
    currentUserId !== null && item.requested_by_user_id === currentUserId;
  const isException = item.subject_kind === "exception";
  const exception = useQuery({
    queryKey: ["transition-approvals", "exception", item.exception_id],
    enabled: isException && item.exception_id !== null,
    staleTime: 30_000,
    queryFn: () =>
      getExceptionFor(item.project_id, item.team_id, item.exception_id as string),
  });
  // Refusing an exception needs its reason (plan UI 9); the server says so
  // too (`note_required`).
  const rejectNeedsNote = isException && note.trim().length === 0;
  const failure = decide.isError ? refusalMessage(decide.error, t) : null;

  const onDecide = (approve: boolean) => {
    decide.mutate(
      { approvalId: item.id, approve, note: note.trim() || null },
      {
        onSuccess: (row) =>
          toast(
            t(
              row.state === "approved"
                ? `transitions.toast.approved_${row.subject_kind}`
                : `transitions.toast.rejected_${row.subject_kind}`,
            ),
            { key: `transition-${row.state}` },
          ),
        onError: (error) => {
          // The token, translated here. The server's own sentence is
          // English and always will be.
          const { token, text } = refusalMessage(error, t);
          toast(text, { tone: "error", key: `transition-decision-${token}` });
        },
      },
    );
  };

  return (
    <li
      className="flex flex-wrap items-start justify-between gap-3 p-3"
      data-testid={`transition-approval-${item.id}`}
      data-kind={item.subject_kind}
    >
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Badge
            variant="outline"
            className="text-xs"
            data-testid={`transition-approval-kind-${item.id}`}
          >
            {t(`transitions.kind.${item.subject_kind}`)}
          </Badge>
          <TargetBadge item={item} />
          <span className="text-xs text-muted-foreground">
            <RelativeTime value={item.created_at} />
          </span>
          {exception.data &&
          currentUserId !== null &&
          exception.data.approval_target_user_id === currentUserId ? (
            <Badge
              tone="warning"
              className="text-xs"
              data-testid={`transition-approval-named-${item.id}`}
            >
              {t("transitions.named")}
            </Badge>
          ) : null}
        </div>
        {isException ? (
          exception.data ? (
            <p
              className="text-xs"
              data-testid={`transition-approval-subject-${item.id}`}
            >
              {t("transitions.exception_summary", {
                scope: t(`devsecops:findings.exceptions.scope.${exception.data.scope_kind}`),
                subject: exceptionSubject(exception.data, t),
                date: exception.data.expires_on,
              })}{" "}
              <span
                data-testid={`transition-approval-sla-${item.id}`}
                data-value={String(exception.data.pauses_sla)}
              >
                {exception.data.pauses_sla
                  ? t("transitions.exception_pauses_sla")
                  : t("transitions.exception_sla_runs")}
              </span>
            </p>
          ) : exception.isLoading ? (
            <Skeleton className="h-4 w-48" />
          ) : null
        ) : null}
        <p className="text-sm break-words">{item.justification}</p>
        <SubjectLink item={item} />
      </div>

      <div className="flex w-full max-w-sm flex-col gap-2">
        {isMine ? (
          <span
            className="text-xs text-muted-foreground"
            data-testid={`transition-approval-own-${item.id}`}
          >
            {t("transitions.waiting_on_someone_else")}
          </span>
        ) : (
          <>
            <label htmlFor={noteId} className="text-xs font-semibold">
              {isException ? t("transitions.note_exception") : t("transitions.note")}
            </label>
            <Textarea
              id={noteId}
              rows={2}
              block
              value={note}
              maxLength={NOTE_MAX}
              onChange={(event) => setNote(event.target.value)}
              data-testid={`transition-note-${item.id}`}
            />
            <div className="flex items-center gap-2">
              <Button
                type="button"
                size="sm"
                disabled={decide.isPending}
                onClick={() => onDecide(true)}
                data-testid={`transition-approve-${item.id}`}
              >
                {t("transitions.approve")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={decide.isPending || rejectNeedsNote}
                onClick={() => onDecide(false)}
                data-testid={`transition-reject-${item.id}`}
              >
                {t("transitions.reject")}
              </Button>
            </div>
            <div aria-live="polite">
              {failure ? (
                <Notice
                  tone="error"
                  data-testid={`transition-error-${item.id}`}
                  data-error={failure.token}
                >
                  {failure.text}
                </Notice>
              ) : null}
            </div>
          </>
        )}
      </div>
    </li>
  );
}

/** Where the subject is: the finding's drawer, the findings view, the exception's drawer. */
function SubjectLink({ item }: { item: TransitionApprovalOut }) {
  const { t } = useTranslation("approvals");
  const findings = `/projects/${item.project_id}?tab=devsecops&view=findings`;
  let to: string | null = null;
  let label = "";
  if (item.subject_kind === "security_finding" && item.project_id) {
    to = `${findings}&finding=${item.security_finding_id}`;
    label = t("transitions.open_finding");
  } else if (item.subject_kind === "hold" && item.project_id) {
    to = findings;
    label = t("transitions.open_findings");
  } else if (item.subject_kind === "exception") {
    to = item.project_id
      ? `${findings}&exception=${item.exception_id}`
      : `/groups/${item.team_id}?dtab=exceptions&exception=${item.exception_id}`;
    label = t("transitions.open_exception");
  }
  if (to === null) return null;
  return (
    <Link
      to={to}
      className="text-xs text-brand underline"
      data-testid={`transition-approval-link-${item.id}`}
    >
      {label}
    </Link>
  );
}
