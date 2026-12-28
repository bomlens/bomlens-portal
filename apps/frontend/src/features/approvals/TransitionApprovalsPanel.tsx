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
 * Three kinds of request share it (unit 2a-14c): a finding's status, the
 * release of a hold and a finding exception. An SCA finding and any other
 * security finding are one kind (unit 2b-15): after the SCA verdict cutover
 * both name a finding's identity row, and a request asked before it on an
 * SCA scan row reads the same. Each row says its kind and its check, so the
 * one list replaces telling the SCA requests apart by kind. The server lists
 * holds, exceptions and findings of checks the portal does not scan itself
 * only while the findings workflow is on. An exception row reads the
 * exception for its scope and says when the requester named the reader to
 * decide.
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
import { SeverityLabel } from "@/components/primer/SeverityLabel";
import type { SeverityKey } from "@/components/primer/Marker";
import { Skeleton } from "@/components/primer/Skeleton";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import {
  useDecideTransition,
  useDecidingTransition,
  usePendingTransitions,
} from "@/features/approvals/useTransitionApprovals";
import { exceptionSubject } from "@/features/projects/devsecops/exceptionLabels";
import { getExceptionFor } from "@/features/projects/devsecops/exceptionsApi";
import { CHECK_TYPES } from "@/features/projects/devsecops/vocabulary";
import {
  ALL_VULNERABILITY_STATUSES,
  type VulnerabilityStatus,
} from "@/features/projects/lib/vulnerabilityTransitions";
import { problemMessage } from "@/lib/problemMessage";
import type { TransitionApprovalOut } from "@/lib/transitionApprovalsApi";

import { refusalMessage } from "./approvalRefusalMessage";
import { approvalCheckType, queueKind, subjectLink } from "./approvalSubject";
import { QueuePager } from "./QueuePager";
import { useLastPageAtMost, useQueuePage } from "./useQueuePage";

const SEVERITIES: readonly SeverityKey[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none",
  "unknown",
];

function isSeverity(value: string | null | undefined): value is SeverityKey {
  return value != null && (SEVERITIES as readonly string[]).includes(value);
}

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
  const { page, setPage } = useQueuePage("requests_page");
  const query = usePendingTransitions(page);
  const deciding = useDecidingTransition();
  useLastPageAtMost(page, setPage, query);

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
  const total = query.data?.total ?? 0;
  // A page past the end has no rows either, but the queue is not empty.
  if (total === 0) return null;

  return (
    <section className="space-y-3" data-testid="transition-approvals-panel">
      <div>
        <h2 className="text-sm font-semibold tracking-tight">
          {t("transitions.title")}{" "}
          <span className="font-normal tabular-nums text-muted-foreground">
            {t("transitions.count", { count: total })}
          </span>
        </h2>
        <p className="text-xs text-muted-foreground">
          {t("transitions.description")}
        </p>
      </div>

      <ul className="divide-y rounded-md border" aria-busy={query.isPlaceholderData}>
        {items.map((item) => (
          <ApprovalRow
            key={item.id}
            item={item}
            currentUserId={currentUserId}
            leaving={query.isPlaceholderData}
          />
        ))}
      </ul>
      <QueuePager
        page={page}
        total={total}
        onPage={setPage}
        busy={deciding || (query.isFetching && !query.isPlaceholderData)}
        label={t("transitions.pagination_label")}
        testId="transition-approvals-pagination"
      />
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
  leaving,
}: {
  item: TransitionApprovalOut;
  currentUserId: string | null;
  /** The row is of the page before, shown while the asked one loads. */
  leaving: boolean;
}) {
  const { t } = useTranslation("approvals");
  const decide = useDecideTransition();
  const { toast } = useToast();
  const [note, setNote] = useState("");
  const noteId = useId();
  const isMine =
    currentUserId !== null && item.requested_by_user_id === currentUserId;
  const kind = queueKind(item);
  const check = approvalCheckType(item);
  const isException = kind === "exception";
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
  // An exception without a project is a rule of a whole group.
  const groupRule = isException && item.project_id === null;
  const failure = decide.isError
    ? refusalMessage(decide.error, t, {
        approvesGroupRule: groupRule && decide.variables.approve,
      })
    : null;

  const onDecide = (approve: boolean) => {
    decide.mutate(
      { approvalId: item.id, approve, note: note.trim() || null },
      {
        onSuccess: (row) =>
          toast(
            t(
              row.state === "approved"
                ? `transitions.toast.approved_${queueKind(row)}`
                : `transitions.toast.rejected_${queueKind(row)}`,
            ),
            { key: `transition-${row.state}` },
          ),
        onError: (error) => {
          // The token, translated here. The server's own sentence is
          // English and always will be.
          const { token, text } = refusalMessage(error, t, {
            approvesGroupRule: groupRule && approve,
          });
          toast(text, { tone: "error", key: `transition-decision-${token}` });
        },
      },
    );
  };

  return (
    <li
      className="flex flex-wrap items-start justify-between gap-3 p-3"
      data-testid={`transition-approval-${item.id}`}
      data-kind={kind}
      data-subject-kind={item.subject_kind}
      data-check={check ?? ""}
    >
      <div className="min-w-0 flex-1 space-y-1">
        <div className="flex flex-wrap items-center gap-2">
          <Badge
            variant="outline"
            className="text-xs"
            data-testid={`transition-approval-kind-${item.id}`}
          >
            {t(`transitions.kind.${kind}`)}
          </Badge>
          {check !== null ? (
            <span
              className="text-xs text-muted-foreground"
              data-testid={`transition-approval-check-${item.id}`}
            >
              {t("transitions.check", {
                check: (CHECK_TYPES as readonly string[]).includes(check)
                  ? t(`devsecops:check.${check}`)
                  : check,
              })}
            </span>
          ) : null}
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
        {kind === "finding" ? <FindingSubject item={item} /> : null}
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
                disabled={leaving || decide.isPending}
                onClick={() => onDecide(true)}
                data-testid={`transition-approve-${item.id}`}
              >
                {t("transitions.approve")}
              </Button>
              <Button
                type="button"
                size="sm"
                variant="outline"
                disabled={leaving || decide.isPending || rejectNeedsNote}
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

/**
 * What the finding is: its severity (shape and word), the advisory or rule,
 * and the package or the place. Nothing when the response carries none.
 */
function FindingSubject({ item }: { item: TransitionApprovalOut }) {
  const where = item.subject_package_purl ?? item.subject_location ?? null;
  if (!item.subject_ref && !where) return null;
  return (
    <p
      className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-1 text-xs"
      data-testid={`transition-approval-finding-${item.id}`}
    >
      {isSeverity(item.severity) ? <SeverityLabel severity={item.severity} plain /> : null}
      {item.subject_ref ? (
        <span className="font-mono text-foreground break-all">{item.subject_ref}</span>
      ) : null}
      {where ? (
        <span className="min-w-0 max-w-full truncate font-mono text-muted-foreground" title={where}>
          {where}
        </span>
      ) : null}
    </p>
  );
}

/** Where the subject is (see `subjectLink`). */
function SubjectLink({ item }: { item: TransitionApprovalOut }) {
  const { t } = useTranslation("approvals");
  const link = subjectLink(item);
  if (link === null) return null;
  return (
    <Link
      to={link.to}
      className="text-xs text-brand underline"
      data-testid={`transition-approval-link-${item.id}`}
    >
      {t(`transitions.${link.labelKey}`)}
    </Link>
  );
}
