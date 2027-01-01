// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * One change request: who asked, what it changes (before and after), and the
 * decision or the withdrawal.
 */
import { useId, useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import { useGroupRole } from "@/features/groups/useGroupRole";
import { usePermissions } from "@/hooks/usePermissions";
import type { ChangeRequest } from "@/lib/changeRequestsApi";
import { problemMessage } from "@/lib/problemMessage";
import { useAuthStore } from "@/stores/authStore";

import { changeRefusal } from "./changeRefusal";
import { changeRows, exemptProjects, isBundleRequest, kindKey, type ExemptProject } from "./changeRows";
import { SourceMatchRequest } from "./SourceMatchRequest";
import { RequesterName, RevisionPill, TargetName } from "./ChangeRequestsPanel";
import {
  useBaseRevisionState,
  useCancelChangeRequest,
  useChangeRequest,
  useDecideChangeRequest,
  useProjectName,
} from "./useChangeRequests";

/** Longest decision note the API takes. */
const NOTE_MAX = 2000;
/** Exempt projects named in the drawer; the rest are counted. */
const EXEMPT_SHOWN = 10;

export function ChangeRequestDrawer({
  id,
  onClose,
}: {
  id: string | null;
  onClose: () => void;
}) {
  const { t } = useTranslation("approvals");
  const query = useChangeRequest(id);

  return (
    <PrimerDialog
      open={id !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title={t("changes.drawer.title")}
      position="right"
      width="large"
      testId="change-request-drawer"
    >
      {query.isError ? (
        <Alert variant="destructive" data-testid="change-request-load-error">
          <AlertDescription>
            {problemMessage(query.error, t, { action: "changes.failed.load" })}
          </AlertDescription>
        </Alert>
      ) : query.data ? (
        <Detail key={query.data.id} request={query.data} />
      ) : (
        <div className="space-y-3" aria-busy="true">
          <Skeleton className="h-5 w-1/2" />
          <Skeleton className="h-24 w-full" />
        </div>
      )}
    </PrimerDialog>
  );
}

function ExemptProjectItem({ project }: { project: ExemptProject }) {
  const { t } = useTranslation("approvals");
  const name = useProjectName(project.id);
  return (
    <li className="break-words">
      {project.archived ? t("changes.drawer.exempt_archived", { name }) : name}
    </li>
  );
}

function Detail({ request }: { request: ChangeRequest }) {
  const { t, i18n } = useTranslation("approvals");
  const { toast } = useToast();
  const { isSuperAdmin } = usePermissions();
  const groupRole = useGroupRole(isSuperAdmin ? null : request.group_id);
  const me = useAuthStore((s) => s.user?.id ?? null);
  const revision = useBaseRevisionState(request);
  const decide = useDecideChangeRequest(request.id);
  const cancel = useCancelChangeRequest(request.id);
  const [note, setNote] = useState("");
  const noteId = useId();

  const pending = request.state === "pending";
  const mine = me !== null && request.requested_by_user_id === me;
  // Nobody decides their own request; otherwise an administrator of the
  // request's group (none for an organization-wide one) or a super admin.
  const mayDecide = pending && !mine && (isSuperAdmin || groupRole === "group_admin");
  const rows = changeRows(request, t);
  const exempt = exemptProjects(request);
  const loosenedProjects = Number(request.payload.loosened_project_count ?? 0);
  // Only on a request to leave exceptions out of the gate; null: not worked out.
  const passing = request.payload.gate_passing_project_count as number | null | undefined;
  const failure = decide.isError
    ? changeRefusal(decide.error, t, "decide")
    : cancel.isError
      ? changeRefusal(cancel.error, t, "cancel")
      : null;

  const onDecide = (approve: boolean) => {
    cancel.reset();
    decide.mutate(
      { approve, note: note.trim() || null },
      {
        onSuccess: (row) =>
          toast(t(row.state === "applied" ? "changes.toast.applied" : "changes.toast.rejected"), {
            key: `change-${row.state}`,
          }),
      },
    );
  };

  const fact = "text-muted-foreground";
  return (
    <div className="space-y-4" data-testid="change-request-detail" data-state={request.state}>
      <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className={fact}>{t("changes.column.kind")}</dt>
        <dd>{t(`changes.kind.${kindKey(request)}`, { defaultValue: request.target_kind })}</dd>
        <dt className={fact}>{t("changes.column.target")}</dt>
        <dd>
          <TargetName request={request} />
        </dd>
        <dt className={fact}>{t("changes.column.requester")}</dt>
        <dd>
          <RequesterName request={request} />
        </dd>
        <dt className={fact}>{t("changes.column.created")}</dt>
        <dd>
          <RelativeTime value={request.created_at} locale={i18n.resolvedLanguage} />
        </dd>
        <dt className={fact}>{t("changes.column.expires")}</dt>
        <dd>
          <RelativeTime value={request.expires_at} display="absolute" />
        </dd>
        <dt className={fact}>{t("changes.column.base")}</dt>
        <dd>
          <RevisionPill request={request} />
        </dd>
        <dt className={fact}>{t("changes.drawer.state")}</dt>
        <dd data-testid="change-request-state">{t(`changes.state.${request.state}`)}</dd>
        {request.justification ? (
          <>
            <dt className={fact}>{t("changes.drawer.justification")}</dt>
            <dd className="break-words">{request.justification}</dd>
          </>
        ) : null}
        {request.decision_note ? (
          <>
            <dt className={fact}>{t("changes.drawer.decision_note")}</dt>
            <dd className="break-words">{request.decision_note}</dd>
          </>
        ) : null}
      </dl>

      {isBundleRequest(request) ? (
        <SourceMatchRequest request={request} />
      ) : (
      <table className="w-full text-sm" data-testid="change-request-diff">
        <thead>
          <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
            <th className="py-2 pr-3">{t("changes.drawer.field")}</th>
            <th className="px-3 py-2">{t("changes.drawer.before")}</th>
            <th className="py-2 pl-3">{t("changes.drawer.after")}</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={row.field}
              className="border-b last:border-b-0"
              data-field={row.field}
              data-loosened={row.loosened}
            >
              <th scope="row" className="py-1 pr-3 text-left font-normal">
                {row.label}
                {row.loosened ? (
                  <span className="block text-xs text-muted-foreground">
                    {t("changes.drawer.loosens")}
                  </span>
                ) : null}
              </th>
              <td className="px-3 py-1 break-all" data-testid="diff-before">
                {row.before}
              </td>
              <td className="py-1 pl-3 break-all font-semibold" data-testid="diff-after">
                {row.after}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      )}
      {loosenedProjects > 0 ? (
        <p className="text-xs text-muted-foreground" data-testid="change-request-reach">
          {t("changes.drawer.loosened_projects", { count: loosenedProjects })}
        </p>
      ) : null}
      {passing !== undefined ? (
        <p className="text-xs text-muted-foreground" data-testid="change-request-passing">
          {passing === null
            ? t("changes.drawer.passing_unknown")
            : t("changes.drawer.passing_projects", { count: passing })}
        </p>
      ) : null}
      {exempt.length > 0 ? (
        <div className="space-y-1 text-xs" data-testid="change-request-exempt">
          <p className="text-muted-foreground">{t("changes.drawer.exempt_projects")}</p>
          <ul className="list-disc pl-5">
            {exempt.slice(0, EXEMPT_SHOWN).map((project) => (
              <ExemptProjectItem key={project.id} project={project} />
            ))}
          </ul>
          {exempt.length > EXEMPT_SHOWN ? (
            <p className="text-muted-foreground">
              {t("changes.drawer.exempt_more", { count: exempt.length - EXEMPT_SHOWN })}
            </p>
          ) : null}
        </div>
      ) : null}

      {pending && revision === "outdated" ? (
        <Notice tone="warning" data-testid="change-request-outdated">
          {t("changes.drawer.outdated")}
        </Notice>
      ) : null}

      {mayDecide ? (
        <div className="space-y-2">
          <label htmlFor={noteId} className="text-xs font-semibold">
            {t("changes.drawer.note")}
          </label>
          <Textarea
            id={noteId}
            rows={2}
            block
            value={note}
            maxLength={NOTE_MAX}
            onChange={(e) => setNote(e.target.value)}
            data-testid="change-request-note"
          />
          <div className="flex items-center gap-2">
            <Button
              type="button"
              size="sm"
              disabled={decide.isPending}
              onClick={() => onDecide(true)}
              data-testid="change-request-approve"
            >
              {t("changes.drawer.approve")}
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={decide.isPending}
              onClick={() => onDecide(false)}
              data-testid="change-request-reject"
            >
              {t("changes.drawer.reject")}
            </Button>
          </div>
        </div>
      ) : null}
      {pending && mine ? (
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={cancel.isPending}
          onClick={() => {
            decide.reset();
            cancel.mutate(undefined, {
              onSuccess: () => toast(t("changes.toast.cancelled"), { key: "change-cancelled" }),
            });
          }}
          data-testid="change-request-cancel"
        >
          {t("changes.drawer.cancel")}
        </Button>
      ) : null}
      <div aria-live="polite">
        {failure ? (
          <Notice tone="error" data-testid="change-request-refusal" data-error={failure.token}>
            {failure.text}
          </Notice>
        ) : null}
      </div>
    </div>
  );
}
