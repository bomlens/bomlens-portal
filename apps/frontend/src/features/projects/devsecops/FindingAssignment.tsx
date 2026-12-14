// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { Select } from "@primer/react";
import { LinkExternalIcon, SyncIcon } from "@primer/octicons-react";
import { useEffect, useId, useState } from "react";
import { useTranslation } from "react-i18next";

import RelativeTime from "@/components/RelativeTime";
import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Notice } from "@/components/primer/Notice";
import { useAssignableMembers } from "@/features/projects/api/useAssignableMembers";

import { findingErrorMessage } from "./findingErrors";
import {
  useChangeFindingAssignment,
  useRefreshFindingTicket,
  type SecurityFindingDetail,
} from "./findingsApi";

const UNASSIGNED = "";

/**
 * Who owns a finding and where the work is tracked. The due date is not
 * here: the gate SLA sets it (unit 2a-12). Only changed fields are sent, as
 * the API leaves an absent field alone and clears one sent as null.
 */
export function FindingAssignment({
  projectId,
  finding,
  canWrite,
}: {
  projectId: string;
  finding: SecurityFindingDetail;
  canWrite: boolean;
}) {
  const { t } = useTranslation("devsecops");
  const save = useChangeFindingAssignment(projectId);
  const refresh = useRefreshFindingTicket(projectId);
  const members = useAssignableMembers(projectId, canWrite);
  const [assignee, setAssignee] = useState(
    finding.assignee_user_id ?? UNASSIGNED,
  );
  const [ticketUrl, setTicketUrl] = useState(finding.ticket_url ?? "");
  const [ticketKey, setTicketKey] = useState(finding.ticket_key ?? "");
  const assigneeId = useId();
  const urlId = useId();
  const keyId = useId();

  useEffect(() => {
    setAssignee(finding.assignee_user_id ?? UNASSIGNED);
    setTicketUrl(finding.ticket_url ?? "");
    setTicketKey(finding.ticket_key ?? "");
  }, [
    finding.id,
    finding.assignee_user_id,
    finding.ticket_url,
    finding.ticket_key,
  ]);

  const body: {
    assignee_user_id?: string | null;
    ticket_url?: string | null;
    ticket_key?: string | null;
  } = {};
  if (assignee !== (finding.assignee_user_id ?? UNASSIGNED)) {
    body.assignee_user_id = assignee === UNASSIGNED ? null : assignee;
  }
  if (ticketUrl.trim() !== (finding.ticket_url ?? "")) {
    body.ticket_url = ticketUrl.trim() || null;
  }
  if (ticketKey.trim() !== (finding.ticket_key ?? "")) {
    body.ticket_key = ticketKey.trim() || null;
  }
  const dirty = Object.keys(body).length > 0;

  // The current owner stays selectable even when the member list does not
  // name them (left the group, or the list has not loaded).
  const options = [...(members.data?.members ?? [])];
  if (
    finding.assignee_user_id &&
    !options.some((m) => m.user_id === finding.assignee_user_id)
  ) {
    options.unshift({
      user_id: finding.assignee_user_id,
      full_name: finding.assignee_display_name,
    });
  }

  return (
    <section className="space-y-3" data-testid="finding-assignment">
      <h3 className="text-sm font-semibold">
        {t("findings.assignment.title")}
      </h3>
      <div className="grid gap-3 sm:grid-cols-2">
        <div className="space-y-1">
          <label htmlFor={assigneeId} className="block text-xs font-medium">
            {t("findings.assignment.assignee")}
          </label>
          <Select
            id={assigneeId}
            block
            size="small"
            value={assignee}
            disabled={!canWrite}
            onChange={(event) => setAssignee(event.target.value)}
            data-testid="finding-assignee-select"
          >
            <Select.Option value={UNASSIGNED}>
              {t("findings.assignment.unassigned")}
            </Select.Option>
            {options.map((member) => (
              <Select.Option key={member.user_id} value={member.user_id}>
                {member.full_name ?? t("findings.assignment.unnamed")}
              </Select.Option>
            ))}
          </Select>
        </div>
        <div className="space-y-1">
          <label htmlFor={keyId} className="block text-xs font-medium">
            {t("findings.assignment.ticket_key")}
          </label>
          <Input
            id={keyId}
            size="small"
            block
            value={ticketKey}
            maxLength={255}
            disabled={!canWrite}
            onChange={(event) => setTicketKey(event.target.value)}
            data-testid="finding-ticket-key"
          />
        </div>
        <div className="space-y-1 sm:col-span-2">
          <label htmlFor={urlId} className="block text-xs font-medium">
            {t("findings.assignment.ticket_url")}
          </label>
          <Input
            id={urlId}
            size="small"
            block
            type="url"
            value={ticketUrl}
            maxLength={2048}
            disabled={!canWrite}
            onChange={(event) => setTicketUrl(event.target.value)}
            data-testid="finding-ticket-url"
          />
        </div>
      </div>
      {canWrite ? (
        <div className="flex flex-wrap items-center gap-2">
          <Button
            type="button"
            size="sm"
            variant="outline"
            disabled={!dirty || save.isPending}
            onClick={() => save.mutate({ findingId: finding.id, body })}
            data-testid="finding-assignment-save"
          >
            {t("findings.assignment.save")}
          </Button>
          {finding.ticket_url ? (
            <Button
              type="button"
              size="sm"
              variant="ghost"
              disabled={refresh.isPending}
              onClick={() => refresh.mutate(finding.id)}
              data-testid="finding-ticket-refresh"
            >
              <SyncIcon size={12} />
              {t("findings.assignment.refresh")}
            </Button>
          ) : null}
        </div>
      ) : null}
      {finding.ticket_url?.startsWith("http") ? (
        <p className="flex flex-wrap items-center gap-2 text-xs">
          <a
            href={finding.ticket_url}
            target="_blank"
            rel="noreferrer noopener"
            className="inline-flex items-center gap-1 text-brand underline"
          >
            {finding.ticket_key ?? t("findings.assignment.ticket_link")}
            <LinkExternalIcon size={12} />
          </a>
          {finding.ticket_status ? (
            <span data-testid="finding-ticket-status">
              {t(
                finding.ticket_resolved
                  ? "findings.assignment.ticket_resolved"
                  : "findings.assignment.ticket_open",
                { status: finding.ticket_status },
              )}
            </span>
          ) : null}
          {finding.ticket_checked_at ? (
            <span className="text-muted-foreground">
              {t("findings.assignment.checked")}{" "}
              <RelativeTime value={finding.ticket_checked_at} />
            </span>
          ) : null}
        </p>
      ) : null}
      {finding.ticket_check_error ? (
        <p
          className="text-xs text-muted-foreground"
          data-testid="finding-ticket-check-error"
        >
          {t("findings.assignment.check_failed")}
        </p>
      ) : null}
      {save.isError ? (
        <Notice tone="error" data-testid="finding-assignment-error">
          {findingErrorMessage(save.error, t, "findings.assignment.failed")}
        </Notice>
      ) : null}
      {refresh.isError ? (
        <Notice tone="error" data-testid="finding-ticket-refresh-error">
          {findingErrorMessage(
            refresh.error,
            t,
            "findings.assignment.refresh_failed",
          )}
        </Notice>
      ) : null}
    </section>
  );
}
