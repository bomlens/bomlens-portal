// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { useState } from "react";
import { useTranslation } from "react-i18next";

import { Button } from "@/components/primer/Button";

import { ExceptionRequestForm } from "./ExceptionRequestForm";
import { PROJECT_EXCEPTION_SCOPES } from "./exceptionRules";
import { usePendingFindingException } from "./exceptionsApi";
import type { SecurityFindingDetail } from "./findingsApi";

/**
 * The exception of one finding: the approved one that covers it, the request
 * that still waits for a decision, or the way to ask for one (unit 2a-14c,
 * 4-22b). The finding drawer of the DevSecOps tab and the Vulnerabilities
 * drawer and page share it, so the same finding reads the same everywhere.
 *
 * A finding that already has a request waiting gets no second request button:
 * the server would refuse it (`exception_exists`), and the reader would not
 * learn that a decision is the next step.
 */
export function FindingExceptionSection({
  projectId,
  finding,
  canRequest,
  canManage,
  groupId,
  currentUserId,
  onOpen,
}: {
  projectId: string;
  finding: Pick<
    SecurityFindingDetail,
    | "id"
    | "check_type"
    | "rule_id"
    | "location_uri"
    | "active_exception_id"
    | "exception_expires_on"
    | "sla_paused"
  >;
  canRequest: boolean;
  canManage: boolean;
  groupId: string | null;
  currentUserId: string | null;
  onOpen: (exceptionId: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const [requesting, setRequesting] = useState(false);
  const active = finding.active_exception_id;
  const waiting = usePendingFindingException(projectId, finding.id, active === null);
  const pending = waiting.pending;
  return (
    <section
      className="space-y-2"
      data-testid="finding-exception"
      data-exception-id={active ?? ""}
      data-pending-exception-id={pending?.id ?? ""}
    >
      <h3 className="text-sm font-semibold">
        {t("findings.exceptions.finding.title")}
      </h3>
      {active ? (
        <p className="text-sm">
          {t("findings.exceptions.finding.covered", {
            date: finding.exception_expires_on ?? "",
          })}{" "}
          {finding.sla_paused ? t("findings.exceptions.finding.sla_paused") : null}
        </p>
      ) : pending ? (
        <p className="text-sm" data-testid="finding-exception-pending">
          {t("findings.exceptions.finding.pending")}
        </p>
      ) : (
        <p className="text-xs text-muted-foreground">
          {t("findings.exceptions.finding.none")}
        </p>
      )}
      <div className="flex flex-wrap gap-2">
        {active ? (
          <Button
            type="button"
            size="sm"
            variant="link"
            onClick={() => onOpen(active)}
            data-testid="finding-exception-open"
          >
            {t("findings.exceptions.finding.open")}
          </Button>
        ) : null}
        {pending && !active ? (
          <Button
            type="button"
            size="sm"
            variant="link"
            onClick={() => onOpen(pending.id)}
            data-testid="finding-exception-open-pending"
          >
            {t("findings.exceptions.finding.open_pending")}
          </Button>
        ) : null}
        {canRequest && !requesting && !pending && !waiting.isLoading ? (
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={() => setRequesting(true)}
            data-testid="finding-exception-request"
          >
            {t("findings.exceptions.finding.request")}
          </Button>
        ) : null}
      </div>
      {requesting ? (
        <ExceptionRequestForm
          owner={{ kind: "project", id: projectId }}
          groupId={groupId}
          currentUserId={currentUserId}
          scopes={canManage ? PROJECT_EXCEPTION_SCOPES : ["finding"]}
          finding={finding}
          onClose={() => setRequesting(false)}
        />
      ) : null}
    </section>
  );
}
