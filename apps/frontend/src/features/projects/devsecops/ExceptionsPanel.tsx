// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
import { ChevronDownIcon, ChevronRightIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";
import { useSearchParams } from "react-router-dom";

import { PROJECT_EXCEPTION_SCOPES } from "./exceptionRules";
import { EXCEPTIONS_PARAM } from "./exceptionsApi";
import { ExceptionsList } from "./ExceptionsList";

/** Scopes a Group Admin asks for from the panel, without a finding. */
const PANEL_SCOPES = PROJECT_EXCEPTION_SCOPES.filter((scope) => scope !== "finding");

/**
 * The exceptions of a project in the Findings view (unit 2a-14c), folded
 * until opened. `?exceptions=1` keeps it open across a reload.
 */
export function ExceptionsPanel({
  projectId,
  groupId,
  currentUserId,
  canRequest,
  onOpen,
}: {
  projectId: string;
  groupId: string | null;
  currentUserId: string | null;
  /** Group Admin or super admin, outside the read-only demo. */
  canRequest: boolean;
  onOpen: (exceptionId: string) => void;
}) {
  const { t } = useTranslation("devsecops");
  const [params, setParams] = useSearchParams();
  const open = params.get(EXCEPTIONS_PARAM) === "1";

  function toggle() {
    setParams(
      (prev) => {
        const merged = new URLSearchParams(prev);
        if (open) merged.delete(EXCEPTIONS_PARAM);
        else merged.set(EXCEPTIONS_PARAM, "1");
        return merged;
      },
      { replace: false },
    );
  }

  return (
    <section className="rounded-md border bg-card" data-testid="findings-exceptions">
      <button
        type="button"
        className="flex w-full items-center gap-2 px-4 py-2 text-left text-sm font-semibold focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        aria-expanded={open}
        onClick={toggle}
        data-testid="findings-exceptions-toggle"
      >
        {open ? <ChevronDownIcon size={16} /> : <ChevronRightIcon size={16} />}
        {t("findings.exceptions.title")}
      </button>
      {open ? (
        <div className="space-y-3 px-4 pb-4">
          <p className="text-xs text-muted-foreground">
            {t("findings.exceptions.intro")}
          </p>
          <ExceptionsList
            owner={{ kind: "project", id: projectId }}
            groupId={groupId}
            currentUserId={currentUserId}
            canRequest={canRequest}
            newScopes={PANEL_SCOPES}
            onOpen={onOpen}
          />
        </div>
      ) : null}
    </section>
  );
}
