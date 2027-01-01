// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The refs a commit was judged for, with what it came to for each, and for a
 * group administrator the way to start that list anew.
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { useTranslation } from "react-i18next";
import { useNavigate } from "react-router-dom";

import { Button } from "@/components/primer/Button";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { StatusPill, type StatusPillTone } from "@/components/primer/status-pill";
import { useGroupRole } from "@/features/groups/useGroupRole";
import { usePermissions } from "@/hooks/usePermissions";
import { problemMessage } from "@/lib/problemMessage";
import { getProject } from "@/lib/projectsApi";

import { clearVerdictRefs, type VerdictDetail, type VerdictTargetState } from "./verdictsApi";

const TONE: Record<VerdictTargetState, StatusPillTone> = {
  success: "success",
  failure: "danger",
  pending: "progress",
  error: "danger",
};

export function AskedRefs({ verdict }: { verdict: VerdictDetail }) {
  const { t } = useTranslation("devsecops");
  const results = verdict.ref_results ?? [];
  return (
    <>
      <ul>
        {verdict.asked_refs?.map((ref, index) => {
          // The server gives them in the order of `asked_refs`.
          const found = results[index]?.ref === ref ? results[index] : undefined;
          return (
            <li key={ref ?? ""} className="break-all" data-state={found?.state ?? undefined}>
              {ref ? <span className="font-mono">{ref}</span> : t("verdicts.asked_without_ref")}
              {found?.state ? (
                <StatusPill
                  tone={TONE[found.state]}
                  className="ml-2"
                  data-testid="verdict-ref-state"
                >
                  {t(`verdicts.ref_state.${found.state}`)}
                </StatusPill>
              ) : null}
              {found && !found.kept ? (
                <span
                  className="block text-xs text-muted-foreground"
                  data-testid="verdict-ref-dropped"
                >
                  {t("verdicts.ref_not_kept")}
                </span>
              ) : null}
            </li>
          );
        })}
      </ul>
      <p className="text-muted-foreground">{t("verdicts.asked_refs_note")}</p>
      {verdict.is_head ? <ClearRefs verdict={verdict} /> : null}
    </>
  );
}

function ClearRefs({ verdict }: { verdict: VerdictDetail }) {
  const { t } = useTranslation("devsecops");
  const { isSuperAdmin } = usePermissions();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const project = useQuery({
    queryKey: ["projects", verdict.project_id, "summary"],
    queryFn: () => getProject(verdict.project_id),
    enabled: !isSuperAdmin,
  });
  const role = useGroupRole(isSuperAdmin ? null : (project.data?.team_id ?? null));
  if (!isSuperAdmin && role !== "group_admin") return null;

  async function clear() {
    setPending(true);
    setError(null);
    try {
      const next = await clearVerdictRefs(verdict.project_id, verdict.id);
      setOpen(false);
      void navigate(`/projects/${verdict.project_id}/gate-verdicts/${next.id}`);
    } catch (err) {
      setError(problemMessage(err, t, { action: "verdicts.clear.failed" }));
    } finally {
      setPending(false);
      // After a refusal too: another verdict may be in force by now.
      void client.invalidateQueries({ queryKey: ["gate-verdicts", verdict.project_id] });
    }
  }

  return (
    <>
      <Button
        size="sm"
        variant="outline"
        className="mt-1"
        onClick={() => setOpen(true)}
        data-testid="verdict-clear-refs"
      >
        {t("verdicts.clear.open")}
      </Button>
      <PrimerDialog
        open={open}
        onOpenChange={setOpen}
        title={t("verdicts.clear.title")}
        testId="verdict-clear-dialog"
      >
        <div className="space-y-3 text-sm">
          <p>{t("verdicts.clear.body")}</p>
          {error ? (
            <Notice tone="error" data-testid="verdict-clear-error">
              {error}
            </Notice>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={() => setOpen(false)}>
              {t("verdicts.clear.cancel")}
            </Button>
            <Button
              type="button"
              disabled={pending}
              onClick={() => void clear()}
              data-testid="verdict-clear-confirm"
            >
              {t("verdicts.clear.submit")}
            </Button>
          </div>
        </div>
      </PrimerDialog>
    </>
  );
}
