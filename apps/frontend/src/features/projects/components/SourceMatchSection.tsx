// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * Source matching in a project's settings: on or off, the default branch its
 * evidence is kept for, and the release of evidence once it is off. A person
 * who may not change it reads the same without the buttons. Nothing is drawn
 * where no service is registered and nothing is left of an earlier match.
 */
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useId, useState, type ReactNode } from "react";
import { useTranslation } from "react-i18next";
import { Link } from "react-router-dom";

import { Button } from "@/components/primer/Button";
import { Input } from "@/components/primer/Input";
import { Label } from "@/components/primer/Label";
import { Notice } from "@/components/primer/Notice";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Textarea } from "@/components/primer/Textarea";
import { useToast } from "@/components/primer/toast";
import { useDeploymentFeatures } from "@/features/about/api/useDeploymentFeatures";
import {
  getSourceMatchSettings,
  releaseSourceMatch,
  setSourceMatch,
  sourceMatchSettingsKey,
  type ProjectSourceMatchSettings,
} from "@/features/projects/api/sourceMatchSettings";
import { TabSection } from "@/features/projects/components/TabSection";
import { AgreeBox, WhatIsSent } from "@/features/source-match/WhatIsSent";
import { sourceMatchErrorMessage } from "@/features/source-match/sourceMatchError";
import "@/features/source-match/sourceMatchLocale";
import { ProblemError } from "@/lib/problem";
import { problemMessage } from "@/lib/problemMessage";

/** The window and the settings it was opened on: what is shown there, agreed to
 * and sent back stays the same when they are read again behind it. */
type Open = { what: "on" | "off" | "release"; data: ProjectSourceMatchSettings } | null;

export function SourceMatchSection({
  projectId,
  hasSourceMatch,
}: {
  projectId: string;
  /** The project has a result or evidence of an earlier match. */
  hasSourceMatch: boolean;
}) {
  const features = useDeploymentFeatures();
  if (features.source_match !== true && !hasSourceMatch) return null;
  return <Section projectId={projectId} />;
}

function Section({ projectId }: { projectId: string }) {
  const { t } = useTranslation("source_match");
  const queryClient = useQueryClient();
  const { toast } = useToast();
  const [open, setOpen] = useState<Open>(null);
  const query = useQuery({
    queryKey: sourceMatchSettingsKey(projectId),
    queryFn: () => getSourceMatchSettings(projectId),
  });

  function refresh() {
    // The gate, the identification tab and the default branch follow it.
    void queryClient.invalidateQueries({ queryKey: ["projects", projectId] });
  }
  function close() {
    setOpen(null);
    void queryClient.invalidateQueries({ queryKey: sourceMatchSettingsKey(projectId) });
  }
  function done(message: string) {
    setOpen(null);
    refresh();
    toast(t(message), { tone: "success", key: "source-match" });
  }

  if (query.isPending) return null;
  if (query.isError) {
    // A role below developer may not read it, and has nothing to do here.
    if (query.error instanceof ProblemError && query.error.status === 403) return null;
    return (
      <Notice tone="error" data-testid="source-match-settings-error">
        {problemMessage(query.error, t, { action: "settings.load_failed" })}
      </Notice>
    );
  }

  const data = query.data;
  const left = data.evidence.length > 0 || data.scans_with_a_copy > 0;
  if (!data.registration_enabled && !left && data.choice === null) return null;
  const canTurnOn = data.registration_enabled && data.engine_supported;
  return (
    <TabSection
      title={t("settings.title")}
      description={t("settings.help")}
      testId="settings-source-match-section"
    >
      <p className="text-sm" data-testid="source-match-state" data-active={data.active}>
        {t(state(data))}
      </p>
      {data.active && data.default_branch === null ? (
        <Notice tone="warning" data-testid="source-match-branch-missing">
          {t("settings.branch_missing")}
        </Notice>
      ) : null}
      {data.active && data.default_branch !== null && data.default_branch_changed ? (
        <Notice tone="warning" data-testid="source-match-branch-changed">
          {t("settings.branch_changed", {
            now: data.default_branch ?? "",
            before: data.confirmed_branch ?? "",
          })}
        </Notice>
      ) : null}
      {data.active && data.default_branch_differs_from_host ? (
        <Notice tone="warning" data-testid="source-match-branch-differs">
          {t("settings.branch_differs", {
            here: data.default_branch ?? "",
            there: data.fetched_branch ?? "",
          })}
        </Notice>
      ) : null}
      {left && !data.active ? (
        <p className="text-sm" data-testid="source-match-left">
          {t("settings.left")}
        </p>
      ) : null}
      {data.release_request_id ? (
        <Notice data-testid="source-match-release-open">
          {t("settings.release_open")}{" "}
          <Link
            to="/approvals?tab=changes"
            className="text-brand hover:underline focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            {t("settings.release_open_link")}
          </Link>
        </Notice>
      ) : null}
      {data.may_change ? (
        <div className="flex flex-wrap gap-2">
          {data.active || (data.choice === "enabled" && !canTurnOn) ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => setOpen({ what: "off", data })}
              data-testid="source-match-turn-off"
            >
              {t("settings.turn_off")}
            </Button>
          ) : canTurnOn ? (
            <Button size="sm" onClick={() => setOpen({ what: "on", data })} data-testid="source-match-turn-on">
              {t("settings.turn_on")}
            </Button>
          ) : null}
          {left && !data.active && !data.release_request_id ? (
            <Button
              size="sm"
              variant="outline"
              onClick={() => setOpen({ what: "release", data })}
              data-testid="source-match-release"
            >
              {t("settings.release")}
            </Button>
          ) : null}
        </div>
      ) : (
        <p className="text-xs text-muted-foreground">{t("settings.who")}</p>
      )}

      {open?.what === "on" ? (
        <TurnOnDialog projectId={projectId} data={open.data} onClose={close} onDone={done} />
      ) : null}
      {open?.what === "off" ? (
        <ConfirmDialog
          title={t("settings.off_title")}
          submit={t("settings.turn_off")}
          onClose={close}
          run={async () => {
            await setSourceMatch(projectId, { enabled: false }, open.data.etag);
            done("settings.turned_off");
          }}
        >
          <p>{t("settings.off_body")}</p>
          {left ? <p>{t("settings.off_evidence")}</p> : null}
        </ConfirmDialog>
      ) : null}
      {open?.what === "release" ? (
        <ReleaseDialog projectId={projectId} data={open.data} onClose={close} onDone={done} />
      ) : null}
    </TabSection>
  );
}

function state(data: ProjectSourceMatchSettings): string {
  if (data.active) return "settings.state.on";
  if (!data.engine_supported) return "settings.state.unsupported";
  if (!data.registration_enabled) return "settings.state.no_service";
  if (data.choice === "excluded") return "settings.state.off";
  // The service matches every project with a default branch, and this has none.
  return data.default_branch === null
    ? "settings.state.no_branch"
    : "settings.state.not_chosen";
}

/** A dialog with one write; it stays open with the reason when that is refused. */
function ConfirmDialog({
  title,
  submit,
  ready = true,
  onClose,
  run,
  children,
}: {
  title: string;
  submit: string;
  ready?: boolean;
  onClose: () => void;
  run: () => Promise<void>;
  children: ReactNode;
}) {
  const { t } = useTranslation("source_match");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  return (
    <PrimerDialog
      open
      onOpenChange={(open) => !open && onClose()}
      title={title}
      testId="source-match-project-dialog"
    >
      <form
        className="space-y-3 text-sm"
        onSubmit={(event) => {
          event.preventDefault();
          if (!ready || pending) return;
          setPending(true);
          setError(null);
          run().catch((err: unknown) => {
            setError(sourceMatchErrorMessage(err, t));
            setPending(false);
          });
        }}
      >
        {children}
        {error ? (
          <Notice tone="error" data-testid="source-match-project-error">
            {error}
          </Notice>
        ) : null}
        <div className="flex justify-end gap-2">
          <Button type="button" variant="outline" onClick={onClose}>
            {t("project_detail:settings.action.cancel")}
          </Button>
          <Button
            type="submit"
            disabled={!ready || pending}
            data-testid="source-match-project-submit"
          >
            {submit}
          </Button>
        </div>
      </form>
    </PrimerDialog>
  );
}

interface DialogProps {
  projectId: string;
  data: ProjectSourceMatchSettings;
  onClose: () => void;
  onDone: (message: string) => void;
}

function TurnOnDialog({ projectId, data, onClose, onDone }: DialogProps) {
  const { t } = useTranslation("source_match");
  const branchId = useId();
  const [branch, setBranch] = useState(data.default_branch ?? data.fetched_branch ?? "");
  const [agreed, setAgreed] = useState(false);
  return (
    <ConfirmDialog
      title={t("settings.on_title")}
      submit={t("settings.turn_on")}
      ready={branch.trim() !== "" && agreed}
      onClose={onClose}
      run={async () => {
        await setSourceMatch(
          projectId,
          { enabled: true, default_branch: branch.trim(), agreed },
          data.etag,
        );
        onDone("settings.turned_on");
      }}
    >
      <WhatIsSent host={data.host} />
      <div className="space-y-1">
        <Label htmlFor={branchId}>{t("settings.branch")}</Label>
        <Input
          id={branchId}
          value={branch}
          required
          maxLength={255}
          onChange={(event) => setBranch(event.target.value)}
          data-testid="source-match-branch"
        />
        <p className="text-xs text-muted-foreground">{t("settings.branch_help")}</p>
      </div>
      <AgreeBox
        checked={agreed}
        onChange={setAgreed}
        label={t("settings.agree")}
      />
    </ConfirmDialog>
  );
}

function ReleaseDialog({ projectId, data, onClose, onDone }: DialogProps) {
  const { t } = useTranslation("source_match");
  const reasonId = useId();
  const [reason, setReason] = useState("");
  const libraries = data.evidence.reduce((sum, row) => sum + row.component_count, 0);
  return (
    <ConfirmDialog
      title={t("settings.release_title")}
      submit={t("settings.release")}
      ready={reason.trim() !== ""}
      onClose={onClose}
      run={async () => {
        const result = await releaseSourceMatch(projectId, reason.trim());
        onDone(
          result.change_request_id
            ? "settings.release_asked"
            : "settings.released",
        );
      }}
    >
      <p data-testid="source-match-release-reach">
        {t("settings.release_body", {
          branches: data.evidence.length,
          libraries,
          scans: data.scans_with_a_copy,
        })}
      </p>
      <p>{t("settings.release_effect")}</p>
      <div className="space-y-1">
        <Label htmlFor={reasonId}>{t("settings.reason")}</Label>
        <Textarea
          id={reasonId}
          value={reason}
          required
          maxLength={2000}
          onChange={(event) => setReason(event.target.value)}
          data-testid="source-match-release-reason"
        />
      </div>
    </ConfirmDialog>
  );
}
