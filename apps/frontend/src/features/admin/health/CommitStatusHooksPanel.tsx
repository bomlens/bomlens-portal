// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * CommitStatusHooksPanel: whether the pending webhooks still arrive
 * (unit 4-14).
 *
 * A host disables a webhook that keeps failing, and nothing on the
 * portal's side fails when it does: the pending statuses just stop. The
 * panel counts the projects whose pipelines ran (a verdict in the last 24
 * hours) with no delivery in that time, and the projects whose check runs
 * the host would not list (an app without the checks read permission).
 * Each project row opens its Settings, where the status publisher notice
 * shows the last delivery.
 *
 * Draws nothing while pending statuses are off and nothing is refused
 * (the static demo answers that), and nothing while loading.
 *
 * e2e anchors: root `data-testid="commit-status-hooks-panel"`, count rows
 * `commit-status-hooks-stale` and `commit-status-hooks-check-runs`, project
 * rows `commit-status-hooks-stale-row` / `commit-status-hooks-refused-row`.
 */
import { AlertIcon, ChevronRightIcon, WebhookIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { Alert, AlertDescription } from "@/components/primer/alert";
import { SummaryBox } from "@/components/primer/SummaryBox";
import { SummaryCountRow } from "@/components/primer/SummaryCountRow";
import { SummaryRowLink } from "@/components/primer/SummaryRowLink";
import { useCommitStatusHooks } from "@/features/admin/health/api/adminCommitStatusHooksApi";
import { adminErrorMessageKey } from "@/features/admin/lib/adminErrorMessage";
import { formatAbsoluteTime } from "@/lib/absoluteTime";

function settingsLink(projectId: string): string {
  return `/projects/${encodeURIComponent(projectId)}?tab=settings`;
}

function ProjectRow({
  projectId,
  name,
  detail,
  testId,
}: {
  projectId: string;
  name: string;
  detail: string;
  testId: string;
}) {
  return (
    <li data-testid={testId} data-project-id={projectId}>
      <SummaryRowLink to={settingsLink(projectId)}>
        <span className="inline-flex shrink-0 text-muted-foreground">
          <AlertIcon size={16} aria-hidden />
        </span>
        <span className="min-w-0 flex-1">
          <span className="block truncate">{name}</span>
          <span className="block text-xs text-muted-foreground">{detail}</span>
        </span>
        <span className="inline-flex shrink-0 text-muted-foreground">
          <ChevronRightIcon size={16} aria-hidden />
        </span>
      </SummaryRowLink>
    </li>
  );
}

export function CommitStatusHooksPanel() {
  const { t, i18n } = useTranslation("admin");
  const { data, isError, error } = useCommitStatusHooks();

  if (isError) {
    return (
      <section className="rounded-md border bg-card p-4" data-testid="commit-status-hooks-panel">
        <h2 className="text-sm font-semibold">{t("admin.commit_status_hooks.title")}</h2>
        <Alert variant="destructive" className="mt-3">
          <AlertDescription>{t(adminErrorMessageKey(error))}</AlertDescription>
        </Alert>
      </section>
    );
  }
  if (data == null || (!data.enabled && data.check_runs_refused_total === 0)) return null;

  const shown = data.stale.length + data.check_runs_refused.length;
  const listed = data.stale_total + data.check_runs_refused_total;
  return (
    <SummaryBox
      title={t("admin.commit_status_hooks.title")}
      subtitle={t("admin.commit_status_hooks.subtitle")}
      source={t("admin.commit_status_hooks.source")}
      limit={
        listed > shown || data.truncated
          ? t("admin.commit_status_hooks.limit", { shown })
          : undefined
      }
      data-testid="commit-status-hooks-panel"
    >
      {data.enabled ? (
        <SummaryCountRow
          icon={WebhookIcon}
          label={t("admin.commit_status_hooks.stale.label")}
          description={t("admin.commit_status_hooks.stale.description")}
          count={data.stale_total}
          data-testid="commit-status-hooks-stale"
        />
      ) : null}
      {data.stale.map((item) => (
        <ProjectRow
          key={item.project_id}
          projectId={item.project_id}
          name={item.project_name}
          testId="commit-status-hooks-stale-row"
          detail={
            item.last_received_at
              ? t("admin.commit_status_hooks.stale.row", {
                  when: formatAbsoluteTime(item.last_received_at, i18n.language),
                })
              : t("admin.commit_status_hooks.stale.row_never")
          }
        />
      ))}
      <SummaryCountRow
        icon={AlertIcon}
        label={t("admin.commit_status_hooks.check_runs.label")}
        description={t("admin.commit_status_hooks.check_runs.description")}
        count={data.check_runs_refused_total}
        data-testid="commit-status-hooks-check-runs"
      />
      {data.check_runs_refused.map((item) => (
        <ProjectRow
          key={item.project_id}
          projectId={item.project_id}
          name={item.project_name}
          testId="commit-status-hooks-refused-row"
          detail={t("admin.commit_status_hooks.check_runs.row", {
            when: formatAbsoluteTime(item.seen_at, i18n.language),
          })}
        />
      ))}
    </SummaryBox>
  );
}
