// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * One schedule entry: what it does, what to do about its state, and its
 * recent runs. Everything recorded from a message or an exception (names,
 * error text) is rendered as plain text.
 */
import { useTranslation } from "react-i18next";

import { ABSENT } from "@/lib/absoluteTime";
import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { CopyButton } from "@/components/primer/copy-button";
import { PrimerDialog } from "@/components/primer/PrimerDialog";
import { Skeleton } from "@/components/primer/Skeleton";
import { useTaskRuns, type TaskRun, type TaskSchedule } from "@/features/admin/tasks/api";
import { skippedReasonText } from "@/features/admin/tasks/reasonText";
import { durationText, scheduleText } from "@/features/admin/tasks/scheduleText";
import { RunOutcomePill, TaskStatePill } from "@/features/admin/tasks/TaskStatus";

interface Props {
  task: TaskSchedule | null;
  /** Server time of the list, so an elapsed time does not use the reader's clock. */
  generatedAt: string | null;
  onOpenChange: (open: boolean) => void;
}

export function AdminTaskDrawer({ task, generatedAt, onOpenChange }: Props) {
  const { t } = useTranslation("admin");
  const runs = useTaskRuns(task?.name ?? null);
  const rows = runs.data?.pages.flatMap((page) => page.items) ?? [];

  return (
    <PrimerDialog
      open={task !== null}
      onOpenChange={onOpenChange}
      title={task?.name ?? t("admin.tasks.title")}
      description={
        task ? (
          <span className="text-xs">
            {t(`admin.tasks.entry.${task.name}`, { defaultValue: task.name })}
          </span>
        ) : null
      }
      position="right"
      width="large"
      testId="admin-task-drawer"
    >
      {task ? (
        <div className="flex flex-col gap-4">
          <section className="flex flex-wrap items-center gap-2">
            <TaskStatePill state={task.state} needsAttention={task.needs_attention} />
            <span className="text-xs text-muted-foreground">
              {scheduleText(task.schedule, t)}
            </span>
          </section>

          <section className="space-y-1 text-sm" data-testid="admin-task-action">
            <h3 className="text-xs font-semibold text-muted-foreground">
              {t("admin.tasks.drawer.action_heading")}
            </h3>
            <p>{actionText(task, t)}</p>
            {task.previous_failed ? (
              <p data-testid="admin-task-after-failure">
                {t("admin.tasks.drawer.after_failure")}
              </p>
            ) : null}
            {task.last_run?.skipped_reason ? (
              <p data-testid="admin-task-reason">
                {skippedReasonText(task.last_run.skipped_reason, t)}
              </p>
            ) : null}
          </section>

          <dl className="grid grid-cols-2 gap-3 text-xs">
            <Meta label={t("admin.tasks.drawer.task")} value={task.task_name ?? ABSENT} />
            <Meta label={t("admin.tasks.drawer.queue")} value={task.queue ?? ABSENT} />
            <Meta
              label={t("admin.tasks.drawer.time_limit")}
              value={
                task.time_limit_seconds == null
                  ? ABSENT
                  : durationText(task.time_limit_seconds, t)
              }
            />
            <Meta
              label={t("admin.tasks.column.next")}
              value={<RelativeTime value={task.next_run_at} display="absolute" />}
            />
            <Meta
              label={t("admin.tasks.drawer.last_success")}
              value={<RelativeTime value={task.last_success_at} />}
            />
          </dl>

          <section className="space-y-2" data-testid="admin-task-runs" aria-busy={runs.isLoading}>
            <h3 className="text-xs font-semibold text-muted-foreground">
              {t("admin.tasks.drawer.runs_heading")}
            </h3>
            {runs.isError ? (
              <Alert variant="destructive" data-testid="admin-task-runs-error">
                <AlertDescription>{t("admin.errors.unknown")}</AlertDescription>
              </Alert>
            ) : null}
            {runs.isLoading ? <Skeleton className="h-16 w-full" /> : null}
            {runs.data && rows.length === 0 ? (
              <p className="text-sm text-muted-foreground" data-testid="admin-task-runs-empty">
                {t("admin.tasks.drawer.no_runs")}
              </p>
            ) : null}
            <ul className="divide-y rounded-md border empty:hidden">
              {rows.map((run) => (
                <RunRow key={run.id} run={run} generatedAt={generatedAt} />
              ))}
            </ul>
            {runs.hasNextPage ? (
              <Button
                size="sm"
                variant="outline"
                onClick={() => void runs.fetchNextPage()}
                disabled={runs.isFetchingNextPage}
                data-testid="admin-task-runs-more"
              >
                {t("admin.tasks.drawer.more")}
              </Button>
            ) : null}
            <p className="text-xs text-muted-foreground" data-testid="admin-task-runs-note">
              {t("admin.tasks.drawer.finished_note")} {t("admin.tasks.drawer.history_note")}
            </p>
          </section>
        </div>
      ) : null}
    </PrimerDialog>
  );
}

function actionText(task: TaskSchedule, t: ReturnType<typeof useTranslation>["t"]): string {
  if (task.state === "late") {
    return t(`admin.tasks.action.late.${task.late_cause ?? "queue_unknown"}`);
  }
  if (task.state === "skipped" && !task.needs_attention) {
    return t("admin.tasks.action.skipped_normal");
  }
  return t(`admin.tasks.action.${task.state}`);
}

function RunRow({ run, generatedAt }: { run: TaskRun; generatedAt: string | null }) {
  const { t } = useTranslation("admin");
  const open = run.outcome === "running";
  const elapsed =
    open && generatedAt
      ? Math.max((Date.parse(generatedAt) - Date.parse(run.started_at)) / 1000, 0)
      : null;
  return (
    <li className="space-y-1 px-3 py-2 text-xs" data-testid="admin-task-run" data-run-id={run.id}>
      <div className="flex flex-wrap items-center gap-2">
        <RunOutcomePill outcome={run.outcome} needsAttention={run.skipped_needs_attention} />
        <RelativeTime value={run.started_at} display="absolute" />
        {run.attempt > 1 ? (
          <span className="text-muted-foreground">
            {t("admin.tasks.run.attempt", { count: run.attempt })}
          </span>
        ) : null}
        <span className="ml-auto text-muted-foreground" data-testid="admin-task-run-duration">
          {elapsed !== null
            ? t("admin.tasks.run.open_for", { period: durationText(elapsed, t) })
            : run.duration_seconds == null
              ? ABSENT
              : durationText(run.duration_seconds, t)}
        </span>
      </div>
      {run.past_time_limit ? <p>{t("admin.tasks.run.past_limit")}</p> : null}
      {run.outcome === "interrupted" ? <p>{t("admin.tasks.run.interrupted_note")}</p> : null}
      {run.skipped_reason ? <p>{skippedReasonText(run.skipped_reason, t)}</p> : null}
      {run.error ? (
        <p className="break-all font-mono" data-testid="admin-task-run-error">
          {run.error}
        </p>
      ) : run.outcome === "failed" || run.outcome === "retrying" ? (
        <p data-testid="admin-task-run-no-cause">{t("admin.tasks.run.no_cause")}</p>
      ) : null}
      {run.celery_task_id && run.outcome !== "succeeded" && run.outcome !== "skipped" ? (
        <p className="break-all text-muted-foreground" data-testid="admin-task-run-task-id">
          task_id <span className="font-mono">{run.celery_task_id}</span>
          <CopyButton
            value={run.celery_task_id}
            label="task_id"
            data-testid="admin-task-run-copy-id"
          />
        </p>
      ) : null}
      {run.detail_code ? (
        <p className="break-all text-muted-foreground" data-testid="admin-task-run-detail-code">
          {t("admin.tasks.drawer.detail")}: <span className="font-mono">{run.detail_code}</span>
        </p>
      ) : null}
      {run.detail_params ? (
        <p className="break-all font-mono text-muted-foreground">
          {Object.entries(run.detail_params)
            .map(([key, value]) => `${key}=${value}`)
            .join(" ")}
        </p>
      ) : null}
    </li>
  );
}

function Meta({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="font-semibold text-muted-foreground">{label}</dt>
      <dd className="break-all">{value}</dd>
    </div>
  );
}
