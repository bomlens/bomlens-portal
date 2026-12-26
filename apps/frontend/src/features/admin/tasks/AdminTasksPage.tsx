// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * `/admin/tasks`: every beat entry, whether it ran, and when it next should.
 * Read only. The server sorts what needs a hand to the top; the state filter
 * and the open drawer live in the URL.
 */
import { ClockIcon, SyncIcon } from "@primer/octicons-react";
import { useTranslation } from "react-i18next";

import { ABSENT } from "@/lib/absoluteTime";
import { EmptyState } from "@/components/EmptyState";
import { PageHeader } from "@/components/PageHeader";
import RelativeTime from "@/components/RelativeTime";
import { Alert, AlertDescription } from "@/components/primer/alert";
import { Button } from "@/components/primer/Button";
import { FilterChips } from "@/components/primer/FilterChips";
import { Notice } from "@/components/primer/Notice";
import { Skeleton } from "@/components/primer/Skeleton";
import { TableFrame } from "@/components/primer/TableFrame";
import "@/features/admin/adminLocale";
import {
  TASK_STATES,
  useTaskSchedules,
  type BeatStatus,
  type TaskSchedule,
  type TaskState,
} from "@/features/admin/tasks/api";
import { AdminTaskDrawer } from "@/features/admin/tasks/AdminTaskDrawer";
import { durationText, scheduleText } from "@/features/admin/tasks/scheduleText";
import { RunOutcomePill, TaskStatePill } from "@/features/admin/tasks/TaskStatus";
import { useUrlEnum, useUrlParam } from "@/hooks/useUrlState";
import { cn } from "@/lib/utils";

type Show = "all" | "attention" | TaskState;
const SHOW_VALUES: readonly Show[] = ["all", "attention", ...TASK_STATES];

function matches(task: TaskSchedule, show: Show): boolean {
  if (show === "all") return true;
  if (show === "attention") return task.needs_attention;
  return task.state === show;
}

export function AdminTasksPage() {
  const { t } = useTranslation("admin");
  const [show, setShow] = useUrlEnum<Show>("show", SHOW_VALUES, "all");
  const [openName, setOpenName] = useUrlParam<string | null>("task", {
    parse: (raw) => raw || null,
    serialize: (value) => value,
    resetsPage: false,
  });
  const query = useTaskSchedules();
  const items = query.data?.items ?? [];
  const rows = items.filter((task) => matches(task, show));
  const openTask = items.find((task) => task.name === openName) ?? null;

  const chips = SHOW_VALUES.filter(
    (value) =>
      value === "all" || value === "attention" || value === show ||
      items.some((task) => task.state === value),
  ).map((value) => ({
    value,
    label:
      value === "all" || value === "attention"
        ? t(`admin.tasks.filter.${value}`)
        : t(`admin.tasks.state.${value}`),
    count: items.filter((task) => matches(task, value)).length,
  }));

  return (
    <div className="flex h-full flex-col" data-testid="admin-tasks-page">
      <PageHeader
        title={t("admin.tasks.title")}
        description={t("admin.tasks.subtitle")}
        actions={
          <Button
            size="sm"
            variant="outline"
            onClick={() => void query.refetch()}
            disabled={query.isFetching}
            data-testid="admin-tasks-refresh"
          >
            <SyncIcon className={cn("h-4 w-4", query.isFetching && "animate-spin")} />
            {t("admin.tasks.refresh")}
          </Button>
        }
      />

      <div className="space-y-3 px-6 py-4" aria-busy={query.isLoading} data-testid="admin-tasks-table">
        {query.isError ? (
          <Alert variant="destructive" data-testid="admin-tasks-error">
            <AlertDescription>{t("admin.errors.unknown")}</AlertDescription>
          </Alert>
        ) : null}
        {query.data ? <BeatLine beat={query.data.beat} /> : null}
        {query.isLoading ? <Skeleton className="h-40 w-full" /> : null}
        {query.data ? (
          <>
            <FilterChips
              label={t("admin.tasks.filter.label")}
              value={show}
              onChange={setShow}
              options={chips}
              data-testid="admin-tasks-filter"
            />
            {rows.length === 0 ? (
              <EmptyState
                icon={<ClockIcon size={24} />}
                title={t("admin.tasks.empty_title")}
                description={t("admin.tasks.empty")}
                data-testid="admin-tasks-empty"
              />
            ) : (
              <TableFrame>
                <table className="w-full text-sm">
                  <thead className="bg-card">
                    <tr className="border-b text-left text-xs font-semibold text-muted-foreground">
                      <th className="px-3 py-2">{t("admin.tasks.column.name")}</th>
                      <th className="px-3 py-2">{t("admin.tasks.column.schedule")}</th>
                      <th className="px-3 py-2">{t("admin.tasks.column.result")}</th>
                      <th className="px-3 py-2">{t("admin.tasks.column.last_run")}</th>
                      <th className="px-3 py-2">{t("admin.tasks.column.next")}</th>
                      <th className="px-3 py-2">{t("admin.tasks.column.state")}</th>
                    </tr>
                  </thead>
                  <tbody data-testid="admin-tasks-tbody">
                    {rows.map((task) => (
                      <TaskRow key={task.name} task={task} onOpen={() => setOpenName(task.name)} />
                    ))}
                  </tbody>
                </table>
              </TableFrame>
            )}
            <p className="text-xs text-muted-foreground" data-testid="admin-tasks-utc-note">
              {t("admin.tasks.utc_note", { days: query.data.retention_days })}
            </p>
          </>
        ) : null}
      </div>

      <AdminTaskDrawer
        task={openTask}
        generatedAt={query.data?.generated_at ?? null}
        onOpenChange={(open) => {
          if (!open) setOpenName(null);
        }}
      />
    </div>
  );
}

function BeatLine({ beat }: { beat: BeatStatus }) {
  const { t } = useTranslation("admin");
  return (
    <Notice tone={beat.state === "ok" || beat.state === "started" ? "info" : "warning"} data-testid="admin-tasks-beat" data-state={beat.state}>
      {t(`admin.tasks.beat.${beat.state}`)}{" "}
      {beat.last_published_at && beat.state !== "started" ? (
        <>
          {t("admin.tasks.beat.last_published")}{" "}
          <RelativeTime value={beat.last_published_at} />
        </>
      ) : null}
    </Notice>
  );
}

function TaskRow({ task, onOpen }: { task: TaskSchedule; onOpen: () => void }) {
  const { t } = useTranslation("admin");
  const run = task.last_run;
  return (
    <tr
      className="cursor-pointer border-b transition-colors duration-fast ease-out-soft last:border-b-0 hover:bg-accent/40 focus-within:bg-accent/40"
      tabIndex={0}
      data-testid="admin-tasks-row"
      data-name={task.name}
      data-state={task.state}
      onClick={onOpen}
      onKeyDown={(event) => {
        if (event.key === "Enter" || event.key === " ") {
          event.preventDefault();
          onOpen();
        }
      }}
    >
      <td className="max-w-md px-3 py-2">
        <div className="break-all font-mono text-xs">{task.name}</div>
        <div className="text-xs text-muted-foreground">
          {t(`admin.tasks.entry.${task.name}`, { defaultValue: "" })}
        </div>
      </td>
      <td className="px-3 py-2 text-xs">{scheduleText(task.schedule, t)}</td>
      <td className="px-3 py-2">
        {run ? (
          <RunOutcomePill outcome={run.outcome} needsAttention={run.skipped_needs_attention} />
        ) : (
          ABSENT
        )}
      </td>
      <td className="px-3 py-2 text-xs text-muted-foreground">
        {run ? (
          <>
            <RelativeTime value={run.started_at} />
            {run.duration_seconds != null ? <> ({durationText(run.duration_seconds, t)})</> : null}
          </>
        ) : (
          ABSENT
        )}
      </td>
      <td className="px-3 py-2 text-xs text-muted-foreground">
        <RelativeTime value={task.next_run_at} />
      </td>
      <td className="px-3 py-2">
        <TaskStatePill state={task.state} needsAttention={task.needs_attention} />
      </td>
    </tr>
  );
}
