// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 BomLens Portal contributors
/**
 * The scheduled-task history API. Mirrors `schemas/admin_tasks.py`; the state,
 * cause and outcome vocabularies are pinned by
 * `tests/contracts/task-schedules.json`.
 */
import {
  useInfiniteQuery,
  useQuery,
  type UseQueryResult,
} from "@tanstack/react-query";

import { api } from "@/lib/api";

export const TASK_STATES = [
  "late",
  "missed",
  "stalled",
  "failed",
  "interrupted",
  "skipped",
  "retrying",
  "unknown",
  "never_ran",
  "running",
  "ok",
  "off",
  "unlisted",
] as const;
export type TaskState = (typeof TASK_STATES)[number];

export const LATE_CAUSES = [
  "beat_not_publishing",
  "not_published",
  "no_reply",
  "no_worker",
  "queue_backlog",
  "no_record",
  "queue_unknown",
] as const;
export type LateCause = (typeof LATE_CAUSES)[number];

export const BEAT_STATES = ["ok", "started", "stale", "unknown"] as const;

export const RUN_OUTCOMES = [
  "running",
  "succeeded",
  "failed",
  "skipped",
  "retrying",
  "interrupted",
] as const;
export type RunOutcome = (typeof RUN_OUTCOMES)[number];

export interface ScheduleSpec {
  kind: "crontab" | "interval";
  every_seconds: number | null;
  minute: string | null;
  hour: string | null;
  day_of_week: string | null;
  day_of_month: string | null;
  month_of_year: string | null;
}

export interface TaskRun {
  id: string;
  schedule_name: string | null;
  task_name: string;
  celery_task_id: string | null;
  attempt: number;
  started_at: string;
  finished_at: string | null;
  outcome: RunOutcome;
  duration_seconds: number | null;
  past_time_limit: boolean;
  skipped_reason: string | null;
  skipped_needs_attention: boolean;
  detail_code: string | null;
  detail_params: Record<string, number | string> | null;
  error: string | null;
}

export interface TaskSchedule {
  name: string;
  task_name: string | null;
  queue: string | null;
  schedule: ScheduleSpec | null;
  next_run_at: string | null;
  time_limit_seconds: number | null;
  state: TaskState;
  needs_attention: boolean;
  late_cause: LateCause | null;
  due_at: string | null;
  last_run: TaskRun | null;
  last_success_at: string | null;
  previous_failed: boolean;
}

export interface BeatStatus {
  state: (typeof BEAT_STATES)[number];
  last_published_at: string | null;
  started_at: string | null;
  stale_after_seconds: number;
}

export interface TaskScheduleList {
  generated_at: string;
  beat: BeatStatus;
  retention_days: number;
  items: TaskSchedule[];
}

export interface TaskRunPage {
  items: TaskRun[];
  has_more: boolean;
  next_cursor: string | null;
}

export const RUNS_PAGE_SIZE = 20;
const POLL_MS = 30_000;

export function useTaskSchedules(): UseQueryResult<TaskScheduleList, Error> {
  return useQuery({
    queryKey: ["admin", "tasks", "schedules"],
    queryFn: async () =>
      (await api.get<TaskScheduleList>("/v1/admin/tasks/schedules")).data,
    refetchInterval: POLL_MS,
  });
}

export function useTaskRuns(schedule: string | null) {
  return useInfiniteQuery({
    queryKey: ["admin", "tasks", "runs", schedule],
    enabled: schedule !== null,
    initialPageParam: null as string | null,
    queryFn: async ({ pageParam }) =>
      (
        await api.get<TaskRunPage>("/v1/admin/tasks/runs", {
          params: {
            schedule,
            limit: RUNS_PAGE_SIZE,
            ...(pageParam ? { cursor: pageParam } : {}),
          },
        })
      ).data,
    getNextPageParam: (last) => last.next_cursor ?? undefined,
    refetchInterval: POLL_MS,
  });
}
