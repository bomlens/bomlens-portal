import type { TaskRun, TaskSchedule, TaskScheduleList } from "@/features/admin/tasks/api";

export function run(overrides: Partial<TaskRun> = {}): TaskRun {
  return {
    id: "run-1",
    schedule_name: "kev-catalog-refresh-daily",
    task_name: "trustedoss.kev_catalog_refresh",
    celery_task_id: "celery-1",
    attempt: 1,
    started_at: "2026-12-26T00:00:00Z",
    finished_at: "2026-12-26T00:00:05Z",
    outcome: "succeeded",
    duration_seconds: 5,
    past_time_limit: false,
    skipped_reason: null,
    skipped_needs_attention: false,
    detail_code: null,
    detail_params: null,
    error: null,
    ...overrides,
  };
}

export function task(overrides: Partial<TaskSchedule> = {}): TaskSchedule {
  return {
    name: "kev-catalog-refresh-daily",
    task_name: "trustedoss.kev_catalog_refresh",
    queue: "trustedoss.default",
    schedule: {
      kind: "crontab",
      every_seconds: null,
      minute: "30",
      hour: "2",
      day_of_week: "*",
      day_of_month: "*",
      month_of_year: "*",
    },
    next_run_at: "2026-12-27T02:30:00Z",
    time_limit_seconds: 600,
    state: "ok",
    needs_attention: false,
    late_cause: null,
    due_at: null,
    last_run: run(),
    last_success_at: "2026-12-26T00:00:05Z",
    previous_interrupted: false,
    ...overrides,
  };
}

export function list(items: TaskSchedule[]): TaskScheduleList {
  return {
    generated_at: "2026-12-26T01:00:00Z",
    beat: {
      state: "ok",
      last_published_at: "2026-12-26T00:59:00Z",
      started_at: "2026-12-25T00:00:00Z",
      stale_after_seconds: 900,
    },
    retention_days: 90,
    items,
  };
}
