---
id: scheduled-tasks
title: Scheduled tasks
description: Check that background schedules are running, what has been failing and why a run did nothing.
sidebar_label: Scheduled tasks
---

# Scheduled tasks

**Administration > Scheduled tasks** (`/admin/tasks`) lists every entry of the
background schedule: how often it runs, how the last run ended, when the next
one is due, and what needs a hand. Only a super admin can open it. The screen
reads; it does not start or stop anything.

The list is one row per schedule entry, not per task, so a task with two
entries appears twice. Entries that need attention come first. Schedule times
are in UTC.

<!-- docs-uat: id=scheduled-tasks-api kind=api auth=admin url=/v1/admin/tasks/schedules expect=status:200 tier=nightly -->
The same data is at `GET /v1/admin/tasks/schedules`.

<!-- docs-uat: id=scheduled-tasks-unknown-filter kind=api auth=admin url=/v1/admin/tasks/runs?outcome=bogus expect=status:422 tier=nightly -->
`GET /v1/admin/tasks/runs` lists runs, newest first, and can be narrowed by
`schedule`, `task`, `celery_task_id`, `outcome`, `from` and `to`. An unknown
`schedule`, `task` or `outcome` is answered with 422, as is a time that cannot be
read. A `celery_task_id` nobody ran gives an empty list. The page holds `limit` rows (50 unless set, 100 at
most); pass `next_cursor` back as `cursor` for the next one. There is no total
count.

## States {#states}

| State | Meaning | What to do |
| --- | --- | --- |
| On schedule | The last run finished without an error and the next one is not overdue | Nothing |
| Running | A run is open and within the task's time limit | Nothing. If an earlier run failed, was interrupted, or stayed open past the time limit, the entry reads **Running, needs a look** |
| No run recorded | The history has no run of this entry and none is overdue. This is how every entry reads right after the upgrade to 0.32.0 | Nothing |
| Off | The task ran and did nothing because the feature is switched off or not configured | Turn the feature on if you expect it |
| Skipped | The task ran and did nothing. Reads **Skipped, needs a look** when work that should have happened did not, such as a feed that could not be downloaded or a failed database refresh | Read the reason in the drawer |
| Failed | The last run raised an error and will not run again | Read the error, then search the worker log for the task id |
| Retry expected | The last attempt failed and another one is due. If none has come an hour past the time limit, the entry reads Failed | Watch it |
| Interrupted | The last run never reported its end: its worker stopped or was killed | Check the worker for restarts and memory kills. A task killed every time it is delivered shows only interrupted runs, never failed |
| Stalled | A run has been open longer than the task's time limit | Check that the worker is alive |
| Late | A run was due and none started | See below |
| Missed | A crontab time passed while the scheduler was down and it was not sent afterwards | Run the task by hand if you need it before the next time. A run by hand is not tied to the entry, so it stays Missed until its next scheduled run. An upgrade that moved the time can show it once |
| Unknown | Lateness cannot be judged: Redis cannot be read or holds values the portal did not write, or the scheduler has not noted when it started | Check Redis and the beat container |
| Not in schedule | The scheduler sends an entry this server's schedule does not have | Compare the settings of the beat and backend containers |

An entry is late when its due time, plus a grace of a quarter of its period
(at least 10 minutes, at most 6 hours), has passed without a run. An interval
entry is due one period after the later of the scheduler's start and its last
run, so a restart or an upgrade does not show everything late. A crontab time
that passed before the scheduler started is handled by what the scheduler did
with it: see [When the scheduler has stopped](#beat-stopped).

The drawer says which of these applies to a late entry:

- **The scheduler is not publishing.** Check the beat container.
- **This entry was not published**, while others were. The beat and backend
  containers may have different settings; compare their environment and
  restart beat.
- **No worker answered.** None may be running, or all of them may be too busy to
  answer.
- **No worker that answered consumes the queue.** Check that the worker for that
  queue is running. A busy one may not have answered.
- **Messages are waiting in the queue.** A long task may be holding the worker.
- **Published, queue empty, no run.** The message may have expired, a busy
  worker may still hold it, or the history could not be saved.
- **The queue could not be read.** Check Redis.

Super admins are [notified](./alerting.md#operator-alerts) when an entry of the
default or security check queue has not started. That takes longer than Late
does here: it also allows for the longest task that may be ahead in the queue,
and for 15 minutes more. Entries of the scan and engine queues are only shown
here.

## Run history {#history}

Finished means the task ended without an error, not how much it did. An audit
export that found another one running, an engine reaper that could not read the
container list and a stale scan reaper that could not read the broker read as
finished too. A result code is shown when the run recorded one.

Selecting an entry opens its recent runs, with the error or the skip reason of
each. An open run shows how long it has been open. An interrupted run shows no
duration, because nobody recorded when it stopped.

Run history is kept for `TASK_RUN_RETENTION_DAYS` days (90 by default), and the
entry states rely on it: an entry whose period is longer than the retention can
read **No run recorded**.

Runs that a person or another task started are not tied to a schedule entry.
Runs recorded before 0.32.0 are not either, carry no error, and show a retried
attempt as failed. Scans are recorded as task runs too, but they have no
schedule entry; follow them in the [scan queue](./disk-and-health.md).

## When the scheduler has stopped {#beat-stopped}

The line above the table says whether the scheduler is still publishing. It
reads as stopped when nothing has been published for 15 minutes, three times
the shortest period. For the first 5 minutes after a start it says that the
scheduler has just started; if it has still published nothing a minute after
that, it reads as stopped.

<!-- docs-uat: id=scheduled-tasks-beat-check kind=shell ctx=host tier=nightly waiver=production-compose-diagnostic -->
```bash
docker-compose -f docker-compose.yml ps beat
docker-compose -f docker-compose.yml logs --tail=100 beat
```

What happens to the runs that fell due while it was down depends on whether the
scheduler still has its schedule file, which is kept in `/tmp` inside the
container.

- **The same container started again** (`docker-compose restart beat`, or a
  crash it recovered from). The file is there. Entries that fell due are sent
  once at the start, and interval entries keep their rhythm.
- **A new container** (an upgrade, `docker-compose up -d` after a change of
  image or settings, or a new pod on Kubernetes). The file is gone. Nothing is
  made up: crontab entries wait for their next time and interval entries count
  from the start. A crontab entry that ran before and lost a time reads
  **Missed** once its grace has passed and the scheduler has been up for 10
  minutes. Interval entries never read Missed: one that is overdue reads late
  a period and its grace after the start.

On Kubernetes the Helm chart's default keeps the file for as long as the pod
lives. With `beat.containerSecurityContext.readOnlyRootFilesystem` off, every
container restart loses it.

## See also

- [How a run ended](./disk-and-health.md#task-run-outcomes)
- [On-call runbook](./oncall-runbook.md)
