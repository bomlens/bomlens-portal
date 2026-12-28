# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Run history and scheduler notes for the demo's "Scheduled tasks" screen.

The capture runs no beat, so the screen would show every entry as never run,
and the system health page would report a missing nightly backup.
This data step writes one finished run per beat entry, as of its last due
time, and the notes beat would have left in Redis. Beat is noted as just
started, so no entry can count as late while the capture runs.

Run once, after the other data steps and before the read-only backend starts::

    python -m scripts.demo_capture.task_history
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from core.db import sync_session_scope
from models import AuditLog
from models.task_run import TaskRun
from services import beat_schedule, beat_signal, beat_state

#: Entries the demo shows as switched off, with the reason the task would give.
OFF_ENTRIES = {
    "audit-export-every-five-minutes": "not_configured",
    "queue-backlog-alert-every-five-minutes": "metrics_disabled",
}


def seed_runs(now: datetime) -> int:
    """Write one run per beat entry and return how many."""
    schedule = beat_schedule.beat_schedule()
    with sync_session_scope() as session:
        for position, (name, entry) in enumerate(sorted(schedule.items())):
            every = entry["schedule"]
            if beat_schedule.is_crontab(every):
                due = beat_schedule.previous_fire(every, now)
            else:
                period = beat_schedule.period_of(every, now) or timedelta(hours=2)
                due = now - min(period / 2, timedelta(hours=1))
            started = min(due or now - timedelta(hours=1), now - timedelta(minutes=1))
            reason = OFF_ENTRIES.get(name)
            session.add(
                TaskRun(
                    task_name=entry["task"],
                    schedule_name=name,
                    celery_task_id=str(uuid.uuid4()),
                    started_at=started,
                    finished_at=started + timedelta(seconds=1 + position % 7),
                    outcome="skipped" if reason else "succeeded",
                    skipped_reason=reason,
                )
            )
        session.commit()
    return len(schedule)


def seed_backup_record(now: datetime) -> None:
    """The audit row the last nightly backup would have left, which the health
    page reads."""
    entry = beat_schedule.beat_schedule()["daily-auto-backup"]
    due = beat_schedule.previous_fire(entry["schedule"], now) or now
    finished = min(due + timedelta(minutes=2), now)
    with sync_session_scope() as session:
        session.add(
            AuditLog(
                target_table="backups",
                target_id=f"auto-{due:%Y%m%dT%H%M%SZ}",
                action="backup.completed",
                diff={"kind": "auto"},
                created_at=finished,
            )
        )
        session.commit()


def seed_beat_notes() -> None:
    beat_state.record_beat_start()
    for name in beat_schedule.beat_schedule():
        beat_state.record_entry_publish(name)
    beat_signal.record_beat_publish()


def main() -> int:
    count = seed_runs(datetime.now(UTC))
    seed_backup_record(datetime.now(UTC))
    seed_beat_notes()
    print(f"task history: {count} runs and the beat notes written")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
