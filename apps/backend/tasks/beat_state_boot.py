# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Beat hooks, not tasks: note when beat started and what it published.

Listed in ``tasks.celery_app``'s include list so that the beat process imports
it. ``services.beat_state`` says what the notes are for.
"""

from __future__ import annotations

from typing import Any

import structlog
from celery.signals import after_task_publish, beat_init

from services.beat_state import record_beat_start, record_entry_publish
from tasks.log_context import SCHEDULE_NAME_HEADER

log = structlog.get_logger("tasks.beat_state_boot")


def note_beat_start(sender: Any = None, **_: Any) -> None:
    """``sender`` is the beat service. Its scheduler has read the schedule file
    by now, so ``last_run_at`` is the old time where the file survived and the
    present where it did not."""
    try:
        anchors = {
            str(name): entry.last_run_at
            for name, entry in sender.scheduler.schedule.items()
            if entry.last_run_at is not None
        }
    except Exception as exc:  # noqa: BLE001 - a note must not stop the schedule
        log.warning("beat_state.anchors_failed", error_type=type(exc).__name__)
        anchors = {}
    record_beat_start(anchors)


def note_entry_publish(headers: dict[str, Any] | None = None, **_: Any) -> None:
    """A retry published by a worker carries the schedule name too, so only a
    first attempt counts: that one beat sent."""
    name = headers.get(SCHEDULE_NAME_HEADER) if headers else None
    if headers and name and not headers.get("retries"):
        record_entry_publish(str(name))


beat_init.connect(note_beat_start)
after_task_publish.connect(note_entry_publish)

__all__ = ["note_beat_start", "note_entry_publish"]
