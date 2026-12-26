# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 BomLens Portal contributors
"""Beat hooks, not tasks: note when beat started and what it published.

Listed in ``tasks.celery_app``'s include list so that the beat process imports
it. ``services.beat_state`` says what the notes are for.
"""

from __future__ import annotations

from typing import Any

from celery.signals import after_task_publish, beat_init

from services.beat_state import record_beat_start, record_entry_publish
from tasks.log_context import SCHEDULE_NAME_HEADER


def note_beat_start(**_: Any) -> None:
    record_beat_start()


def note_entry_publish(headers: dict[str, Any] | None = None, **_: Any) -> None:
    """A retry published by a worker carries the schedule name too, so only a
    first attempt counts: that one beat sent."""
    name = headers.get(SCHEDULE_NAME_HEADER) if headers else None
    if headers and name and not headers.get("retries"):
        record_entry_publish(str(name))


beat_init.connect(note_beat_start)
after_task_publish.connect(note_entry_publish)

__all__ = ["note_beat_start", "note_entry_publish"]
